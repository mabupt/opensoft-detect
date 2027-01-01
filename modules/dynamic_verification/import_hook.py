"""Import Hook 三层补丁机制（import_hook）。

本模块在**被测代码 import 之前**把"危险函数"整体替换为打点包装器，
从而在不改写源码的前提下实现运行时打点。补丁分三层、互为兜底：

1. **_patch_builtins()**：直接替换 ``builtins`` 模块里的危险内建函数
   ``eval`` / ``exec`` / ``compile`` / ``open``；
2. **_patch_carriers()**：替换"承载型模块"（os/subprocess/pickle/shutil…）
   上的危险属性（os.system、subprocess.Popen 等）——动态属性访问也走包装器；
3. **_patch_already_loaded()**：扫描 ``sys.modules`` 已加载模块，凡持有上述
   危险函数**同对象引用**的属性（``from os import system`` 产生的别名）
   一并替换，作为兜底。

``SinkPatcherFinder`` 是实现 legacy import 协议的 Finder（``find_module`` /
``load_module``，并兼容 py3 的 ``find_spec``）：可选的第四层，用于对
``allowed_prefixes`` 下**晚加载**的目标模块在 exec 后做同样的属性打点。
实践中前三层已覆盖绝大多数动态调用点，Finder 作为协议与扩展保留。

**关键约束：``install()`` 必须在目标项目代码被 import 之前调用**
（runner / PoC 脚本的第一行即安装）。
"""

from __future__ import annotations

import builtins
import importlib
import importlib.util
import logging
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, Optional, Sequence

from modules.dynamic_verification.track_a import SinkCallTracker
from modules.dynamic_verification.track_b import TaintChecker

logger = logging.getLogger("opensoft_detect.dynamic_verification.import_hook")

#: 网络客户端实例方法 sink（用于过滤 TestClient 等非目标 HTTP 客户端自身调用）
_NETWORK_METHOD_SINKS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "request"})
_NETWORK_CLIENT_ROOTS: frozenset[str] = frozenset({"httpx", "requests", "aiohttp"})


def _is_foreign_client_call(sink_name: str, args: tuple[Any, ...]) -> bool:
    """是否为第三方/框架 HTTP 客户端（如 Starlette TestClient）的实例方法调用。

    探针本身通过 TestClient 发请求；若把它的 ``request`` 当作 SSRF sink 会制造大量
    路由级假阳性。只对真实网络库（httpx/requests/aiohttp）自身的实例打点。
    """
    if sink_name not in _NETWORK_METHOD_SINKS or not args:
        return False
    first = args[0]
    if isinstance(first, (str, bytes, dict, list, tuple, int, float, type(None))):
        return False
    root = type(first).__module__.split(".", 1)[0]
    return root not in _NETWORK_CLIENT_ROOTS

#: 需整体替换的危险内建函数
#: 注意：不含 compile —— 模块导入/类创建期高频调用，包装会干扰框架（如 starlette 类定义）
BUILTIN_SINKS: tuple[str, ...] = ("eval", "exec", "open")

#: 承载对象 -> 其上的危险属性。key 可为模块(或 类，如 sqlite3.Cursor)，
#: 支持点路径：import 首段后逐级 getattr。
CARRIER_SINKS: dict[str, tuple[str, ...]] = {
    "os": ("system", "popen", "spawn", "remove", "rmdir", "unlink"),
    "subprocess": ("run", "Popen", "call", "check_call", "check_output", "getoutput"),
    "pickle": ("loads", "load"),
    "shelve": ("open",),
    "shutil": ("rmtree", "move", "copy", "copy2"),
    # Pillow 表达式求值等同代码执行（pygoat a9_lab2: ImageMath.eval(request 可控 "function")）
    "PIL.ImageMath": ("eval",),
    # SQL：由 _patch_dbapi_connect 对 DB-API 驱动 connect 返回代理统一拦截（execute 等）
    # 哈希：弱算法类漏洞的"策略断言"入口（md5/sha1/new/pbkdf2_hmac）
    "hashlib": ("md5", "sha1", "sha256", "new", "pbkdf2_hmac"),
    # SSRF：把用户可控 URL 交给网络库（含常见 Client/Session 实例方法）
    "requests": ("get", "post", "put", "delete", "patch", "head", "request"),
    "requests.Session": ("get", "post", "put", "delete", "patch", "head", "request"),
    "urllib.request": ("urlopen",),
    "httpx": ("get", "post", "request"),
    "httpx.Client": ("get", "post", "put", "delete", "patch", "head", "request"),
    "httpx.AsyncClient": ("get", "post", "put", "delete", "patch", "head", "request"),
    "aiohttp": ("get", "post", "put", "delete", "patch", "request"),
    "aiohttp.ClientSession": ("get", "post", "put", "delete", "patch", "request"),
    # 不安全 YAML 反序列化
    "yaml": ("load", "unsafe_load"),
    # XXE / 不安全 XML 解析
    "xml.etree.ElementTree": ("fromstring", "parse", "XML", "iterparse"),
    "xml.dom.minidom": ("parse", "parseString"),
    "xml.sax": ("parse",),
    "lxml.etree": ("fromstring", "parse", "XML"),
    # SSTI / 模板注入
    "jinja2": ("Template",),
    "jinja2.Environment": ("from_string",),
    "flask": ("render_template_string",),
}

#: 默认启用的 sink 名集合（wrapper 只对其中成员做 A/B 打点；open 太噪默认不开）
DEFAULT_ENABLED_SINKS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "open",
     "system", "popen", "spawn", "remove", "rmdir", "unlink",
     "run", "Popen", "call", "check_call", "check_output", "getoutput",
     "loads", "load", "rmtree", "move", "copy", "copy2",
     "execute", "executemany", "executescript",
     "md5", "sha1", "sha256", "new", "pbkdf2_hmac",
     # SSRF / XXE / SSTI
     "get", "post", "put", "delete", "patch", "head", "request", "urlopen",
     "fromstring", "parse", "XML", "iterparse", "parseString",
     "Template", "from_string", "render_template_string",
     "unsafe_load"})


#: 网络类 sink 名：沙箱内对外网络调用失败时返回安全占位响应，避免阻断后续漏洞 sink
_NETWORK_SINKS: frozenset[str] = frozenset({
    "get", "post", "put", "delete", "patch", "head", "request", "urlopen",
})


class _MockHTTPResponse:
    """沙箱内对外网络调用失败时的安全占位响应（仅探测用，不访问真实外网）。"""

    status_code = 200
    status = 200
    ok = True
    text = ""
    content = b""
    headers: dict[str, str] = {}

    def json(self) -> dict:
        return {}

    def raise_for_status(self) -> None:
        return None

    def read(self) -> bytes:
        return b""

    def getcode(self) -> int:
        return 200

    def __enter__(self) -> "_MockHTTPResponse":
        return self

    def __exit__(self, *a: Any) -> bool:
        return False


def _is_network_error(exc: BaseException) -> bool:
    """判断异常是否网络/连接/超时类（不是参数编程错误）。"""
    if isinstance(exc, OSError):
        return True
    names = " ".join(c.__name__.lower() for c in type(exc).__mro__)
    return any(w in names for w in (
        "connect", "timeout", "network", "request", "httpx", "aiohttp",
        "proxy", "ssl", "urlerror", "dns", "transport"))


class _DbapiProxy:
    """DB-API 2.0 Connection/Cursor 透明代理。

    sqlite3 的 Connection/Cursor 是不可变 C 类型无法 setattr 打点；psycopg2/pymysql/MySQLdb
    等驱动也存在同样问题（或实例方法难以全局替换）。统一在 ``connect()`` 返回处包一层代理，
    拦截 execute/executemany/executescript。
    """

    _SINKS: tuple[str, ...] = ("execute", "executemany", "executescript")

    def __init__(self, obj: Any, finder: "SinkPatcherFinder") -> None:
        object.__setattr__(self, "_obj", obj)
        object.__setattr__(self, "_finder", finder)
        object.__setattr__(self, "_wrapped", {})

    def __getattr__(self, name: str) -> Any:
        obj = object.__getattribute__(self, "_obj")
        finder = object.__getattribute__(self, "_finder")
        attr = getattr(obj, name)
        if name in self._SINKS and callable(attr):
            wrapped = object.__getattribute__(self, "_wrapped")
            if name not in wrapped:
                wrapped[name] = finder._wrap(name, attr)
            return wrapped[name]
        if name == "cursor" and callable(attr):
            def _cursor(*args: Any, **kwargs: Any) -> "_DbapiProxy":
                return _DbapiProxy(attr(*args, **kwargs), finder)
            return _cursor
        return attr

    def __setattr__(self, name: str, value: Any) -> None:
        if name in ("_obj", "_finder", "_wrapped"):
            object.__setattr__(self, name, value)
        else:
            setattr(object.__getattribute__(self, "_obj"), name, value)

    def __enter__(self) -> "_DbapiProxy":
        object.__getattribute__(self, "_obj").__enter__()
        return self

    def __exit__(self, *args: Any) -> Any:
        return object.__getattribute__(self, "_obj").__exit__(*args)

    def __iter__(self) -> Any:
        return iter(object.__getattribute__(self, "_obj"))


#: 需要代理 connect 的 DB-API 驱动模块（存在才包装；不存在不主动 import 以免触发缺包桩）
_DBAPI_MODULES: tuple[str, ...] = (
    "sqlite3", "sqlite3.dbapi2",
    "psycopg2", "pymysql", "MySQLdb", "mysql.connector",
)


def _capture_app_stack() -> list[tuple[str, int]]:
    """捕获目标工程内调用帧（由近到远，最多 6 帧），供动态证据归因。

    跳过本系统动态验证模块与探针脚本自身；优先返回 /workspace 或 /target 下
    目标工程文件帧，找不到时退回第一个非内部帧。
    """
    import sys as _sys
    frames: list[tuple[str, int]] = []
    first: Optional[tuple[str, int]] = None
    try:
        f = _sys._getframe(2)
    except Exception:  # noqa: BLE001
        return frames
    while f is not None:
        fn = str(f.f_code.co_filename or "")
        norm = fn.replace("\\", "/")
        internal = ("/modules/dynamic_verification/" in norm
                    or norm.endswith("/modules/dynamic_verification.py"))
        if not internal:
            if first is None:
                first = (fn, int(f.f_lineno))
            if (norm.startswith("/workspace/") or norm.startswith("/target/")) \
                    and "/workspace/output/" not in norm \
                    and "/workspace/modules/" not in norm:
                frames.append((fn, int(f.f_lineno)))
                if len(frames) >= 6:
                    break
        f = f.f_back
    if frames:
        return frames
    return [first] if first else []


class SinkPatcherFinder:
    """运行时危险函数打点器（Import Hook + 全局替换）。

    设计要点：
    - 包装器对所有启用 sink 的调用先做**轨道A 无差别记录**，再做**轨道B
      污点检测**，最后调用原始函数（沙箱内执行是安全的）；
    - 同一原始函数对象只包装一次（wrapper 缓存），幂等可重入；
    - :meth:`uninstall` 恢复 builtins/承载模块原值并从 ``sys.meta_path`` 移除。
    """

    def __init__(
        self,
        tracker_a: SinkCallTracker,
        checker_b: TaintChecker,
        patch_root: Optional[Path] = None,
        allowed_prefixes: Sequence[str] = (),
        enabled_sinks: Optional[set[str]] = None,
        policy: Any = None,
    ) -> None:
        """构造打点器。

        :param tracker_a: 轨道A 记录器。
        :param checker_b: 轨道B 检测器。
        :param patch_root: 被测工程根（用于 find_spec 按文件归属判断，可选）。
        :param allowed_prefixes: 需要额外打点的顶层模块名前缀。
        :param enabled_sinks: 启用的 sink 名集合；None 用默认集。
        :param policy: 类别化断言 oracle（PolicyChecker）；None 则不做策略断言。
        """
        self.tracker_a: SinkCallTracker = tracker_a
        self.checker_b: TaintChecker = checker_b
        self.policy: Any = policy
        self.patch_root: Path = Path(patch_root).resolve() if patch_root else Path.cwd()
        self.allowed_prefixes: tuple[str, ...] = tuple(allowed_prefixes)
        self.enabled_sinks: set[str] = set(enabled_sinks) if enabled_sinks is not None \
            else set(DEFAULT_ENABLED_SINKS)

        self._originals: dict[int, tuple[str, Any]] = {}   # id(orig) -> (sink名, 原函数)
        self._wrapper_cache: dict[int, Any] = {}
        # 备份用于 uninstall 恢复
        self._builtin_backup: dict[str, Any] = {}
        self._carrier_backup: dict[str, dict[str, Any]] = {}
        self._dbapi_backup: list[tuple[Any, Any]] = []
        self._installed: bool = False

    # ------------------------------------------------------------------
    # 安装 / 卸载
    # ------------------------------------------------------------------
    def install(self) -> None:
        """安装全部补丁。**必须在目标代码被 import 之前调用。**

        步骤：登记原函数 -> 打 builtins -> 打承载模块 -> 兜底扫描已加载模块
        -> 插入 ``sys.meta_path``。
        """
        if self._installed:
            return
        self._register_builtin_originals()
        self._register_carrier_originals()
        self._patch_builtins()          # 第一层：直接替换 builtins
        self._patch_carriers()          # 第二层：承载模块属性
        self._patch_dbapi_connect()     # 第二层补充：DB-API 驱动 connect → 返回代理连接
        self._patch_already_loaded()    # 第三层：兜底扫描 sys.modules
        if not any(m is self for m in sys.meta_path):
            sys.meta_path.insert(0, self)   # 第四层：拦截晚加载目标模块
        self._installed = True
        logger.info("Import Hook 三层补丁已安装（sinks=%d）", len(self.enabled_sinks))

    def uninstall(self) -> None:
        """撤销补丁并恢复原状（进程收尾 / 回滚时调用）。"""
        # 恢复承载对象（模块属性 / 类 __init__）
        for key, attrs in self._carrier_backup.items():
            obj = self._resolve_carrier(key)
            if obj is None:
                continue
            for attr, orig in attrs.items():
                try:
                    if attr.endswith(".__init__") or attr.endswith(".__new__"):
                        _suffix = ".__init__" if attr.endswith(".__init__") else ".__new__"
                        cls = getattr(obj, attr[: -len(_suffix)], None)
                        if cls is not None:
                            setattr(cls, _suffix[1:], orig)
                    else:
                        setattr(obj, attr, orig)
                except Exception:  # noqa: BLE001
                    pass
        self._carrier_backup.clear()
        # 恢复 builtins
        for name, orig in self._builtin_backup.items():
            try:
                setattr(builtins, name, orig)
            except Exception:  # noqa: BLE001
                pass
        self._builtin_backup.clear()
        # 恢复 DB-API connect
        for mod, orig in self._dbapi_backup:
            try:
                mod.connect = orig
            except Exception:  # noqa: BLE001
                pass
        self._dbapi_backup.clear()
        # 从 meta_path 移除
        sys.meta_path = [m for m in sys.meta_path if m is not self]
        self._installed = False
        self._wrapper_cache.clear()
        self._originals.clear()
        logger.info("Import Hook 已卸载")

    # ------------------------------------------------------------------
    # 原函数登记
    # ------------------------------------------------------------------
    def _register_builtin_originals(self) -> None:
        """把危险内建函数登记进原函数表。"""
        for name in BUILTIN_SINKS:
            obj = getattr(builtins, name, None)
            if callable(obj) and id(obj) not in self._originals:
                self._originals[id(obj)] = (name, obj)

    def _register_carrier_originals(self) -> None:
        """把承载对象(模块/类)的危险属性登记进原函数表（惰性 import/解析）。"""
        for key, attrs in CARRIER_SINKS.items():
            obj = self._resolve_carrier(key)
            if obj is None:
                logger.debug("承载对象 %s 不可用，跳过其打点", key)
                continue
            for attr in attrs:
                fn = getattr(obj, attr, None)
                # 只登记"函数/内建"为可替换原函数；类不做整体替换（避免破坏子类化，
                # 见 _patch_carriers 对类只补 __init__）
                if callable(fn) and not isinstance(fn, type) and id(fn) not in self._originals:
                    self._originals[id(fn)] = (attr, fn)

    @staticmethod
    def _resolve_carrier(key: str) -> Any:
        """把 'mod' 或 'mod.Cls' 解析成最终对象。

        :param key: 点路径（首段必须是 importable 模块）。
        :return: 目标对象；失败返回 None。
        """
        # 先尝试整体作为模块导入（处理 lxml.etree / urllib.request / xml.etree.ElementTree
        # 这类父包未暴露子模块属性的情况；旧实现 getattr(lxml, "etree") 为 None 导致漏打点）
        try:
            return importlib.import_module(key)
        except Exception:  # noqa: BLE001
            pass
        parts = key.split(".")
        try:
            obj: Any = importlib.import_module(parts[0])
        except Exception:  # noqa: BLE001
            return None
        for p in parts[1:]:
            obj = getattr(obj, p, None)
            if obj is None:
                return None
        return obj

    # ------------------------------------------------------------------
    # 三层打点
    # ------------------------------------------------------------------
    def _patch_builtins(self) -> None:
        """第一层：直接替换 builtins 中的 eval/exec/compile/open。"""
        for name in BUILTIN_SINKS:
            orig = getattr(builtins, name, None)
            if not callable(orig):
                continue
            if name not in self._builtin_backup:
                self._builtin_backup[name] = orig
            setattr(builtins, name, self._wrap(name, orig))

    def _patch_carriers(self) -> None:
        """第二层：替换承载对象（os/subprocess/sqlite3.Cursor/…）上的危险属性。"""
        for key, attrs in CARRIER_SINKS.items():
            obj = self._resolve_carrier(key)
            if obj is None:
                continue
            backup = self._carrier_backup.setdefault(key, {})
            for attr in attrs:
                orig = getattr(obj, attr, None)
                if not callable(orig):
                    continue
                try:
                    if isinstance(orig, type):
                        # 类：保留类身份；优先包装自有 __init__；无自有 __init__ 时
                        # 包装自有 __new__（如 jinja2.Template）；两者都无则跳过，
                        # 否则会把 object.__init__ 当入口导致 TypeError。
                        _own = getattr(orig, "__dict__", {})
                        if "__init__" in _own:
                            init = orig.__init__
                            backup.setdefault(f"{attr}.__init__", init)
                            setattr(orig, "__init__", self._wrap(attr, init))
                        elif "__new__" in _own:
                            new_desc = _own.get("__new__")
                            new_fn = getattr(orig, "__new__")
                            backup.setdefault(f"{attr}.__new__", new_desc)
                            setattr(orig, "__new__", staticmethod(self._wrap(attr, new_fn)))
                        else:
                            continue
                    else:
                        backup.setdefault(attr, orig)
                        setattr(obj, attr, self._wrap(attr, orig))
                except (AttributeError, TypeError) as exc:
                    logger.debug("打点 %s.%s 失败：%s", key, attr, exc)

    @staticmethod
    def _real_module_importable(name: str) -> bool:
        """只检查真实安装的模块是否存在（不走含缺包桩的 meta_path，避免伪造驱动）。"""
        import importlib.machinery as _mach
        if name in sys.modules:
            return True
        if "." in name:
            top = name.split(".", 1)[0]
            if top not in sys.modules and _mach.PathFinder.find_spec(top) is None:
                return False
            try:
                importlib.import_module(top)
            except Exception:  # noqa: BLE001
                return False
            parent = sys.modules.get(top)
            return _mach.PathFinder.find_spec(
                name, getattr(parent, "__path__", None)) is not None
        return _mach.PathFinder.find_spec(name) is not None

    def _patch_dbapi_connect(self) -> None:
        """包装 DB-API 驱动的 connect 返回代理连接（拦截 execute 等 SQL sink）。"""
        for mod_name in _DBAPI_MODULES:
            try:
                if not self._real_module_importable(mod_name):
                    continue
                mod = importlib.import_module(mod_name)
            except Exception:  # noqa: BLE001
                continue
            orig = getattr(mod, "connect", None)
            if not callable(orig) or any(m is mod for m, _ in self._dbapi_backup):
                continue
            finder = self

            def _connect(*args: Any, __orig: Any = orig, **kwargs: Any) -> _DbapiProxy:
                return _DbapiProxy(__orig(*args, **kwargs), finder)

            try:
                mod.connect = _connect
                self._dbapi_backup.append((mod, orig))
            except (AttributeError, TypeError):
                continue

    def _patch_already_loaded(self) -> None:
        """第三层（兜底）：扫描 sys.modules，替换已绑定危险函数的模块属性。"""
        for mod_name, module in list(sys.modules.items()):
            if self._is_own_module(mod_name):
                continue
            try:
                self._patch_module_object(module, mod_name)
            except Exception:  # noqa: BLE001
                continue

    def _patch_module_object(self, module: Any, mod_name: str) -> None:
        """把模块内"值即危险原函数"的属性替换为包装器（identity 判断）。"""
        for attr, val in list(vars(module).items()):
            if not callable(val):
                continue
            entry = self._originals.get(id(val))
            if entry is not None:
                sink_name, _orig = entry
                try:
                    setattr(module, attr, self._wrap(sink_name, val))
                except (AttributeError, TypeError):
                    continue

    # ------------------------------------------------------------------
    # 包装器工厂
    # ------------------------------------------------------------------
    def _wrap(self, sink_name: str, orig: Any) -> Any:
        """为原函数构造打点包装器（同一原函数缓存一份）。

        :param sink_name: sink 名（system / Popen / eval ...）。
        :param orig: 原始可调用对象。
        :return: 包装函数。
        """
        cached = self._wrapper_cache.get(id(orig))
        if cached is not None:
            return cached
        tracker = self.tracker_a
        checker = self.checker_b
        policy_obj = self.policy
        enabled = self.enabled_sinks

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 未启用该 sink 时直通（open 等默认关闭以降低噪音）
            if sink_name in enabled and not _is_foreign_client_call(sink_name, args):
                stack = _capture_app_stack()
                c_file = stack[0][0] if stack else ""
                c_line = stack[0][1] if stack else 0
                # 轨道A：无差别记录调用
                try:
                    tracker.record_sink(sink_name, args, kwargs, module=c_file, line=c_line,
                                        stack=stack)
                except Exception:  # noqa: BLE001
                    pass
                # 轨道B：污点检测
                try:
                    checker.check_at_sink(sink_name, args, kwargs, module=c_file, line=c_line,
                                          stack=stack)
                except Exception:  # noqa: BLE001
                    pass
                # 类别化断言 oracle（如 weak_hash：弱算法策略违规）
                if policy_obj is not None:
                    try:
                        policy_obj.check(sink_name, args, kwargs, module=c_file, line=c_line,
                                         stack=stack)
                    except Exception:  # noqa: BLE001
                        pass
            try:
                return orig(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                # 网络 sink 失败（沙箱断网/外部服务不可达）：返回占位响应让应用继续执行后续 sink；
                # 证据在调用原函数前已记录。异步函数异常发生在 await 时，这里不拦（交由调用方）。
                try:
                    import inspect as _inspect
                    _is_async = _inspect.iscoroutinefunction(orig)
                except Exception:  # noqa: BLE001
                    _is_async = False
                if (not _is_async and sink_name in _NETWORK_SINKS
                        and _is_network_error(exc)):
                    logger.info("网络 sink %s 调用失败（%s），返回沙箱占位响应以继续执行",
                                sink_name, type(exc).__name__)
                    return _MockHTTPResponse()
                raise

        # 尽量保留元信息（便于栈回溯可读）
        wrapper.__name__ = getattr(orig, "__name__", sink_name)
        wrapper.__qualname__ = getattr(orig, "__qualname__", sink_name)
        wrapper.__wrapped__ = orig          # type: ignore[attr-defined]
        wrapper.__opensoft_sink__ = sink_name  # type: ignore[attr-defined]
        self._wrapper_cache[id(orig)] = wrapper
        return wrapper

    # ------------------------------------------------------------------
    # Finder 协议（py2 legacy 风格 find_module / load_module + py3 find_spec）
    # ------------------------------------------------------------------
    def _is_target(self, fullname: str) -> bool:
        """是否属于需要拦截的目标模块（allowed_prefixes 或位于 patch_root 内）。"""
        if any(fullname == p or fullname.startswith(p + ".") for p in self.allowed_prefixes):
            return True
        # 按文件归属判断：需要解析路径，成本高；前缀判断为主，此处保守返回 False
        return False

    def find_module(self, fullname: str, path: Optional[str] = None) -> Any:
        """Legacy Finder 协议：命中目标返回 self，否则 None。

        :param fullname: 模块全名。
        :param path: 父包路径（可为 None）。
        :return: self / None。
        """
        return self if self._is_target(fullname) else None

    def load_module(self, fullname: str) -> ModuleType:
        """Legacy 加载器：加载模块后做属性打点（兜底）。"""
        module = importlib.import_module(fullname)
        self._patch_module_object(module, fullname)
        return module

    def find_spec(self, fullname: str, path=None, target: Optional[ModuleType] = None):
        """Python3 Finder 协议：对目标模块返回"exec 后打点"的 spec。

        非目标模块返回 None 交回正常 import。
        """
        if not self._is_target(fullname):
            return None
        try:
            spec = importlib.util.find_spec(fullname)   # noqa: PLC0415
        except Exception:  # noqa: BLE001
            return None
        if spec is None or spec.loader is None:
            return None
        loader = spec.loader

        class _PatchingLoader:
            """薄包装：exec_module 完成后对该模块属性打点。"""

            def __init__(self, underlying: Any, hook: "SinkPatcherFinder") -> None:
                self.underlying = underlying
                self._hook = hook

            def create_module(self, spec_: Any) -> Any:
                return self.underlying.create_module(spec_) \
                    if hasattr(self.underlying, "create_module") else None

            def exec_module(self, module: ModuleType) -> None:
                self.underlying.exec_module(module)
                try:
                    self._hook._patch_module_object(module, fullname)
                except Exception:  # noqa: BLE001
                    pass

            def __getattr__(self, item: str) -> Any:
                return getattr(self.underlying, item)

        spec.loader = _PatchingLoader(loader, self)  # type: ignore[assignment]
        return spec

    # ------------------------------------------------------------------
    @staticmethod
    def _is_own_module(fullname: str) -> bool:
        """跳过本系统自己的模块，避免把打点器自身也打了。"""
        return (fullname == "modules"
                or fullname.startswith("modules.")
                or fullname.startswith("opensoft")
                or fullname in ("__main__", "builtins"))
