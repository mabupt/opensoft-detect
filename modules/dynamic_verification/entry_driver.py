"""应用入口驱动（entry_driver）。

让模块4 能对真实 Web 应用做端到端动态探针：

- 对**自包含 Flask 应用**（``app = Flask(__name__)``，无外部 DB/服务）：
  在沙箱内 import 该应用并驱动其路由：
  1) **先 install() 三层补丁**，再 import 应用模块；
  2) 开启 **source 注入兜底**：包装 werkzeug ``MultiDict.get``，使视图读到的
     request 参数返回 :class:`TaintedString`（对应规格"标记总在传递被清洗时，
     在 source 点直接注入标记"的兜底）；
  3) 用 Flask ``test_client`` 逐个命中路由并携带污点载荷（含可触发反序列化
     sink 的 pickle 载荷），观察轨道A/轨道B；
  4) 结尾打印一行 JSON 双轨计数供宿主机解析。
- **Django / 依赖复杂的应用**：暂不内置驱动，返回 reason 交由 runner 降级。

双轨语义：A=真实 HTTP 路径确实执行到了 sink；B=source 注入的标记到达 sink。
双轨同真 => 外部输入确实流到危险 sink（confirmed 的判据）。
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Optional

from models import Finding
from modules.dynamic_verification.sandbox import (OUTSIDE_TARGET_MOUNT,
                                                  container_root_for)

logger = logging.getLogger("opensoft_detect.dynamic_verification.entry_driver")

#: Flask 应用标记（Flask(__name__) 或 Flask("name")）
_FLASK_MARKER = re.compile(r"Flask\(\s*")
#: connexion（OpenAPI）包装的 Flask 应用标记：connexion.App(...) 底层持有 Flask app
_CONNEXION_MARKER = re.compile(r"connexion\.App\s*\(|from\s+connexion\s+import\s+App")


def _is_flask_app_source(text: str) -> bool:
    """文件是否定义 Flask 应用或 connexion.OpenAPI 包装的 Flask 应用。"""
    if _FLASK_MARKER.search(text):
        return True
    if _CONNEXION_MARKER.search(text) and "flask" in text.lower():
        return True
    return False

#: 探针脚本模板（@@FILE@@ 会被替换为应用文件绝对路径；避免 f-string 大括号地狱）
_FLASK_PROBE_TEMPLATE = r'''import sys, os, io, base64, json, importlib.util

# ---- 0) 路径 + 先装三层补丁（早于 import 目标代码）----
WORKSPACE = "/workspace"
if WORKSPACE not in sys.path:
    sys.path.insert(0, WORKSPACE)

from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()   # 缺包兜底：真实库缺失时伪造占位模块，保证应用能起来
from modules.dynamic_verification.import_hook import SinkPatcherFinder
from modules.dynamic_verification.track_a import SinkCallTracker
from modules.dynamic_verification.track_b import (TaintChecker, TaintedString,
                                                  TaintedBytes)
from modules.dynamic_verification.policy import PolicyChecker
from modules.dynamic_verification.evidence import collect_evidence
import modules.dynamic_verification.stubs as _stubs

ta, tb = SinkCallTracker(), TaintChecker()
pc = PolicyChecker()
finder = SinkPatcherFinder(ta, tb, policy=pc)
finder.install()

# 注册内容水印令牌（str 拼接会让对象标记丢失，令牌子串可存活到 sink）
tb.add_canary("__OSD_CANARY_7f3a__")

# ---- 1) source 注入兜底：request 取值返回 TaintedString ----
try:
    import werkzeug.datastructures as _wd
    _orig_get = _wd.MultiDict.get
    def _tainted_get(self, key, default=None, type=None):
        val = _orig_get(self, key, default=default, type=type)
        # 仅对携带探针 canary 的请求值打污点标记：避免把服务端自写 cookie/session 等
        # （同样经 MultiDict.get 读取）误判为攻击者可控输入；普通值仍靠 canary 内容水印检测。
        if isinstance(val, str) and "__OSD_CANARY_7f3a__" in val:
            return TaintedString(val, source="request:" + str(key))
        return val
    _wd.MultiDict.get = _tainted_get
except Exception:
    pass

# ---- 1b) 传播层：base64 编解码保留污点标记（避免在解码处被清洗）----
try:
    import base64 as _b64
    _b64d = _b64.b64decode
    _b64e = _b64.b64encode
    def _prop_decode(s, *a, **kw):
        r = _b64d(s, *a, **kw)
        if isinstance(s, (TaintedString, TaintedBytes)):
            return TaintedBytes(r, source="base64.decode")
        return r
    def _prop_encode(s, *a, **kw):
        r = _b64e(s, *a, **kw)
        if isinstance(s, (TaintedString, TaintedBytes)):
            return TaintedString(r.decode("ascii"), source="base64.encode")
        return r
    _b64.b64decode = _prop_decode
    _b64.b64encode = _prop_encode
except Exception:
    pass

# ---- 2) import 目标应用模块 ----
_mod_path = @@FILE@@
# 以应用目录为 cwd 与 sys.path 起点（Blueprint 应用常见 `from app import app` / 相对文件）
_app_dir = os.path.dirname(_mod_path)
if _app_dir and os.path.isdir(_app_dir):
    os.chdir(_app_dir)
    if _app_dir not in sys.path:
        sys.path.insert(0, _app_dir)
# 探针通用做法：绕过 flask_login 的登录守卫，使受保护路由的 sink 也能被执行到
try:
    import flask_login as _fl
    import flask_login.utils as _flu
    class _ProbeUser:
        id = 1; is_authenticated = True; is_active = True; is_anonymous = False
        def get_id(self): return "1"
        def __getattr__(self, _name): return None
    _fl.login_required = lambda f=None, **kw: (f if f is not None else (lambda g: g))
    _flu._get_user = lambda: _ProbeUser()
    try:
        import flask_login.login_manager as _flm
        def _probe_load_user(self, *a, **kw):
            from flask import g as _flg
            _flg._login_user = _ProbeUser()
            return _flg._login_user
        _flm.LoginManager._load_user = _probe_load_user
    except Exception:
        pass
except Exception:
    pass
# 禁用模块级 app.run(...)（部分脚本式 Flask 项目在 import 时直接起服务，会卡住/报错）
try:
    import flask as _flask_mod
    _flask_mod.Flask.run = lambda self, *a, **kw: None
except Exception:
    pass
# 以真实模块名/包名载入（否则 `from app import app` 会二次导入；包内相对导入也会失败）
_mod_name = os.path.splitext(os.path.basename(_mod_path))[0]
_mod = None
_pkg_err = ""
try:
    _is_pkg_init = os.path.basename(_mod_path) == "__init__.py"
    if _is_pkg_init and os.path.isfile(os.path.join(_app_dir, "__init__.py")):
        _parent_dir = os.path.dirname(_app_dir)
        if _parent_dir and _parent_dir not in sys.path:
            sys.path.insert(0, _parent_dir)
        _pkg_name = os.path.basename(_app_dir)
        _mod = importlib.import_module(_pkg_name)
        _mod_name = _pkg_name
    elif os.path.isfile(os.path.join(_app_dir, "__init__.py")):
        _parent_dir = os.path.dirname(_app_dir)
        if _parent_dir and _parent_dir not in sys.path:
            sys.path.insert(0, _parent_dir)
        _pkg_name = os.path.basename(_app_dir)
        _mod = importlib.import_module(_pkg_name + "." + _mod_name)
except Exception as _pe:
    _mod = None
    import traceback as _tb2
    _pkg_err = (str(_pe)[:200] + " | " + _tb2.format_exc()[-500:])[:800]
if _mod is None:
    _existing = sys.modules.get(_mod_name)
    if _existing is not None and getattr(_existing, "__file__", None) \
            and os.path.abspath(_existing.__file__) == os.path.abspath(_mod_path):
        _mod = _existing
    else:
        if _existing is not None:
            _mod_name = "_probe_" + _mod_name
        _spec = importlib.util.spec_from_file_location(_mod_name, _mod_path)
        _mod = importlib.util.module_from_spec(_spec)
        sys.modules[_mod_name] = _mod
        try:
            _spec.loader.exec_module(_mod)
        except Exception as _e:
            import traceback as _tb
            print(json.dumps({"error": "import_failed",
                              "detail": (str(_e)[:300] + " | " + _tb.format_exc()[-700:]
                                         + (" || pkg: " + _pkg_err if _pkg_err else ""))[:1500]}))
            sys.exit(0)

# ---- 3) 找 Flask 实例并驱动路由（兼容 connexion.App 等 .app 包装）----
def _find_flask_app(_m):
    _cands = []
    for _n in ("app", "vuln_app", "application"):
        _v = getattr(_m, _n, None)
        if _v is not None:
            _cands.append(_v)
    _cands.extend(vars(_m).values())
    for _v in _cands:
        try:
            if hasattr(_v, "test_client") and hasattr(_v, "url_map"):
                return _v
            _w = getattr(_v, "app", None)
            if _w is not None and hasattr(_w, "test_client") and hasattr(_w, "url_map"):
                return _w
        except Exception:
            continue
    return None
_app = _find_flask_app(_mod)
out = {"track_a": 0, "track_b": 0, "routes_tried": 0}
if _app is None or not hasattr(_app, "test_client"):
    print(json.dumps({"error": "no_flask_app", "detail": "未找到 Flask app 实例"}))
    sys.exit(0)

# 通用认证装饰器绕过：@functools.wraps 包装的视图（如自定义 token_required）解开到原函数，
# 并为缺失的必需参数（如 current_user）注入占位对象——模拟已认证用户访问受保护路由。
class _ProbeDummy:
    def __init__(self, *a, **kw):
        self.id = 1
        self.is_authenticated = True
        self.is_active = True
        self.is_anonymous = False
        self.is_admin = True
        self.username = "probe"
        self.email = "probe@example.com"
    def __getattr__(self, _n):
        return _ProbeDummy()
    def __bool__(self):
        return True
    def __int__(self):
        return 1
    def __str__(self):
        return "probe"
    def __call__(self, *a, **kw):
        return _ProbeDummy()
try:
    import inspect as _inspect
    for _ep, _view in list(_app.view_functions.items()):
        _raw = _view
        _seen = set()
        while hasattr(_raw, "__wrapped__") and id(_raw) not in _seen:
            _seen.add(id(_raw))
            _raw = _raw.__wrapped__
        if _raw is _view:
            continue
        try:
            _params = _inspect.signature(_raw).parameters
        except Exception:
            _params = {}
        def _make_view(_fn=_raw, _ps=_params):
            def _view_proxy(**kw):
                call_kw = {}
                for _n, _p in _ps.items():
                    if _n in ("self", "cls"):
                        continue
                    if _n in kw:
                        call_kw[_n] = kw[_n]
                    elif _p.kind in (_p.POSITIONAL_OR_KEYWORD, _p.KEYWORD_ONLY) \
                            and _p.default is _p.empty:
                        call_kw[_n] = _ProbeDummy()
                return _fn(**call_kw)
            return _view_proxy
        _app.view_functions[_ep] = _make_view()
except Exception:
    pass

_client = _app.test_client()
PARAMS = @@PARAMS@@
COOKIES = @@COOKIES@@
JSON_BODY = @@JSON_BODY@@
REQ_KEYS = @@REQ_KEYS@@
SESSION_KEYS = @@SESSION_KEYS@@
MAX_ROUTES = @@MAX_ROUTES@@
REPLAY = @@REPLAY@@
_REQS = []
_JB = {str(k): str(v) for k, v in (JSON_BODY or {}).items()}
_RK = {"query": list((REQ_KEYS or {}).get("query") or []),
       "form": list((REQ_KEYS or {}).get("form") or []),
       "files": list((REQ_KEYS or {}).get("files") or [])}
_JSON_DEFAULT = {"target": "__OSD_CANARY_7f3a__", "host": "__OSD_CANARY_7f3a__",
    "domain": "__OSD_CANARY_7f3a__", "url": "http://127.0.0.1:1/__OSD_CANARY_7f3a__",
    "cmd": "__OSD_CANARY_7f3a__; id", "command": "__OSD_CANARY_7f3a__; id",
    "q": "__OSD_CANARY_7f3a__", "name": "__OSD_CANARY_7f3a__",
    "username": "__OSD_CANARY_7f3a__", "password": "__OSD_CANARY_7f3a__",
    "search": "__OSD_CANARY_7f3a__", "query": "__OSD_CANARY_7f3a__",
    "input": "__OSD_CANARY_7f3a__", "file": "__OSD_CANARY_7f3a__",
    "filename": "__OSD_CANARY_7f3a__", "path": "../../__OSD_CANARY_7f3a__",
    "template": "{{7*7}}__OSD_CANARY_7f3a__", "code": "__OSD_CANARY_7f3a__",
    "xml": "<a>__OSD_CANARY_7f3a__</a>", "additional_args": "__OSD_CANARY_7f3a__ -T4",
    "scan_type": "-sCV", "ports": "__OSD_CANARY_7f3a__", "ip": "__OSD_CANARY_7f3a__"}
def _val_for_key(_k):
    _kl = str(_k).lower()
    _C = "__OSD_CANARY_7f3a__"
    if _kl.endswith(("_url", "url", "_uri", "uri")) or "endpoint" in _kl:
        return "http://127.0.0.1:1/" + _C
    if "cmd" in _kl or "command" in _kl or "host" in _kl:
        return _C + "; id"
    if "template" in _kl or "fragment" in _kl:
        return "{{7*7}}" + _C
    if _kl in ("file", "filename", "filepath", "path") or _kl.endswith(("_file", "_filename", "_path")):
        return "../../" + _C
    return _C
_COOKIES = {str(k): str(v) for k, v in (COOKIES or {}).items()}
_cookie_hdr = "; ".join(f"{k}={v}" for k, v in _COOKIES.items())
_hdrs = {"Cookie": _cookie_hdr} if _cookie_hdr else {}
def _set_cookies(_cks):
    for _ck, _cv in (_cks or {}).items():
        try:
            _client.set_cookie(_ck, _cv)
        except TypeError:
            try:
                _client.set_cookie("localhost", _ck, _cv)
            except Exception:
                pass
        except Exception:
            pass
_set_cookies(_COOKIES)
try:
    if SESSION_KEYS:
        with _client.session_transaction() as _ss:
            for _sk, _sv in dict(SESSION_KEYS).items():
                _ss[_sk] = _sv
except Exception:
    pass
# 预构造载荷：若模块定义 User 之类，则给反序列化端点一个合法 pickle 载荷
_payload = None
try:
    import pickle as _pk
    _user_cls = getattr(_mod, "User", None)
    if _user_cls is not None:
        _payload = base64.b64encode(_pk.dumps(_user_cls("probe", False))).decode()
except Exception:
    pass

_rules = []
def _do_call(_m, _p, _kind, _params, _headers, _files=None):
    if _m == "GET":
        return _client.get(_p, query_string=_params, headers=_headers)
    if _m == "DELETE":
        return _client.delete(_p, query_string=_params, headers=_headers)
    _fn = getattr(_client, _m.lower(), None) or _client.post
    if _kind == "json":
        return _fn(_p, json=_params, headers=_headers)
    if _files:
        _d2 = dict(_params or {})
        _d2.update(_files)
        return _fn(_p, data=_d2, content_type="multipart/form-data", headers=_headers)
    return _fn(_p, data=_params, headers=_headers)
if REPLAY:
    _r = REPLAY
    _p = str(_r.get("route") or "/")
    _m = str(_r.get("method") or "GET").upper()
    _params = dict(_r.get("params") or {})
    _rcookies = {str(k): str(v) for k, v in (_r.get("cookies") or {}).items()}
    _set_cookies(_rcookies)
    _rh = {"Cookie": "; ".join(f"{k}={v}" for k, v in _rcookies.items())} if _rcookies else {}
    _rfiles = {str(k): (io.BytesIO(b"__OSD_CANARY_7f3a__"), str(v))
               for k, v in (_r.get("files") or {}).items()}
    ta.current_route = {"route": _p, "method": _m}
    tb.current_route = ta.current_route
    pc.current_route = ta.current_route
    try:
        _kind = str(_r.get("kind") or "")
        out["routes_tried"] = 1
        _rq = {"route": _p, "method": _m,
               "kind": _kind or ("form" if _m in ("POST", "PUT", "PATCH", "DELETE") else "query"),
               "params": _params}
        if _rcookies:
            _rq["cookies"] = _rcookies
        if _rfiles:
            _rq["files"] = {k: v[1] for k, v in _rfiles.items()}
        _REQS.append(_rq)
        _do_call(_m, _p, _kind, _params, _rh, _rfiles)
    except Exception:
        pass
else:
    _rules = list(_app.url_map.iter_rules())
for _rule in _rules:
    if out["routes_tried"] >= MAX_ROUTES:
        break
    allowed = sorted(_rule.methods & {"GET", "POST", "PUT", "PATCH", "DELETE"})
    if not allowed:
        continue
    _path = _rule.rule
    # 路径参数填值
    for _conv in list(_rule.arguments):
        _path = _path.replace("<int:" + _conv + ">", "1").replace("<" + _conv + ">", "x")
    for _m in allowed:
        ta.current_route = {"route": _path, "method": _m}
        tb.current_route = ta.current_route
        pc.current_route = ta.current_route
        try:
            if _m == "GET" or _m == "DELETE":
                _qs = {"id": "1", "name": "x", "cmd": "__OSD_CANARY_7f3a__",
                       "url": "http://127.0.0.1:1/",
                       "search": "__OSD_CANARY_7f3a__",
                       "username": "__OSD_CANARY_7f3a__",
                       "password": "__OSD_CANARY_7f3a__",
                       "q": "__OSD_CANARY_7f3a__",
                       "query": "__OSD_CANARY_7f3a__",
                       "input": "__OSD_CANARY_7f3a__",
                       "file": "__OSD_CANARY_7f3a__",
                       "filename": "__OSD_CANARY_7f3a__",
                       "path": "__OSD_CANARY_7f3a__",
                       "template": "__OSD_CANARY_7f3a__",
                       "code": "__OSD_CANARY_7f3a__",
                       "xml": "<a>__OSD_CANARY_7f3a__</a>"}
                for _k in _RK["query"]:
                    _qs[str(_k)] = _val_for_key(_k)
                _qs.update(PARAMS or {})
                _rq = {"route": _path, "method": _m, "kind": "query",
                       "params": {str(_k): str(_v) for _k, _v in _qs.items()}}
                if _COOKIES:
                    _rq["cookies"] = dict(_COOKIES)
                _REQS.append(_rq)
                _do_call(_m, _path, "query", _qs, _hdrs)
            elif _JB:
                _jb = dict(_JB)
                _jb.update(PARAMS or {})
                _rq = {"route": _path, "method": _m, "kind": "json",
                       "params": {str(_k): str(_v) for _k, _v in _jb.items()}}
                if _COOKIES:
                    _rq["cookies"] = dict(_COOKIES)
                _REQS.append(_rq)
                _do_call(_m, _path, "json", _jb, _hdrs)
            else:
                _form = {"username": "probe", "serialized_data": _payload or "x",
                         "comment": "x", "name": "x", "val": "x",
                         "target": "__OSD_CANARY_7f3a__", "host": "__OSD_CANARY_7f3a__",
                         "domain": "__OSD_CANARY_7f3a__", "command": "__OSD_CANARY_7f3a__; id",
                         "password": "__OSD_CANARY_7f3a__",
                         "search": "__OSD_CANARY_7f3a__",
                         "q": "__OSD_CANARY_7f3a__",
                         "url": "http://127.0.0.1:1/",
                         "template": "__OSD_CANARY_7f3a__",
                         "code": "__OSD_CANARY_7f3a__",
                         "filename": "__OSD_CANARY_7f3a__",
                         "cmd": "__OSD_CANARY_7f3a__",
                         "xml": "<a>__OSD_CANARY_7f3a__</a>"}
                for _k in _RK["form"]:
                    _form[str(_k)] = _val_for_key(_k)
                _form.update(PARAMS or {})
                _files = None
                if _RK["files"]:
                    _files = {str(_k): (io.BytesIO(b"__OSD_CANARY_7f3a__"),
                                        "../../__OSD_CANARY_7f3a__.txt")
                              for _k in _RK["files"]}
                _rq = {"route": _path, "method": _m, "kind": "form",
                       "params": {str(_k): str(_v) for _k, _v in _form.items()}}
                if _COOKIES:
                    _rq["cookies"] = dict(_COOKIES)
                if _files:
                    _rq["files"] = {k: v[1] for k, v in _files.items()}
                _REQS.append(_rq)
                _b_before = tb.hit_count(); _p_before = pc.hit_count()
                _resp = _do_call(_m, _path, "form", _form, _hdrs, _files)
                _form_hit = (tb.hit_count() > _b_before or pc.hit_count() > _p_before)
                # 表单不被接受（JSON API 端点）：回退 JSON 通用载荷；仅当表单请求
                # 没有触发任何污点/策略证据时，才把记录的 PoC 请求替换为 JSON
                # （否则保留真正触发证据的表单请求，避免复验失败）。
                if _resp is not None and int(getattr(_resp, "status_code", 200)) >= 400:
                    _jbd = dict(_JSON_DEFAULT)
                    _jbd.update(PARAMS or {})
                    _rq2 = {"route": _path, "method": _m, "kind": "json",
                            "params": {str(_k): str(_v) for _k, _v in _jbd.items()}}
                    if _COOKIES:
                        _rq2["cookies"] = dict(_COOKIES)
                    if _form_hit:
                        _do_call(_m, _path, "json", _jbd, _hdrs)
                    else:
                        _REQS[-1] = _rq2
                        _do_call(_m, _path, "json", _jbd, _hdrs)
            out["routes_tried"] += 1
        except Exception:
            pass

out["track_a"] = ta.call_count()
out["track_b"] = tb.hit_count()
out["policy"] = pc.hit_count()
out["policy_samples"] = pc.hits()[:3]
out["evidence"] = collect_evidence(ta, tb, pc)
out["stubbed"] = sorted({s for s in _stubs.STUBBED if not s.endswith(".__path__")})[:50]
out["request_params"] = PARAMS or {}
out["requests"] = _REQS
print(json.dumps(out))
'''

#: Django 探针模板（@@SETTINGS@@ -> settings 模块名；@@ROOT@@ -> 容器内项目根）
_DJANGO_PROBE_TEMPLATE = r'''import sys, os, base64, json

WORKSPACE = "/workspace"
_ROOT = @@ROOT@@
if WORKSPACE not in sys.path:
    sys.path.insert(0, WORKSPACE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
if os.path.isdir(_ROOT):
    os.chdir(_ROOT)   # /workspace 只读；相对路径文件（如 app.log/db）落到可写副本根

# 预构建镜像内的依赖桩目录（如 django_heroku no-op）
for _s in ("/tmp/stubs",):
    if _s not in sys.path and os.path.isdir(_s):
        sys.path.insert(0, _s)

from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()   # 缺包兜底：真实库缺失时伪造占位模块，保证应用能起来
from modules.dynamic_verification.import_hook import SinkPatcherFinder
from modules.dynamic_verification.track_a import SinkCallTracker
from modules.dynamic_verification.track_b import (TaintChecker, TaintedString,
                                                  TaintedBytes)
from modules.dynamic_verification.policy import PolicyChecker
from modules.dynamic_verification.evidence import collect_evidence
import modules.dynamic_verification.stubs as _stubs

ta, tb = SinkCallTracker(), TaintChecker()
pc = PolicyChecker()
finder = SinkPatcherFinder(ta, tb, policy=pc)
finder.install()

# 注册内容水印令牌（Django 场景同理）
tb.add_canary("__OSD_CANARY_7f3a__")

# source 注入 + base64 传播（同 Flask 探针）
try:
    import werkzeug.datastructures as _wd
    _o = _wd.MultiDict.get
    def _g(self, key, default=None, type=None):
        v = _o(self, key, default=default, type=type)
        return TaintedString(v, source="request:" + str(key)) if isinstance(v, str) else v
    _wd.MultiDict.get = _g
except Exception:
    pass
try:
    import base64 as _b64
    _bd = _b64.b64decode
    def _pd(s, *a, **kw):
        r = _bd(s, *a, **kw)
        return TaintedBytes(r, "b64") if isinstance(s, (TaintedString, TaintedBytes)) else r
    _b64.b64decode = _pd
except Exception:
    pass

# Django 初始化（settings 已在检测阶段定位）
os.environ.setdefault("DJANGO_SETTINGS_MODULE", @@SETTINGS@@)
try:
    import django
    django.setup()
    # test_client 用 testserver 主机名；工程 ALLOWED_HOSTS 未必包含，宽松追加
    from django.conf import settings as _dj_settings
    for _h in ("testserver", "localhost", "127.0.0.1"):
        if _h not in _dj_settings.ALLOWED_HOSTS:
            _dj_settings.ALLOWED_HOSTS.append(_h)
except Exception as _e:
    print(json.dumps({"error": "django_setup_failed", "detail": str(_e)[:500]}))
    sys.exit(0)

# Django 的 request.GET/POST 是 django.http.QueryDict，需单独包装
try:
    from django.http import QueryDict
    _oq = QueryDict.get
    def _qget(self, key, default=None):
        v = _oq(self, key, default=default)
        return TaintedString(v, source="request:" + str(key)) if isinstance(v, str) else v
    QueryDict.get = _qget
except Exception:
    pass

from django.urls import URLPattern, URLResolver
from django.test import Client
import re as _re

client = Client()
paths = []

def _walk(patterns, prefix=""):
    for p in patterns:
        if isinstance(p, URLResolver):
            _walk(getattr(p, "url_patterns", []), prefix + str(p.pattern))
        elif isinstance(p, URLPattern):
            full = prefix + str(p.pattern)
            full = _re.sub(r"<[^>]+>", "x", full)
            if not full.startswith("/"):
                full = "/" + full
            if full not in paths:
                paths.append(full)

try:
    from django.urls import get_resolver
    _walk(get_resolver().url_patterns)
except Exception as _e:
    print(json.dumps({"error": "url_walk_failed", "detail": str(_e)[:300]}))
    sys.exit(0)

MAX_ROUTES = @@MAX_ROUTES@@
out = {"track_a": 0, "track_b": 0, "routes_tried": 0}
for _path in paths:
    if out["routes_tried"] >= MAX_ROUTES:
        break
    for _m in ("GET", "POST"):
        ta.current_route = {"route": _path, "method": _m}
        tb.current_route = ta.current_route
        pc.current_route = ta.current_route
        try:
            if _m == "GET":
                client.get(_path, {"cmd": "__OSD_CANARY_7f3a__", "name": "x", "id": "1",
                                   "url": "http://127.0.0.1:1/"})
            else:
                client.post(_path, {"username": "x", "cmd": "__OSD_CANARY_7f3a__", "name": "x",
                                    "comment": "x", "data": "x"})
            out["routes_tried"] += 1
        except Exception:
            pass

out["track_a"] = ta.call_count()
out["track_b"] = tb.hit_count()
out["policy"] = pc.hit_count()
out["policy_samples"] = pc.hits()[:3]
out["evidence"] = collect_evidence(ta, tb, pc)
out["stubbed"] = sorted({s for s in _stubs.STUBBED if not s.endswith(".__path__")})[:50]
print(json.dumps(out))
'''


#: Django 真 HTTP 探针模板（同进程 WSGI 起服 + 会话 + 免 CSRF + 按视图路由打点）
#: 占位：@@ROOT@@(容器内工程根) / @@SETTINGS@@ / @@FUNC@@(视图函数名) / @@ROUTES@@(JSON 路径表)
_DJANGO_HTTP_PROBE_TEMPLATE = r'''import sys, os, json, io, base64, threading, time

WORKSPACE = "/workspace"
_ROOT = @@ROOT@@
for _p in (WORKSPACE, _ROOT, "/tmp/stubs"):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)
if os.path.isdir(_ROOT):
    os.chdir(_ROOT)   # /workspace 只读；相对路径文件（app.log/sqlite 等）落到可写副本根

# 依赖桩（仅当真实包缺失时注入；避免覆盖真实库）
def _writepy(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)

import importlib.util as _iutil
if _iutil.find_spec("whitenoise") is None:
    _writepy("/tmp/stubs/whitenoise/__init__.py", "")
    _writepy("/tmp/stubs/whitenoise/middleware/__init__.py",
             "class WhiteNoiseMiddleware:\n    def __init__(self, get_response): self._gr = get_response\n    def __call__(self, request): return self._gr(request)\n")
    _writepy("/tmp/stubs/whitenoise/storage/__init__.py",
             "class CompressedManifestStaticFilesStorage:\n    pass\n")
    sys.path.insert(0, "/tmp/stubs")
if _iutil.find_spec("django_heroku") is None:
    _writepy("/tmp/stubs/django_heroku.py", "def settings(locals=None):\n    pass\n")
    sys.path.insert(0, "/tmp/stubs")

from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()   # 缺包兜底：真实库缺失时伪造占位模块，保证应用能起来
from modules.dynamic_verification.import_hook import SinkPatcherFinder
from modules.dynamic_verification.track_a import SinkCallTracker
from modules.dynamic_verification.track_b import TaintChecker, TaintedString
from modules.dynamic_verification.policy import PolicyChecker
from modules.dynamic_verification.evidence import collect_evidence
import modules.dynamic_verification.stubs as _stubs

ta, tb = SinkCallTracker(), TaintChecker()
tb.add_canary("__OSD_CANARY_7f3a__")
pc = PolicyChecker()

from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()   # 缺包兜底：保证应用能起来（幂等）

os.environ.setdefault("DJANGO_SETTINGS_MODULE", @@SETTINGS@@)
import django
django.setup()
from django.conf import settings as S
for _h in ("testserver", "localhost", "127.0.0.1", "0.0.0.0"):
    if _h not in S.ALLOWED_HOSTS:
        S.ALLOWED_HOSTS.append(_h)
# source 注入 + 关闭 CSRF（探针内免令牌）
from django.http import QueryDict
_oq = QueryDict.get
def _qget(self, key, default=None):
    v = _oq(self, key, default=default)
    return TaintedString(v, "req:" + str(key)) if isinstance(v, str) else v
QueryDict.get = _qget
try:
    import django.middleware.csrf as _csrf
    _csrf.CsrfViewMiddleware.process_view = lambda self, request, cb, ca, ck: None
except Exception:
    pass

SinkPatcherFinder(ta, tb, policy=pc).install()
from django.core.management import call_command
try:
    call_command("migrate", interactive=False, verbosity=0)
except Exception:
    pass

# 会话直连：造活跃用户 + 服务端 session cookie（含 _auth_user_hash 防止匿名化）
from django.contrib.auth import get_user_model
U = get_user_model()
u, _ = U.objects.get_or_create(username="probe_http", defaults={"is_active": True})
u.set_password("pw"); u.is_active = True; u.save()
from django.contrib.sessions.backends.db import SessionStore
_st = SessionStore()
_st["_auth_user_id"] = str(u.pk)
_st["_auth_user_backend"] = "django.contrib.auth.backends.ModelBackend"
_st["_auth_user_hash"] = u.get_session_auth_hash()
_st.create()

# 同进程 WSGI 服务器
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler
from socketserver import ThreadingMixIn
from django.core.handlers.wsgi import WSGIHandler
class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True          # 视图若向本机自请求（127.0.0.1:8000）不会死锁
_srv = _ThreadingWSGIServer(("127.0.0.1", 8000), WSGIRequestHandler)
_srv.set_app(WSGIHandler())
threading.Thread(target=_srv.serve_forever, daemon=True).start()
time.sleep(1.0)

import requests
_rs = requests.Session()
_rs.cookies.set("sessionid", _st.session_key)
_CAN = "__OSD_CANARY_7f3a__"
_PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGBgAAAABQABh6FO1AAAAABJRU5ErkJggg==")

ROUTES = @@ROUTES@@
if not ROUTES:
    try:
        from django.urls import URLPattern, URLResolver, get_resolver
        import re as _re0
        _found = []
        def _walk_scan(patterns, prefix=""):
            for _p in patterns:
                if isinstance(_p, URLResolver):
                    _walk_scan(getattr(_p, "url_patterns", []), prefix + str(_p.pattern))
                elif isinstance(_p, URLPattern):
                    _full = _re0.sub(r"<[^>]+>", "x", prefix + str(_p.pattern))
                    if not _full.startswith("/"):
                        _full = "/" + _full
                    if _full not in _found:
                        _found.append(_full)
        _walk_scan(get_resolver().url_patterns)
        ROUTES = _found or ["/"]
    except Exception:
        ROUTES = ["/"]
EXTRA = @@EXTRA@@
PARAMS = @@PARAMS@@
JSON_BODY = @@JSON_BODY@@
MAX_ROUTES = @@MAX_ROUTES@@
REPLAY = @@REPLAY@@
_JB = {str(k): str(v) for k, v in (JSON_BODY or {}).items()}
out = {"track_a": 0, "track_b": 0, "routes_tried": 0}
_anon = requests.Session()          # 匿名会话（无 sessionid），用于缺鉴权差分
_bypass = []
_REQS = []
if REPLAY:
    _r = REPLAY
    _rp = str(_r.get("route") or "/")
    _rm = str(_r.get("method") or "GET").upper()
    _rdata = dict(_r.get("params") or {})
    _rurl = "http://127.0.0.1:8000" + _rp
    ta.current_route = {"route": _rp, "method": _rm}
    tb.current_route = ta.current_route
    pc.current_route = ta.current_route
    try:
        _rkind = str(_r.get("kind") or "")
        if _rm == "GET":
            _rs.get(_rurl, params=_rdata, allow_redirects=False, timeout=8)
        elif _rkind == "json":
            _rs.post(_rurl, json=_rdata, timeout=15)
        else:
            _rs.post(_rurl, data=_rdata, timeout=15)
        out["routes_tried"] = 1
        _REQS.append({"route": _rp, "method": _rm,
                      "kind": _rkind or ("query" if _rm == "GET" else "form"),
                      "params": _rdata})
    except Exception:
        pass
    _iter_routes = []
else:
    _iter_routes = ROUTES
for _path in _iter_routes:
    if out["routes_tried"] >= MAX_ROUTES:
        break
    _data = {"name": _CAN, "pass": "x", "function": _CAN, "val": _CAN,
             "domain": _CAN, "os": "unix", "cmd": _CAN, "code": _CAN,
             "url": "http://127.0.0.1:1/" + _CAN, "xml": "<a>" + _CAN + "</a>",
             "template": _CAN, "q": _CAN, "username": _CAN, "password": _CAN,
             "search": _CAN, "query": _CAN, "input": _CAN, "filename": _CAN,
             "path": _CAN, "address": _CAN, "email": _CAN, "contact": _CAN}
    for _k in EXTRA:
        if _k not in _data:
            _data[_k] = _CAN
    for _k, _v in PARAMS.items():     # LLM 给出的精确参数覆盖通配值
        _data[_k] = _v
    # 缺鉴权差分：同一路由「已认证」vs「匿名」各请求一次，比较状态与响应体
    _url = "http://127.0.0.1:8000" + _path
    ta.current_route = {"route": _path, "method": "GET"}
    tb.current_route = ta.current_route
    pc.current_route = ta.current_route
    try:
        _ra = _rs.get(_url, params=_data, allow_redirects=False, timeout=8)
        _rb = _anon.get(_url, params=_data, allow_redirects=False, timeout=8)
        _same = (len(_ra.text) > 0 and _ra.status_code == 200
                 and _rb.status_code == 200 and _ra.text == _rb.text)
        _bypass.append({"route": _path, "auth_status": _ra.status_code,
                        "anon_status": _rb.status_code, "equal": bool(_same),
                        "auth_len": len(_ra.text), "anon_len": len(_rb.text)})
        _REQS.append({"route": _path, "method": "GET", "kind": "query",
                      "params": {str(_k): str(_v) for _k, _v in _data.items()}})
    except Exception:
        pass
    ta.current_route = {"route": _path, "method": "POST"}
    tb.current_route = ta.current_route
    pc.current_route = ta.current_route
    try:
        if _JB:
            _jdata = dict(_JB)
            _jdata.update({str(_k): str(_v) for _k, _v in (PARAMS or {}).items()})
            _rs.post(_url, json=_jdata, timeout=15)
            _REQS.append({"route": _path, "method": "POST", "kind": "json",
                          "params": _jdata})
        else:
            _rs.post(_url, data=_data,
                     files={"file": ("a.png", io.BytesIO(_PNG), "image/png")},
                     timeout=15)
            _REQS.append({"route": _path, "method": "POST", "kind": "form",
                          "params": {str(_k): str(_v) for _k, _v in _data.items()}})
    except Exception:
        pass
    out["routes_tried"] += 1
out["track_a"] = ta.call_count()
out["track_b"] = tb.hit_count()
out["policy"] = pc.hit_count()
out["policy_samples"] = pc.hits()[:3]
out["auth_bypass"] = _bypass
out["evidence"] = collect_evidence(ta, tb, pc)
out["stubbed"] = sorted({s for s in _stubs.STUBBED if not s.endswith(".__path__")})[:50]
out["request_params"] = PARAMS
out["requests"] = _REQS
print(json.dumps(out))
_srv.shutdown()
'''


#: 路线级 DAST 探针模板（缺鉴权）：枚举全部路由，匿名 vs 已认证差分。
#: 占位 @@ROOT@@ / @@SETTINGS@@
_DAST_PROBE_TEMPLATE = r'''import sys, os, json, threading, time

WORKSPACE = "/workspace"
_ROOT = @@ROOT@@
REPLAY = @@REPLAY@@
for _p in (WORKSPACE, _ROOT, "/tmp/stubs"):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)
if os.path.isdir(_ROOT):
    os.chdir(_ROOT)
def _writepy(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)
import importlib.util as _iutil
if _iutil.find_spec("whitenoise") is None:
    _writepy("/tmp/stubs/whitenoise/__init__.py", "")
    _writepy("/tmp/stubs/whitenoise/middleware/__init__.py",
             "class WhiteNoiseMiddleware:\n    def __init__(self, get_response): self._gr = get_response\n    def __call__(self, request): return self._gr(request)\n")
    _writepy("/tmp/stubs/whitenoise/storage/__init__.py",
             "class CompressedManifestStaticFilesStorage:\n    pass\n")
    sys.path.insert(0, "/tmp/stubs")
if _iutil.find_spec("django_heroku") is None:
    _writepy("/tmp/stubs/django_heroku.py", "def settings(locals=None):\n    pass\n")
    sys.path.insert(0, "/tmp/stubs")

from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()   # 缺包兜底：保证应用能起来（幂等）

os.environ.setdefault("DJANGO_SETTINGS_MODULE", @@SETTINGS@@)
import django
django.setup()
from django.conf import settings as S
for _h in ("testserver", "localhost", "127.0.0.1", "0.0.0.0"):
    if _h not in S.ALLOWED_HOSTS:
        S.ALLOWED_HOSTS.append(_h)
try:
    import django.middleware.csrf as _csrf
    # 注意：DAST 需要保留 CSRF 中间件（缺 CSRF 检测依赖它）。
    pass
except Exception:
    pass
from django.core.management import call_command
try:
    call_command("migrate", interactive=False, verbosity=0)
except Exception:
    pass
from django.contrib.auth import get_user_model
U = get_user_model()
_u, _ = U.objects.get_or_create(username="probe_dast", defaults={"is_active": True})
_u.set_password("pw"); _u.is_active = True; _u.save()
from django.contrib.sessions.backends.db import SessionStore
_st = SessionStore()
_st["_auth_user_id"] = str(_u.pk)
_st["_auth_user_backend"] = "django.contrib.auth.backends.ModelBackend"
_st["_auth_user_hash"] = _u.get_session_auth_hash()
_st.create()

from wsgiref.simple_server import WSGIServer, WSGIRequestHandler
from socketserver import ThreadingMixIn
from django.core.handlers.wsgi import WSGIHandler
class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True          # 视图若向本机自请求（127.0.0.1:8000）不会死锁
_srv = _ThreadingWSGIServer(("127.0.0.1", 8000), WSGIRequestHandler)
_srv.set_app(WSGIHandler())
threading.Thread(target=_srv.serve_forever, daemon=True).start()
time.sleep(1.2)

import requests
_auth = requests.Session(); _auth.cookies.set("sessionid", _st.session_key)
_anon = requests.Session()
BASE = "http://127.0.0.1:8000"

from django.urls import URLPattern, URLResolver, get_resolver
import re as _re
_paths = []
def _walk(patterns, prefix=""):
    for p in patterns:
        if isinstance(p, URLResolver):
            _walk(getattr(p, "url_patterns", []), prefix + str(p.pattern))
        elif isinstance(p, URLPattern):
            full = _re.sub(r"<[^>]+>", "x", prefix + str(p.pattern))
            if not full.startswith("/"):
                full = "/" + full
            if full not in _paths:
                _paths.append(full)
try:
    _walk(get_resolver().url_patterns)
except Exception:
    pass

# 公共外壳基线（匿名首页），用于排除"本来就公开"的页面
try:
    _base = _anon.get(BASE + "/", allow_redirects=False, timeout=8).text
except Exception:
    _base = ""
if REPLAY:
    _rr = str(REPLAY.get("route") or "/")
    _rm = str(REPLAY.get("method") or "GET").upper()
    _rp = {str(k): str(v) for k, v in (REPLAY.get("params") or {}).items()}
    _rule = str(REPLAY.get("rule") or "")
    _marker = str(REPLAY.get("marker") or "")
    if not _marker:
        _marker = next((v for v in _rp.values() if "<" in v), "")
    _outr = {"dast_missing_auth": [], "dast_xss": [], "dast_csrf": [], "routes_tried": 1}
    if _rule == "dast/reflected-xss" and _marker:
        try:
            _resp = (_auth.post(BASE + _rr, data=_rp, timeout=8) if _rm == "POST"
                     else _auth.get(BASE + _rr, params=_rp, timeout=8))
            _ct = (_resp.headers.get("Content-Type") or "").lower()
            if "html" in _ct and _marker in _resp.text:
                _outr["dast_xss"].append({"route": _rr, "method": _rm,
                                          "marker": _marker, "status": _resp.status_code})
        except Exception:
            pass
    elif _rule == "dast/missing-auth":
        try:
            _ra = _auth.get(BASE + _rr, params=_rp, allow_redirects=False, timeout=8)
            _rb = _anon.get(BASE + _rr, params=_rp, allow_redirects=False, timeout=8)
            if (_ra.status_code == 200 and _rb.status_code == 200
                    and _ra.text == _rb.text and len(_rb.text) >= 256
                    and _rb.text.strip() != _base.strip()):
                _outr["dast_missing_auth"].append(
                    {"route": _rr, "auth_status": _ra.status_code,
                     "anon_status": _rb.status_code, "len": len(_rb.text)})
        except Exception:
            pass
    elif _rule == "dast/missing-csrf":
        try:
            _resp = _auth.post(BASE + _rr, data={"name": "x", "id": "1"}, timeout=8)
            if _resp.status_code in (200, 301, 302):
                _outr["dast_csrf"].append({"route": _rr, "status_no_token": _resp.status_code})
        except Exception:
            pass
    print(json.dumps(_outr))
    _srv.shutdown()
    sys.exit(0)
SKIP = ("login", "logout", "signup", "register", "static", "media", "admin",
        "favicon", "robots", "captcha", "password", "otp")
_hits = []
for _p in _paths:
    if any(s in _p.lower() for s in SKIP):
        continue
    try:
        _ra = _auth.get(BASE + _p, allow_redirects=False, timeout=8)
        _rb = _anon.get(BASE + _p, allow_redirects=False, timeout=8)
    except Exception:
        continue
    if (_ra.status_code == 200 and _rb.status_code == 200
            and _ra.text == _rb.text and len(_rb.text) >= 256
            and _rb.text.strip() != _base.strip()):
        _hits.append({"route": _p, "auth_status": _ra.status_code,
                      "anon_status": _rb.status_code, "len": len(_rb.text)})

# ---------- 反射型 XSS：带元字符标记，检查响应中"原样回显" ----------
import uuid as _uuid
_tag = "osdx" + _uuid.uuid4().hex[:8]
_raw = "<" + _tag + ">"
_payloads = ['"' + _raw, _raw]
_xss = []
for _p in _paths:
    if any(s in _p.lower() for s in ("static", "media", "favicon", "admin")):
        continue
    for _pl in _payloads:
        _params = {k: _pl for k in ("q", "name", "search", "msg", "comment",
                                    "text", "url", "id", "val", "content")}
        try:
            _r1 = _auth.get(BASE + _p, params=_params, timeout=8)
            _r2 = _auth.post(BASE + _p, data=_params, timeout=8)
        except Exception:
            continue
        for _m, _r in (("GET", _r1), ("POST", _r2)):
            _ct = (_r.headers.get("Content-Type") or "").lower()
            if "html" in _ct and _raw in _r.text:
                _xss.append({"route": _p, "method": _m, "marker": _raw,
                             "status": _r.status_code})
                break
        if _xss and _xss[-1]["route"] == _p:
            break

# ---------- 缺 CSRF：带会话、无/错 token 的 POST 是否被接受 ----------
import re as _re2
from urllib.parse import urljoin as _urljoin
_cands = []
for _p in _paths[:80]:
    if any(s in _p.lower() for s in ("static", "media", "favicon")):
        continue
    try:
        _pg = _auth.get(BASE + _p, timeout=8)
    except Exception:
        continue
    if "html" not in (_pg.headers.get("Content-Type") or "").lower():
        continue
    for _f in _re2.finditer(r"<form[^>]*method=[\"']?post[\"']?[^>]*>", _pg.text, _re2.I):
        _tag_txt = _f.group(0)
        _m = _re2.search(r"action=[\"']([^\"']*)[\"']", _tag_txt, _re2.I)
        _action = _urljoin(BASE + _p, _m.group(1)) if _m else (BASE + _p)
        _path2 = _action.replace(BASE, "") or "/"
        if _path2 not in _cands:
            _cands.append(_path2)
if not _cands:
    _cands = [_p for _p in _paths[:30] if not any(
        s in _p.lower() for s in ("login", "logout", "signup", "register", "static", "admin"))]
_csrf = []
for _p in _cands:
    try:
        _no = _auth.post(BASE + _p, data={"name": "x", "id": "1"}, timeout=8)
    except Exception:
        continue
    if _no.status_code in (403, 405):
        continue
    if _no.status_code in (200, 301, 302):
        _csrf.append({"route": _p, "status_no_token": _no.status_code})

print(json.dumps({"dast_missing_auth": _hits[:50], "dast_xss": _xss[:50],
                  "dast_csrf": _csrf[:50]}))
_srv.shutdown()
'''


def _py_import_root(file_path: Path) -> Path:
    """返回为使 ``file_path`` 内绝对包导入（如 from app import config）可用的 sys.path 根。"""
    root = file_path.parent
    try:
        while (root / "__init__.py").is_file() and root.parent != root:
            root = root.parent
    except OSError:
        pass
    return root


def _find_fastapi_app_file(file_path: Path) -> Optional[Path]:
    """定位定义 ``FastAPI(...)`` 实例的文件（自身/同目录树/上层）。

    :param file_path: 触发检测的源码文件。
    :return: 含 FastAPI 实例的文件路径或 None。
    """
    def _has(p: Path) -> bool:
        try:
            return "FastAPI(" in p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False

    if _has(file_path):
        return file_path
    # 同目录树搜索（浅层优先）
    cands = [p for p in file_path.parent.rglob("*.py")
             if "venv" not in p.as_posix() and "node_modules" not in p.as_posix()
             and "__pycache__" not in p.as_posix()]
    cands.sort(key=lambda p: len(p.relative_to(file_path.parent).parts))
    for p in cands:
        if _has(p):
            return p
    # 向上层搜索
    cur = file_path.parent
    for _ in range(4):
        cur = cur.parent
        if cur.parent == cur:
            break
        for p in cur.glob("*.py"):
            if _has(p):
                return p
    return None


def detect_project_entry_fastapi(target: Path) -> Optional[dict[str, Any]]:
    """由目标目录探测 FastAPI 应用入口（app_file/root）。

    :param target: 目标工程目录。
    :return: {root, app_file} 或 None。
    """
    cands = [p for p in target.rglob("*.py")
             if "venv" not in p.as_posix() and "node_modules" not in p.as_posix()]
    cands.sort(key=lambda p: len(p.relative_to(target).parts))
    for p in cands:
        try:
            if "FastAPI(" in p.read_text(encoding="utf-8", errors="ignore"):
                return {"root": str(_py_import_root(p)), "app_file": str(p)}
        except OSError:
            continue
    return None


def detect_project_entry_flask(target: Path) -> Optional[dict[str, Any]]:
    """由目标目录探测 Flask 应用入口（app_file/root，自包含或 Blueprint 根 app.py）。

    :param target: 目标工程目录。
    :return: {root, app_file} 或 None。
    """
    cands = [p for p in target.rglob("*.py")
             if "venv" not in p.as_posix() and "node_modules" not in p.as_posix()
             and "__pycache__" not in p.as_posix()]
    cands.sort(key=lambda p: (len(p.relative_to(target).parts), _flask_file_priority(p)))
    for p in cands:
        try:
            if _is_flask_app_source(p.read_text(encoding="utf-8", errors="ignore")):
                return {"root": str(p.parent), "app_file": str(p)}
        except OSError:
            continue
    return None


#: FastAPI 探针模板（TestClient 同进程；@@ROOT@@ @@APPFILE@@ @@PARAMS@@）
_FASTAPI_PROBE_TEMPLATE = r'''import sys, os, json, io, base64, importlib.util

WORKSPACE = "/workspace"; _ROOT = @@ROOT@@
for _p in (WORKSPACE, _ROOT, "/tmp/stubs"):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)
# 以应用根目录为 cwd：StaticFiles(directory="static") / FileResponse("./static/...") 等相对路径
if os.path.isdir(_ROOT):
    os.chdir(_ROOT)
from modules.dynamic_verification.import_hook import SinkPatcherFinder
from modules.dynamic_verification.track_a import SinkCallTracker
from modules.dynamic_verification.track_b import TaintChecker, TaintedString
from modules.dynamic_verification.policy import PolicyChecker
from modules.dynamic_verification.evidence import collect_evidence
import modules.dynamic_verification.stubs as _stubs
# 先导入真实框架（避免缺包桩把框架依赖伪造成占位对象），再装桩/补丁
from fastapi.testclient import TestClient
from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()
ta, tb, pc = SinkCallTracker(), TaintChecker(), PolicyChecker()
tb.add_canary("__OSD_CANARY_7f3a__")
SinkPatcherFinder(ta, tb, policy=pc).install()

_mod = None; _pkg_tried = False; _IMPORT_ERR = ""
_MAPPED_PATH = @@APPFILE@@
try:
    _rel = os.path.relpath(_MAPPED_PATH, _ROOT).replace("\\", "/")
    _parts = _rel.split("/")
    if (not _rel.startswith("..") and _parts[-1].endswith(".py")
            and len(_parts) > 1 and all(_p.isidentifier() for _p in _parts[:-1])):
        _d = _ROOT; _ok = True
        for _p in _parts[:-1]:
            _d = os.path.join(_d, _p)
            if not os.path.isfile(os.path.join(_d, "__init__.py")):
                _ok = False; break
        if _ok:
            _stem = _parts[-1][:-3]
            _modname = ".".join(_parts[:-1] + ([] if _stem == "__init__" else [_stem]))
            _pkg_tried = True
            _mod = importlib.import_module(_modname)
except Exception as _e:
    _mod = None; _IMPORT_ERR = str(_e)[:400]
if _mod is None and _pkg_tried:
    print(json.dumps({"error": "import_failed", "detail": _IMPORT_ERR})); sys.exit(0)
if _mod is None:
    _spec = importlib.util.spec_from_file_location("_probe_app", _MAPPED_PATH)
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["_probe_app"] = _mod
    try:
        _spec.loader.exec_module(_mod)
    except Exception as _e:
        print(json.dumps({"error": "import_failed", "detail": str(_e)[:400]})); sys.exit(0)

_app = None
for _v in list(vars(_mod).values()):
    if _v.__class__.__name__ == "FastAPI":
        _app = _v; break
if _app is None:
    _app = getattr(_mod, "app", None)
if _app is None:
    # 应用工厂：零参（或全默认参数）的 create_app/make_app/get_app 等
    import inspect as _inspect
    for _n in ("create_app", "make_app", "build_app", "get_app", "app_factory"):
        _fn = getattr(_mod, _n, None)
        if not callable(_fn):
            continue
        try:
            _sig = _inspect.signature(_fn)
            if all(_p.default is not _inspect.Parameter.empty or _p.kind in (
                    _inspect.Parameter.VAR_POSITIONAL, _inspect.Parameter.VAR_KEYWORD)
                   for _p in _sig.parameters.values()):
                _cand = _fn()
                if _cand.__class__.__name__ == "FastAPI":
                    _app = _cand; break
        except Exception:
            continue
if _app is None:
    print(json.dumps({"error": "no_fastapi_app", "detail": "未找到 FastAPI 实例"})); sys.exit(0)

_client = TestClient(_app, raise_server_exceptions=False, base_url="http://localhost")
# 进入 lifespan（startup）：DB 建表/依赖初始化多在 startup 中完成
try:
    _client.__enter__()
except Exception as _e:
    print(json.dumps({"error": "lifespan_failed", "detail": str(_e)[:400]})); sys.exit(0)
# 通用认证依赖覆盖：名字含 auth/current_user/token 等的 Depends 返回占位用户
class _ProbeDummy:
    def __init__(self, *a, **kw):
        self.id = 1
        self.is_active = True
        self.is_admin = True
        self.username = "probe"
        self.email = "probe@example.com"
    def __getattr__(self, _n):
        return _ProbeDummy()
    def __bool__(self):
        return True
    def __int__(self):
        return 1
    def __str__(self):
        return "probe"
try:
    _deps = set()
    for _r in getattr(_app, "routes", []) or []:
        _dep = getattr(_r, "dependant", None)
        _stack = [_dep] if _dep is not None else []
        while _stack:
            _d = _stack.pop()
            for _sub in getattr(_d, "dependencies", []) or []:
                _call = getattr(_sub, "call", None)
                _nm = str(getattr(_call, "__name__", "") or "").lower()
                if _call is not None and any(k in _nm for k in (
                        "auth", "current_user", "get_user", "get_current",
                        "token", "login", "permission", "verify_user")):
                    _deps.add(_call)
                _stack.append(_sub)
    for _dep in _deps:
        try:
            _app.dependency_overrides[_dep] = lambda: _ProbeDummy()
        except Exception:
            pass
except Exception:
    pass
_CAN = "__OSD_CANARY_7f3a__"
PARAMS = @@PARAMS@@
JSON_BODY = @@JSON_BODY@@
MAX_ROUTES = @@MAX_ROUTES@@
REPLAY = @@REPLAY@@
_REQS = []
_bag = {"q": _CAN, "name": _CAN, "cmd": _CAN, "url": _CAN, "id": "1",
        "val": _CAN, "msg": _CAN, "text": _CAN,
        "username": _CAN, "password": _CAN, "search": _CAN, "query": _CAN,
        "input": _CAN, "file": _CAN, "filename": _CAN, "path": _CAN,
        "template": _CAN, "code": _CAN, "address": _CAN, "email": _CAN,
        "contact": _CAN, "base_url": "http://127.0.0.1:1/" + _CAN, "api_key": _CAN,
        "model": _CAN, "endpoint": "http://127.0.0.1:1/" + _CAN, "host": _CAN,
        "domain": _CAN, "key": _CAN}
for _uk in ("url", "base_url", "endpoint", "callback_url", "webhook", "target_url"):
    _bag.setdefault(_uk, "http://127.0.0.1:1/" + _CAN)
_bag.update({str(k): str(v) for k, v in (JSON_BODY or {}).items()})
_bag.update(PARAMS or {})
for _uk in ("url", "base_url", "endpoint", "callback_url", "webhook", "target_url"):
    if _uk in _bag and not str(_bag[_uk]).startswith(("http://", "https://")):
        _bag[_uk] = "http://127.0.0.1:1/" + str(_bag[_uk])
out = {"track_a": 0, "track_b": 0, "policy": 0, "policy_samples": [],
       "routes_tried": 0, "auth_bypass": []}
if REPLAY:
    _r = REPLAY
    _p = str(_r.get("route") or "/")
    _m = str(_r.get("method") or "GET").upper()
    _params = dict(_r.get("params") or {})
    _kind = str(_r.get("kind") or "").lower()
    ta.current_route = {"route": _p, "method": _m}
    tb.current_route = ta.current_route
    pc.current_route = ta.current_route
    try:
        if _m == "GET":
            _client.request(_m, _p, params=_params); _kind = "query"
        elif _kind == "form":
            _client.request(_m, _p, data=_params)
        else:
            _client.request(_m, _p, json=_params); _kind = "json"
        out["routes_tried"] = 1
        _REQS.append({"route": _p, "method": _m, "kind": _kind, "params": _params})
    except Exception:
        pass
    _routes = []
else:
    _routes = list(_app.routes)
for _r in _routes:
    if out["routes_tried"] >= MAX_ROUTES:
        break
    _methods = sorted(getattr(_r, "methods", None) or [])
    _path = getattr(_r, "path", "")
    if not _methods or not _path:
        continue
    _convs = getattr(_r, "param_convertors", {}) or {}
    for _conv in list(_convs):
        _cname = type(_convs.get(_conv)).__name__.lower()
        if "int" in _cname or "float" in _cname:
            _pv = "1"
        elif "uuid" in _cname:
            _pv = "00000000-0000-0000-0000-000000000000"
        else:
            _pv = _CAN
        _path = _path.replace("{" + _conv + "}", _pv)
    for _m in [m for m in _methods if m in ("GET", "POST", "PUT", "DELETE", "PATCH")]:
        ta.current_route = {"route": _path, "method": _m}
        tb.current_route = ta.current_route
        pc.current_route = ta.current_route
        try:
            _rq_kind = "query"
            if _m == "GET":
                _client.request(_m, _path, params=_bag)
            else:
                _rq_kind = "json"
                _resp = _client.request(_m, _path, json=_bag)
                if _resp.status_code == 422:   # Form(...) 端点：回退表单编码
                    _client.request(_m, _path, data=_bag)
                    _rq_kind = "form"
            out["routes_tried"] += 1
            _REQS.append({"route": _path, "method": _m, "kind": _rq_kind,
                          "params": {str(_k): str(_v) for _k, _v in _bag.items()}})
        except Exception:
            pass
out["track_a"] = ta.call_count(); out["track_b"] = tb.hit_count()
out["policy"] = pc.hit_count(); out["policy_samples"] = pc.hits()[:3]
out["evidence"] = collect_evidence(ta, tb, pc)
out["stubbed"] = sorted({s for s in _stubs.STUBBED if not s.endswith(".__path__")})[:50]
out["request_params"] = PARAMS or {}
out["requests"] = _REQS
try:
    _client.__exit__(None, None, None)
except Exception:
    pass
print(json.dumps(out))
'''

#: FastAPI DAST（反射 XSS）模板：@@ROOT@@ @@APPFILE@@
_FASTAPI_DAST_TEMPLATE = r'''import sys, os, json, importlib.util, uuid

WORKSPACE = "/workspace"; _ROOT = @@ROOT@@
REPLAY = @@REPLAY@@
for _p in (WORKSPACE, _ROOT, "/tmp/stubs"):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)
if os.path.isdir(_ROOT):
    os.chdir(_ROOT)
from fastapi.testclient import TestClient   # 先导入真实框架，再装缺包桩
from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()
_mod = None; _pkg_tried = False; _IMPORT_ERR = ""
_MAPPED_PATH = @@APPFILE@@
try:
    _rel = os.path.relpath(_MAPPED_PATH, _ROOT).replace("\\", "/")
    _parts = _rel.split("/")
    if (not _rel.startswith("..") and _parts[-1].endswith(".py")
            and len(_parts) > 1 and all(_p.isidentifier() for _p in _parts[:-1])):
        _d = _ROOT; _ok = True
        for _p in _parts[:-1]:
            _d = os.path.join(_d, _p)
            if not os.path.isfile(os.path.join(_d, "__init__.py")):
                _ok = False; break
        if _ok:
            _stem = _parts[-1][:-3]
            _modname = ".".join(_parts[:-1] + ([] if _stem == "__init__" else [_stem]))
            _pkg_tried = True
            _mod = importlib.import_module(_modname)
except Exception as _e:
    _mod = None; _IMPORT_ERR = str(_e)[:400]
if _mod is None and _pkg_tried:
    print(json.dumps({"dast_missing_auth": [], "dast_xss": [], "dast_csrf": [],
                      "routes_tried": 0, "error": "import_failed", "detail": _IMPORT_ERR})); sys.exit(0)
if _mod is None:
    _spec = importlib.util.spec_from_file_location("_probe_app", _MAPPED_PATH)
    _mod = importlib.util.module_from_spec(_spec); sys.modules["_probe_app"] = _mod
    try:
        _spec.loader.exec_module(_mod)
    except Exception as _e:
        print(json.dumps({"dast_missing_auth": [], "dast_xss": [], "dast_csrf": []})); sys.exit(0)
_app = None
for _v in list(vars(_mod).values()):
    if _v.__class__.__name__ == "FastAPI":
        _app = _v; break
if _app is None:
    _app = getattr(_mod, "app", None)
if _app is None:
    import inspect as _inspect
    for _n in ("create_app", "make_app", "build_app", "get_app", "app_factory"):
        _fn = getattr(_mod, _n, None)
        if not callable(_fn):
            continue
        try:
            _sig = _inspect.signature(_fn)
            if all(_p.default is not _inspect.Parameter.empty or _p.kind in (
                    _inspect.Parameter.VAR_POSITIONAL, _inspect.Parameter.VAR_KEYWORD)
                   for _p in _sig.parameters.values()):
                _cand = _fn()
                if _cand.__class__.__name__ == "FastAPI":
                    _app = _cand; break
        except Exception:
            continue
_hits = []
if _app is not None:
    from fastapi.testclient import TestClient
    _c = TestClient(_app, raise_server_exceptions=False, base_url="http://localhost")
    try:
        _c.__enter__()
    except Exception:
        print(json.dumps({"dast_missing_auth": [], "dast_xss": [], "dast_csrf": [],
                          "routes_tried": 0, "error": "lifespan_failed"})); sys.exit(0)
    if REPLAY:
        _rr = str(REPLAY.get("route") or "/")
        _rm = str(REPLAY.get("method") or "GET").upper()
        _rp = {str(k): str(v) for k, v in (REPLAY.get("params") or {}).items()}
        _marker = str(REPLAY.get("marker") or "")
        if not _marker:
            _marker = next((v for v in _rp.values() if "<" in v), "")
        _outr = {"dast_missing_auth": [], "dast_xss": [], "dast_csrf": [], "routes_tried": 1}
        try:
            _resp = (_c.post(_rr, data=_rp) if _rm == "POST" else _c.get(_rr, params=_rp))
            if "html" in (_resp.headers.get("content-type") or "").lower() \
                    and _marker and _marker in _resp.text:
                _outr["dast_xss"].append({"route": _rr, "method": _rm,
                                          "marker": _marker, "status": _resp.status_code})
        except Exception:
            pass
        print(json.dumps(_outr)); raise SystemExit(0)
    _tag = "osdx" + uuid.uuid4().hex[:8]; _raw = "<" + _tag + ">"
    for _r in _app.routes:
        _methods = sorted(getattr(_r, "methods", None) or [])
        _path = getattr(_r, "path", "")
        if "GET" not in _methods or not _path:
            continue
        for _conv in list(getattr(_r, "param_convertors", {}) or {}):
            _path = _path.replace("{" + _conv + "}", "x")
        _params = {k: _raw for k in ("q", "name", "search", "msg", "comment", "text", "id", "val")}
        try:
            _resp = _c.get(_path, params=_params)
        except Exception:
            continue
        if "html" in (_resp.headers.get("content-type") or "").lower() and _raw in _resp.text:
            _hits.append({"route": _path, "method": "GET", "marker": _raw,
                          "status": _resp.status_code})
try:
    _c.__exit__(None, None, None)
except Exception:
    pass
print(json.dumps({"dast_missing_auth": [], "dast_xss": _hits[:50], "dast_csrf": []}))
'''

#: Flask DAST（反射 XSS）模板：@@ROOT@@ @@APPFILE@@
_FLASK_DAST_TEMPLATE = r'''import sys, os, json, uuid, importlib.util

WORKSPACE = "/workspace"; _ROOT = @@ROOT@@
REPLAY = @@REPLAY@@
SESSION_KEYS = @@SESSION_KEYS@@
for _p in (WORKSPACE, _ROOT, "/tmp/stubs"):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)
_app_dir = os.path.dirname(@@APPFILE@@)
if _app_dir and os.path.isdir(_app_dir):
    os.chdir(_app_dir)
    if _app_dir not in sys.path:
        sys.path.insert(0, _app_dir)
from modules.dynamic_verification.stubs import install_stub_finder
install_stub_finder()
try:
    import flask_login as _fl
    import flask_login.utils as _flu
    class _ProbeUser:
        id = 1; is_authenticated = True; is_active = True; is_anonymous = False
        def get_id(self): return "1"
        def __getattr__(self, _name): return None
    _fl.login_required = lambda f=None, **kw: (f if f is not None else (lambda g: g))
    _flu._get_user = lambda: _ProbeUser()
except Exception:
    pass
try:
    import flask as _flask_mod
    _flask_mod.Flask.run = lambda self, *a, **kw: None
except Exception:
    pass
_mod_path = @@APPFILE@@
_mod_dir = os.path.dirname(_mod_path)
_mod = None
try:
    if os.path.basename(_mod_path) == "__init__.py" and os.path.isfile(
            os.path.join(_mod_dir, "__init__.py")):
        _parent_dir = os.path.dirname(_mod_dir)
        if _parent_dir and _parent_dir not in sys.path:
            sys.path.insert(0, _parent_dir)
        _mod = importlib.import_module(os.path.basename(_mod_dir))
    elif os.path.isfile(os.path.join(_mod_dir, "__init__.py")):
        _parent_dir = os.path.dirname(_mod_dir)
        if _parent_dir and _parent_dir not in sys.path:
            sys.path.insert(0, _parent_dir)
        _mod = importlib.import_module(os.path.basename(_mod_dir) + "." +
                                       os.path.splitext(os.path.basename(_mod_path))[0])
except Exception:
    _mod = None
if _mod is None:
    _mod_name = os.path.splitext(os.path.basename(_mod_path))[0]
    _spec = importlib.util.spec_from_file_location(_mod_name, _mod_path)
    _mod = importlib.util.module_from_spec(_spec); sys.modules[_mod_name] = _mod
    try:
        _spec.loader.exec_module(_mod)
    except Exception:
        print(json.dumps({"dast_missing_auth": [], "dast_xss": [], "dast_csrf": []})); sys.exit(0)
def _find_flask_app(_m):
    for _n in ("app", "vuln_app", "application"):
        _v = getattr(_m, _n, None)
        if _v is not None and hasattr(_v, "test_client"):
            return _v
    for _v in list(vars(_m).values()):
        if hasattr(_v, "test_client") and hasattr(_v, "url_map"):
            return _v
        _w = getattr(_v, "app", None)
        if _w is not None and hasattr(_w, "test_client"):
            return _w
    return None
_app = _find_flask_app(_mod)
_hits = []
if _app is not None and hasattr(_app, "test_client"):
    _c = _app.test_client()
    try:
        if SESSION_KEYS:
            with _c.session_transaction() as _ss:
                for _sk, _sv in dict(SESSION_KEYS).items():
                    _ss[_sk] = _sv
    except Exception:
        pass
    if REPLAY:
        _rr = str(REPLAY.get("route") or "/")
        _rm = str(REPLAY.get("method") or "GET").upper()
        _rp = {str(k): str(v) for k, v in (REPLAY.get("params") or {}).items()}
        _marker = str(REPLAY.get("marker") or "")
        if not _marker:
            _marker = next((v for v in _rp.values() if "<" in v), "")
        _outr = {"dast_missing_auth": [], "dast_xss": [], "dast_csrf": [], "routes_tried": 1}
        try:
            _resp = (_c.post(_rr, data=_rp) if _rm == "POST"
                     else _c.get(_rr, query_string=_rp))
            if "html" in (_resp.headers.get("content-type") or "").lower() \
                    and _marker and _marker in _resp.get_data(as_text=True):
                _outr["dast_xss"].append({"route": _rr, "method": _rm,
                                          "marker": _marker, "status": _resp.status_code})
        except Exception:
            pass
        print(json.dumps(_outr)); raise SystemExit(0)
    _tag = "osdx" + uuid.uuid4().hex[:8]; _raw = "<" + _tag + ">"
    for _rule in _app.url_map.iter_rules():
        if "GET" not in (_rule.methods or set()):
            continue
        _path = _rule.rule
        for _conv in list(_rule.arguments):
            _path = _path.replace("<int:" + _conv + ">", "1").replace("<" + _conv + ">", "x")
        _params = {k: _raw for k in ("q", "name", "search", "msg", "comment", "text", "id", "val")}
        try:
            _resp = _c.get(_path, query_string=_params)
        except Exception:
            continue
        if "html" in (_resp.headers.get("content-type") or "").lower() and _raw in _resp.get_data(as_text=True):
            _hits.append({"route": _path, "method": "GET", "marker": _raw,
                          "status": _resp.status_code})
print(json.dumps({"dast_missing_auth": [], "dast_xss": _hits[:50], "dast_csrf": []}))
'''


def _request_keys_in_func(file_path: Path, func: str) -> list[str]:
    """AST 扫指定函数体内读取的 request 键（GET/POST/FILES/form/args.get('k') 与 []）。

    :param file_path: 源码文件。
    :param func: 函数名。
    :return: 键名列表（保序去重）。
    """
    import ast as _ast
    try:
        tree = _ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"))
    except (SyntaxError, OSError):
        return []
    node = next((n for n in _ast.walk(tree)
                 if isinstance(n, _ast.FunctionDef) and n.name == func), None)
    if node is None:
        return []
    keys: list[str] = []
    seen: set[str] = set()

    def _is_request(sub: _ast.AST) -> bool:
        # request.GET / request.POST / request.FILES / request.form / request.args / request.query_params
        if isinstance(sub, _ast.Attribute) and isinstance(sub.value, _ast.Name):
            return sub.value.id == "request"
        return False

    for n in _ast.walk(node):
        if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Attribute):
            base = n.func
            # request.GET.get('k') / request.POST.get('k') …
            if base.attr in ("get",) and _is_request(base.value):
                for a in n.args:
                    if isinstance(a, _ast.Constant) and isinstance(a.value, str):
                        if a.value not in seen:
                            seen.add(a.value); keys.append(a.value)
            # request.get_json() 之类标记为 body 读取
        elif isinstance(n, _ast.Subscript) and isinstance(n.value, _ast.Attribute):
            if _is_request(n.value) and isinstance(n.slice, _ast.Constant) and isinstance(n.slice.value, str):
                k = n.slice.value
                if k not in seen:
                    seen.add(k); keys.append(k)
    return keys


def _view_func_for_finding(finding: Finding) -> Optional[str]:
    """由 Finding 行号定位所在视图函数名（AST 最小包围函数）。

    :param finding: Finding。
    :return: 函数名或 None。
    """
    import ast as _ast
    p = Path(finding.file_path)
    if not p.is_file():
        return None
    try:
        tree = _ast.parse(p.read_text(encoding="utf-8", errors="ignore"))
    except SyntaxError:
        return None
    line = finding.location.start_line
    cand = None
    for n in _ast.walk(tree):
        if isinstance(n, _ast.FunctionDef) and n.lineno <= line <= (getattr(n, "end_lineno", n.lineno) or n.lineno):
            if cand is None or (n.end_lineno - n.lineno) < (cand.end_lineno - cand.lineno):
                cand = n
    return cand.name if cand else None


def _routes_for_func(project_root: Path, func: str) -> list[str]:
    """在工程 Python 源码里找 ``path('路由', ...视图.func)`` 匹配 func 的路由。

    :param project_root: 工程根。
    :param func: 视图函数名。
    :return: 路由路径列表（去重）。
    """
    out: list[str] = []
    pat = re.compile(r"path\(\s*['\"]([^'\"]+)['\"]\s*,\s*([A-Za-z_]\w*)\.%s\b" % re.escape(func))
    for p in project_root.rglob("*.py"):
        if "venv" in p.as_posix() or "node_modules" in p.as_posix():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in pat.finditer(text):
            route = m.group(1)
            if not route.startswith("/"):
                route = "/" + route
            if route not in out:
                out.append(route)
    return out


def _find_django_project(file_path: Path, max_up: int = 4) -> Optional[Path]:
    """从 Finding 文件向上找 Django 工程根。

    `manage.py` 所在目录视为工程根（最强信号）；否则退化为最近的含 settings.py
    目录（供无 manage.py 的极简工程使用）。

    :param file_path: 视图文件绝对路径。
    :param max_up: 最多向上级数。
    :return: 工程根目录或 None。
    """
    manage_root: Optional[Path] = None
    settings_root: Optional[Path] = None
    cur = file_path.parent
    for _ in range(max_up):
        if manage_root is None and (cur / "manage.py").is_file():
            manage_root = cur
        if settings_root is None and (cur / "settings.py").is_file():
            settings_root = cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return manage_root or settings_root


def detect_project_entry(target: Path) -> Optional[dict[str, Any]]:
    """由目标目录探测 Django 工程入口（root + settings 模块），供 DAST 扫描用。

    :param target: 目标工程目录。
    :return: {root, settings} 或 None（找不到 manage.py/settings.py）。
    """
    target = target.resolve()
    if not target.exists():
        return None
    probe: Optional[Path] = None
    if (target / "manage.py").is_file():
        probe = target / "manage.py"
    else:
        # 取任一层级最浅的 manage.py / settings.py 作为线索
        cands = list(target.rglob("manage.py")) or list(target.rglob("settings.py"))
        cands = [p for p in cands if "venv" not in p.as_posix() and "__pycache__" not in p.as_posix()]
        if not cands:
            return None
        cands.sort(key=lambda p: len(p.relative_to(target).parts))
        probe = cands[0]
    root = _find_django_project(probe) if probe.name != "manage.py" else probe.parent
    if root is None:
        return None
    settings = _settings_module(root)
    if not settings:
        return None
    return {"root": str(root), "settings": settings}


def _settings_module(project_root: Path) -> Optional[str]:
    """定位 settings.py 并给出模块名（相对 project_root 去扩展名）。"""
    hits = [p for p in project_root.rglob("settings.py")
            if "venv" not in p.as_posix() and "__pycache__" not in p.as_posix()]
    # 取层级最浅的（最外层 settings 通常是主配置）
    hits.sort(key=lambda p: len(p.relative_to(project_root).parts))
    if not hits:
        return None
    rel = hits[0].relative_to(project_root).with_suffix("")
    return ".".join(rel.parts)


def _flask_file_priority(p: Path) -> tuple:
    """选择 Flask 入口文件时的优先顺序：优先 app/wsgi/main，其次较短名（避免 -ssl 等变体）。"""
    name = p.name.lower()
    prio = 0 if name in ("app.py", "application.py", "wsgi.py", "main.py") else 1
    return (prio, len(name), name)


def _find_flask_app_file(file_path: Path) -> Optional[Path]:
    """Blueprint 风格 Flask 工程：向上查找定义 ``Flask(...)`` 实例的文件。

    :param file_path: 路由/蓝图所在文件。
    :return: 含 Flask 实例的文件路径或 None。
    """
    cur = file_path.parent
    for _ in range(5):
        for p in sorted(cur.glob("*.py"), key=_flask_file_priority):
            if p.resolve() == file_path.resolve():
                continue
            try:
                if _is_flask_app_source(p.read_text(encoding="utf-8", errors="ignore")):
                    return p
            except OSError:
                continue
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


class EntryDriver:
    """判断候选应用类型并构造探针脚本。"""

    def detect(self, finding: Finding) -> dict[str, Any]:
        """探测 Finding 所在文件能否作为 Flask/Django 应用驱动。

        :param finding: 候选 Finding。
        :return: {kind: 'flask'|'django'|'unsupported', reason?, file_path?, root?, settings?}。
        """
        file_path = Path(finding.file_path)
        if not file_path.is_file():
            return {"kind": "unsupported", "reason": "源文件不存在"}
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            return {"kind": "unsupported", "reason": f"读取失败 {exc}"}

        # Flask 优先
        if "from flask import" in text and _is_flask_app_source(text):
            return {"kind": "flask", "file_path": str(file_path.resolve())}
        # Flask 路由/视图子模块（Blueprint / @app.route / connexion OpenAPI 视图），
        # 应用实例在上级或同工程文件，向上定位真正的 Flask 入口
        if "flask" in text.lower() or "connexion" in text.lower():
            app_file = _find_flask_app_file(file_path)
            if app_file is not None:
                return {"kind": "flask", "file_path": str(file_path.resolve()),
                        "app_file": str(app_file.resolve()),
                        "root": str(app_file.parent.resolve())}

        # FastAPI / Starlette（装饰器 + APIRouter 风格）
        if "fastapi" in text or "APIRouter(" in text:
            app_file = _find_fastapi_app_file(file_path)
            if app_file is not None:
                return {"kind": "fastapi", "file_path": str(file_path.resolve()),
                        "root": str(_py_import_root(app_file).resolve()),
                        "app_file": str(app_file.resolve())}

        # Django：文件在含 settings.py/manage.py 的项目树内
        proj = _find_django_project(file_path)
        if proj is not None:
            settings_mod = _settings_module(proj)
            if settings_mod:
                return {"kind": "django", "file_path": str(file_path.resolve()),
                        "root": str(proj.resolve()), "settings": settings_mod}

        # 回退：helper/模型/工具等文件本身不含框架字样，但位于可定位的 Flask/FastAPI 工程内
        # （如 vulpy bad/libuser.py、FastAPI app/services/*.py），仍可走应用级探针触发 sink。
        if file_path.suffix.lower() == ".py":
            app_file = _find_flask_app_file(file_path)
            if app_file is not None:
                return {"kind": "flask", "file_path": str(file_path.resolve()),
                        "app_file": str(app_file.resolve()),
                        "root": str(app_file.parent.resolve())}
            app_file = _find_fastapi_app_file(file_path)
            if app_file is not None:
                return {"kind": "fastapi", "file_path": str(file_path.resolve()),
                        "root": str(_py_import_root(app_file).resolve()),
                        "app_file": str(app_file.resolve())}
        return {"kind": "unsupported",
                "reason": "既非自包含 Flask 应用，也非可定位 settings.py 的 Django 视图"
                          "（可能依赖过重或入口不在本项目内）"}

    @staticmethod
    def _max_routes() -> int:
        """单次探针最多尝试的路由/请求数（OPENSOFT_DYNAMIC_MAX_ROUTES，默认 80）。"""
        try:
            return max(1, int(os.environ.get("OPENSOFT_DYNAMIC_MAX_ROUTES") or 80))
        except ValueError:
            return 80

    @staticmethod
    def _request_key_sections(finding: Finding) -> dict[str, list[str]]:
        """从 Finding 所在函数 AST 源码提取 Flask 请求键：query/form/files（供探针精确构造请求）。"""
        fp = Path(str(finding.file_path or ""))
        try:
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return {"query": [], "form": [], "files": []}
        snippet = src
        try:
            import ast as _ast
            tree = _ast.parse(src)
            line = int(getattr(getattr(finding, "location", None), "start_line", 0) or 0)
            best = None
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    end = getattr(node, "end_lineno", None) or node.lineno
                    if node.lineno <= line <= end and (best is None or
                                                       (end - node.lineno) <
                                                       (best[1] - best[0])):
                        best = (node.lineno, end)
            if best:
                snippet = "\n".join(src.splitlines()[best[0] - 1:best[1]])
        except Exception:  # noqa: BLE001
            pass
        # 合并整文件键（不仅是 Finding 所在函数）：探针会遍历应用所有路由，
        # 其他路由（如 /lookup 的 address）也需要其请求键才能触发动态独立发现。
        sources = [snippet, src]
        files, query, form = set(), set(), set()
        for _src in sources:
            files |= set(re.findall(
                r"(?:files|FILES)\s*(?:\.get\s*\(\s*|\[\s*)['\"]([A-Za-z_][\w-]*)['\"]", _src))
            query |= set(re.findall(
                r"(?:args|GET|query_params)\s*(?:\.get\s*\(\s*|\[\s*)['\"]([A-Za-z_][\w-]*)['\"]", _src))
            form |= set(re.findall(
                r"(?:form|POST)\s*(?:\.get\s*\(\s*|\[\s*)['\"]([A-Za-z_][\w-]*)['\"]", _src))
        return {"query": sorted(query)[:30], "form": sorted(form)[:30],
                "files": sorted(files)[:10]}

    @staticmethod
    def _session_keys_for_finding(finding: Finding, target_root: Optional[Path] = None) -> dict[str, Any]:
        """从 Finding 所在文件/工程源码提取手写 session 键，生成占位会话值（抗手写登录检查）。"""
        import re as _re
        pat = _re.compile(
            r"(?:flask\.)?session\s*(?:\.\s*get\s*\(\s*|\[\s*)['\"]([A-Za-z_][\w-]*)['\"]")
        keys: list[str] = []
        try:
            fp = Path(str(finding.file_path or ""))
            if fp.is_file():
                keys.extend(pat.findall(fp.read_text(encoding="utf-8", errors="ignore")))
        except OSError:
            pass
        if not keys and target_root is not None:
            try:
                root = Path(target_root)
                if root.is_dir():
                    files = []
                    for p in root.rglob("*.py"):
                        if any(part in {"venv", ".venv", "node_modules", "__pycache__", ".git"}
                               for part in p.parts):
                            continue
                        files.append(p)
                        if len(files) >= 300:
                            break
                    for p in files:
                        try:
                            keys.extend(pat.findall(
                                p.read_text(encoding="utf-8", errors="ignore")))
                        except OSError:
                            continue
                        if len(set(keys)) >= 15:
                            break
            except Exception:  # noqa: BLE001
                pass
        return EntryDriver._session_map_from_keys(keys)

    @staticmethod
    def _session_map_from_keys(keys: list[str]) -> dict[str, Any]:
        """把 session 键映射为占位值（admin/role/user_id/username/email 等语义）。"""
        out: dict[str, Any] = {}
        for k in sorted(set(keys))[:15]:
            kl = k.lower()
            if any(w in kl for w in ("admin", "is_super", "superuser")):
                v: Any = True
            elif kl.startswith(("is_", "has_")) or "logged" in kl:
                v = True
            elif kl in ("user_id", "uid", "id") or kl.endswith("_id"):
                v = 1
            elif "email" in kl:
                v = "probe@example.com"
            elif "role" in kl:
                v = "admin"
            elif "user" in kl or "name" in kl or "login" in kl:
                v = "probe"
            else:
                v = "probe"
            out[k] = v
        return out

    @staticmethod
    def _session_keys_for_root(root: Path) -> dict[str, Any]:
        """扫描工程源码提取 session 键并生成占位会话（供 DAST 使用）。"""
        import re as _re
        pat = _re.compile(
            r"(?:flask\.)?session\s*(?:\.\s*get\s*\(\s*|\[\s*)['\"]([A-Za-z_][\w-]*)['\"]")
        keys: list[str] = []
        try:
            files = []
            for p in Path(root).rglob("*.py"):
                if any(part in {"venv", ".venv", "node_modules", "__pycache__", ".git"}
                       for part in p.parts):
                    continue
                files.append(p)
                if len(files) >= 300:
                    break
            for p in files:
                try:
                    keys.extend(pat.findall(p.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    continue
                if len(set(keys)) >= 15:
                    break
        except Exception:  # noqa: BLE001
            pass
        return EntryDriver._session_map_from_keys(keys)

    @staticmethod
    def _deser_cookie_payloads(finding: Finding) -> dict[str, str]:
        """为反序列化类 Finding 构造携带 canary 的 cookie 载荷（通用：按源码读取的 cookie 名）。

        - 仅当 Finding 类别/规则/CWE 指向反序列化（CWE-502、pickle、yaml、deserialization）；
        - 从 Finding 所在源码扫描 ``cookies.get('name')`` / ``cookies['name']`` 的读取键；
        - pickle sink：cookie 值为 base64(pickle.dumps(canary))（若源码含 base64 解码）；
          这样 base64 解码后的 pickle 字节中包含 canary 文本，sink 处可被 track_b 命中；
        - yaml sink：cookie 值为 canary 文本（或 base64 包裹）。
        """
        import base64 as _b64
        import pickle as _pickle
        blob = (f"{finding.rule_id} {finding.category} {finding.message} "
                f"{' '.join(finding.cwe_ids or [])}").lower()
        if not any(h in blob for h in (
                "deserial", "pickle", "yaml", "marshal", "unsafe-load",
                "unsafe_load", "cwe-502")):
            return {}
        fp = Path(str(finding.file_path or ""))
        try:
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return {}
        names = set(re.findall(
            r"cookies\s*(?:\.\s*get\s*\(\s*|\[\s*)['\"]([A-Za-z_][\w-]*)['\"]", src))
        if not names:
            return {}
        canary = "__OSD_CANARY_7f3a__"
        is_yaml = "yaml" in blob or "yaml" in src.lower()
        raw: bytes = canary.encode() if is_yaml else _pickle.dumps(canary)
        if "b64decode" in src or "base64" in src:
            val = _b64.b64encode(raw).decode("ascii")
        else:
            val = raw.decode("latin1")
        return {name: val for name in sorted(names)}

    @staticmethod
    def _deser_json_payloads(finding: Finding) -> dict[str, str]:
        """为反序列化 Finding 构造 JSON body 载荷（按源码 get_json() 读取键）。

        只对类别/规则指向反序列化的 Finding 生效；源码中需存在 ``get_json()`` /
        ``request.json`` 读取，键值采用 canary（pickle 时按源码是否需要 base64 包裹）。
        """
        import base64 as _b64
        import pickle as _pickle
        blob = (f"{finding.rule_id} {finding.category} {finding.message} "
                f"{' '.join(finding.cwe_ids or [])}").lower()
        if not any(h in blob for h in (
                "deserial", "pickle", "yaml", "marshal", "unsafe-load",
                "unsafe_load", "cwe-502")):
            return {}
        fp = Path(str(finding.file_path or ""))
        try:
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return {}
        # 取 Finding 所在函数体（若可定位）以避免扫描整文件误取无关键
        snippet = src
        try:
            import ast as _ast
            tree = _ast.parse(src)
            line = int(getattr(getattr(finding, "location", None), "start_line", 0) or 0)
            best = None
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    end = getattr(node, "end_lineno", None) or node.lineno
                    if node.lineno <= line <= end and (best is None or
                                                       (end - node.lineno) <
                                                       (best[1] - best[0])):
                        best = (node.lineno, end)
            if best:
                snippet = "\n".join(src.splitlines()[best[0] - 1:best[1]])
        except Exception:  # noqa: BLE001
            pass
        if "get_json" not in snippet and "request.json" not in snippet:
            return {}
        keys = set(re.findall(r"\.get\s*\(\s*['\"]([A-Za-z_][\w-]*)['\"]", snippet))
        keys |= set(re.findall(r"\[\s*['\"]([A-Za-z_][\w-]*)['\"]\s*\]", snippet))
        if not keys:
            return {}
        canary = "__OSD_CANARY_7f3a__"
        is_yaml = "yaml" in blob or "yaml" in src.lower()
        raw: bytes = canary.encode() if is_yaml else _pickle.dumps(canary)
        if "b64decode" in src or "base64" in src:
            val = _b64.b64encode(raw).decode("ascii")
        else:
            val = raw.decode("latin1") if not is_yaml else canary
        return {k: val for k in sorted(keys)}

    @staticmethod
    def _json_body_payloads(finding: Finding, assume_json: bool = False) -> dict[str, str]:
        """通用 JSON body 载荷：Finding 所在函数读取 get_json / request.json / api.payload 时，
        按函数内 ``.get('k')`` / ``['k']`` 提取键并生成带 canary 的值（url/cmd/template/path 用对应载荷）。

        反序列化 Finding 走专用 pickle/yaml 载荷（_deser_json_payloads）。
        """
        deser = EntryDriver._deser_json_payloads(finding)
        if deser:
            return deser
        fp = Path(str(finding.file_path or ""))
        try:
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return {}
        snippet = src
        try:
            import ast as _ast
            tree = _ast.parse(src)
            line = int(getattr(getattr(finding, "location", None), "start_line", 0) or 0)
            best = None
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    end = getattr(node, "end_lineno", None) or node.lineno
                    if node.lineno <= line <= end and (best is None or
                                                       (end - node.lineno) <
                                                       (best[1] - best[0])):
                        best = (node.lineno, end)
            if best:
                snippet = "\n".join(src.splitlines()[best[0] - 1:best[1]])
        except Exception:  # noqa: BLE001
            pass
        if not assume_json and not any(t in snippet for t in (
                "get_json", "request.json", "api.payload", "request.data", "request.body")):
            return {}
        keys = set(re.findall(r"\.get\s*\(\s*['\"]([A-Za-z_][\w-]*)['\"]", snippet))
        keys |= set(re.findall(r"\[\s*['\"]([A-Za-z_][\w-]*)['\"]\s*\]", snippet))
        if not keys:
            return {}
        canary = "__OSD_CANARY_7f3a__"
        out: dict[str, str] = {}
        for k in sorted(keys)[:30]:
            kl = k.lower()
            if kl.endswith(("_url", "_uri", "url", "uri", "_link")) or "endpoint" in kl:
                out[k] = "http://127.0.0.1:1/" + canary
            elif "cmd" in kl or "command" in kl:
                out[k] = canary + "; id"
            elif "template" in kl:
                out[k] = "{{7*7}}" + canary
            elif (kl in ("file", "filename", "filepath", "path")
                  or kl.endswith(("_file", "_filename", "_path", "filepath"))):
                out[k] = "../../" + canary
            else:
                out[k] = canary
        return out

    def build_probe_script(self, finding: Finding, workspace_root: Path,
                           target_root: Optional[Path] = None,
                           app_file: Optional[str] = None,
                           params: Optional[dict[str, str]] = None,
                           replay: Optional[dict[str, Any]] = None) -> str:
        """为 Flask 候选生成探针脚本源码。

        :param finding: Flask 候选 Finding。
        :param workspace_root: 仓库根（挂载为容器 /workspace）；据此把宿主绝对路径
            换算为容器内路径。
        :param target_root: 被测工程根（仓库外目标时用于路径换算）。
        :param app_file: Blueprint 应用的实际入口文件（省略时用 finding 所在文件）。
        :param params: 请求参数覆盖（LLM/反馈闭环给出）。
        :param replay: 单请求重放规格 {route, method, params}（PoC 复验用）。
        :return: 脚本源码。
        """
        container_path: str = self._to_container(
            Path(app_file or finding.file_path), workspace_root, target_root)
        cookies = self._deser_cookie_payloads(finding)
        json_body = self._json_body_payloads(finding)
        req_keys = self._request_key_sections(finding)
        session_keys = self._session_keys_for_finding(
            finding, target_root if target_root is not None else workspace_root)
        return (_FLASK_PROBE_TEMPLATE
                .replace("@@FILE@@", json.dumps(container_path))
                .replace("@@PARAMS@@", json.dumps({str(k): str(v) for k, v in (params or {}).items()}))
                .replace("@@COOKIES@@", json.dumps(cookies))
                .replace("@@JSON_BODY@@", json.dumps(json_body))
                .replace("@@REQ_KEYS@@", json.dumps(req_keys))
                .replace("@@SESSION_KEYS@@", repr(session_keys))
                .replace("@@MAX_ROUTES@@", str(self._max_routes()))
                .replace("@@REPLAY@@", repr(replay or None)))

    def build_django_probe(self, finding: Finding, workspace_root: Path,
                           entry: dict[str, Any]) -> str:
        """为 Django 候选生成探针脚本源码。

        :param finding: Django 候选 Finding。
        :param workspace_root: 仓库根（挂载为 /workspace）。
        :param entry: detect() 返回的 django 条目（含 root/settings）。
        :return: 脚本源码。
        """
        root_abs = Path(entry["root"])
        cont_root: str = container_root_for(root_abs, workspace_root)
        settings: str = str(entry["settings"])
        return (_DJANGO_PROBE_TEMPLATE
                .replace("@@ROOT@@", json.dumps(cont_root))
                .replace("@@SETTINGS@@", json.dumps(settings))
                .replace("@@MAX_ROUTES@@", str(self._max_routes())))

    def build_django_http_probe(self, finding: Finding, workspace_root: Path,
                                entry: dict[str, Any],
                                extra_keys: Optional[list[str]] = None,
                                params: Optional[dict[str, str]] = None,
                                replay: Optional[dict[str, Any]] = None,
                                routes_override: Optional[list[str]] = None) -> str:
        """为 Django 候选生成"真 HTTP"探针脚本源码。

        探针内：依赖桩(缺包才注入) -> django.setup + 免 CSRF -> 三层补丁 -> migrate
        -> 会话直连(活跃用户+session cookie+_auth_user_hash) -> 同进程 WSGI 起服
        -> 对 "该 Finding 视图函数对应路由" 逐个 GET/POST 携带 canary 载荷。

        参数定位（通用，不特化 pygoat）：
        - 用 AST 扫该视图函数读取的 request 键（extra_keys），避免只靠通配参数包；
        - 路由用 hosts 侧直接注册匹配 + 探针内可退化为全 resolver 枚举。

        :param finding: Django 候选 Finding。
        :param workspace_root: 仓库根（挂载为 /workspace）。
        :param entry: detect() 的 django 条目（root/settings）。
        :param extra_keys: 额外请求键（来自视图函数读取点）。
        :param params: LLM/静态给出的精确参数 {key: value}（覆盖通配值，可含 canary）。
        :return: 脚本源码。
        """
        root_abs = Path(entry["root"])
        cont_root: str = container_root_for(root_abs, workspace_root)
        func: Optional[str] = _view_func_for_finding(finding)
        if routes_override is not None:
            routes: list[str] = list(routes_override)
        else:
            routes = _routes_for_func(root_abs, func) if func else []
            if not routes and finding.file_path:
                # 兜底：至少探测 '/'（可能有跨文件的 include 注册）
                routes = ["/"]
        extra: list[str] = list(extra_keys or [])
        if func and finding.file_path:
            # AST 读点键并入载荷（去重、去通配包已含项由模板处理）
            for k in _request_keys_in_func(Path(finding.file_path), func):
                if k not in extra:
                    extra.append(k)
        settings: str = str(entry["settings"])
        param_json: dict[str, str] = {str(k): str(v) for k, v in (params or {}).items()}
        json_body = self._json_body_payloads(finding)
        return (_DJANGO_HTTP_PROBE_TEMPLATE
                .replace("@@ROOT@@", json.dumps(cont_root))
                .replace("@@SETTINGS@@", json.dumps(settings))
                .replace("@@ROUTES@@", json.dumps(routes))
                .replace("@@EXTRA@@", json.dumps(extra))
                .replace("@@PARAMS@@", json.dumps(param_json))
                .replace("@@JSON_BODY@@", json.dumps(json_body))
                .replace("@@MAX_ROUTES@@", str(self._max_routes()))
                .replace("@@REPLAY@@", repr(replay or None)))

    def build_dast_probe(self, entry: dict[str, Any], workspace_root: Path,
                         replay: Optional[dict[str, Any]] = None) -> str:
        """生成"缺鉴权"路线级 DAST 探针脚本（与 findings 无关）。

        :param entry: detect() 的 django 条目（root/settings）。
        :param workspace_root: 仓库根（挂载为 /workspace）。
        :param replay: 单请求复验规格 {route, method, params, rule, marker}；None 表示全量扫描。
        :return: 脚本源码。
        """
        root_abs = Path(entry["root"])
        cont_root: str = container_root_for(root_abs, workspace_root)
        return (_DAST_PROBE_TEMPLATE
                .replace("@@ROOT@@", json.dumps(cont_root))
                .replace("@@SETTINGS@@", json.dumps(str(entry["settings"])))
                .replace("@@REPLAY@@", repr(replay or None)))

    @staticmethod
    def _to_container(path: Path, workspace_root: Path,
                      target_root: Optional[Path] = None) -> str:
        """宿主路径 -> 容器内路径。

        约定：位于仓库内 -> ``/workspace/<相对路径>``；仓库**外**的目标工程 ->
        ``/target/<相对 target 根的路径>``（与 sandbox 挂载点、provision 一致）。
        旧实现在仓库外会返回宿主绝对路径（容器内不存在）导致探针必失败。

        :param path: 宿主路径。
        :param workspace_root: 仓库根（挂载为 /workspace）。
        :param target_root: 被测工程根（仓库外时用于换算 /target 下的相对路径）。
        :return: 容器内路径。
        """
        p = Path(path).resolve()
        try:
            return "/workspace/" + p.relative_to(Path(workspace_root).resolve()).as_posix()
        except ValueError:
            pass
        if target_root is not None:
            try:
                return (OUTSIDE_TARGET_MOUNT + "/"
                        + p.relative_to(Path(target_root).resolve()).as_posix())
            except ValueError:
                pass
        return OUTSIDE_TARGET_MOUNT + "/" + p.name

    def build_fastapi_probe(self, finding: Finding, workspace_root: Path,
                            entry: dict[str, Any],
                            params: Optional[dict[str, str]] = None,
                            replay: Optional[dict[str, Any]] = None) -> str:
        """生成 FastAPI 探针（TestClient 同进程，sink 双轨/策略计数）。

        :param finding: 候选 Finding（暂不强依赖其位置，按应用全路由探测）。
        :param workspace_root: 仓库根。
        :param entry: detect() 的 fastapi 条目（root/app_file）。
        :param params: LLM/静态给出的精确参数。
        :param replay: 单请求重放规格 {route, method, params}（PoC 复验用）。
        :return: 脚本源码。
        """
        cont_app = self._to_container(Path(entry["app_file"]), workspace_root, entry.get("root"))
        cont_root = container_root_for(Path(entry["root"]), workspace_root)
        json_body = self._json_body_payloads(finding, assume_json=True)
        return (_FASTAPI_PROBE_TEMPLATE
                .replace("@@ROOT@@", json.dumps(cont_root))
                .replace("@@APPFILE@@", json.dumps(cont_app))
                .replace("@@PARAMS@@", json.dumps({str(k): str(v) for k, v in (params or {}).items()}))
                .replace("@@JSON_BODY@@", json.dumps(json_body))
                .replace("@@MAX_ROUTES@@", str(self._max_routes()))
                .replace("@@REPLAY@@", repr(replay or None)))

    def build_fastapi_dast(self, entry: dict[str, Any], workspace_root: Path,
                           replay: Optional[dict[str, Any]] = None) -> str:
        """生成 FastAPI DAST（反射 XSS）探针。

        :param entry: detect() 的 fastapi 条目。
        :param workspace_root: 仓库根。
        :param replay: 单请求复验规格；None 表示全量扫描。
        :return: 脚本源码。
        """
        cont_app = self._to_container(Path(entry["app_file"]), workspace_root, entry.get("root"))
        cont_root = container_root_for(Path(entry["root"]), workspace_root)
        return (_FASTAPI_DAST_TEMPLATE
                .replace("@@ROOT@@", json.dumps(cont_root))
                .replace("@@APPFILE@@", json.dumps(cont_app))
                .replace("@@REPLAY@@", repr(replay or None)))

    def build_flask_dast(self, entry: dict[str, Any], workspace_root: Path,
                         replay: Optional[dict[str, Any]] = None) -> str:
        """生成 Flask DAST（反射 XSS）探针。

        :param entry: detect_project_entry_flask() 的条目（root/app_file）。
        :param workspace_root: 仓库根。
        :param replay: 单请求复验规格；None 表示全量扫描。
        :return: 脚本源码。
        """
        cont_app = self._to_container(Path(entry["app_file"]), workspace_root, entry.get("root"))
        cont_root = container_root_for(Path(entry["root"]), workspace_root)
        session_keys = self._session_keys_for_root(Path(entry.get("root") or "."))
        return (_FLASK_DAST_TEMPLATE
                .replace("@@ROOT@@", json.dumps(cont_root))
                .replace("@@APPFILE@@", json.dumps(cont_app))
                .replace("@@SESSION_KEYS@@", repr(session_keys))
                .replace("@@REPLAY@@", repr(replay or None)))

    @staticmethod
    def parse_dast_full(stdout: str) -> dict[str, Any]:
        """解析 DAST 探针输出（三类：缺鉴权 / 反射 XSS / 缺 CSRF）。

        :param stdout: 容器输出。
        :return: {"missing_auth":[...], "xss":[...], "csrf":[...], "routes_tried": int}。
        """
        for line in reversed((stdout or "").strip().splitlines()):
            if line.lstrip().startswith("{"):
                try:
                    data = json.loads(line)
                    return {
                        "missing_auth": list(data.get("dast_missing_auth") or []),
                        "xss": list(data.get("dast_xss") or []),
                        "csrf": list(data.get("dast_csrf") or []),
                        "routes_tried": int(data.get("routes_tried") or 0),
                    }
                except json.JSONDecodeError:
                    continue
        return {"missing_auth": [], "xss": [], "csrf": [], "routes_tried": 0}

    @staticmethod
    def parse_result(stdout: str) -> Optional[dict[str, Any]]:
        """从探针 stdout 解析最后一行 JSON。

        :param stdout: 容器 stdout。
        :return: dict 或 None。
        """
        lines = [ln for ln in (stdout or "").strip().splitlines() if ln.lstrip().startswith("{")]
        if not lines:
            return None
        try:
            return json.loads(lines[-1])
        except json.JSONDecodeError:
            return None
