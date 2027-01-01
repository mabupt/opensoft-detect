"""动态验证证据归因与 PoC 摘要（P0）。

探针在容器内收集每秒 sink 调用、轨道B 污点命中、策略命中时都会附带**目标工程内调用帧**
（file/line）与当前 route/method；本模块负责：

1. ``collect_evidence``：把探针里的三条记录流聚合成紧凑 evidence 列表（容器内运行）；
2. ``attribute_finding``：把 evidence 按文件/行归属到 Finding（宿主机运行），
   只有归属到该 Finding 的 track_b / policy 命中才可用于 confirmed；
3. ``build_poc``：把 confirmed 结果整理为可分享/可重放的 PoC 字典。
"""

from __future__ import annotations

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:  # 仅类型标注；避免探针内提前 import 宿主机 models 遮蔽被测应用同名模块
    from models import Finding

#: sink 函数名 -> 漏洞类别（用于跨线程（如 aiosqlite/线程池）拿不到目标文件帧时的类别级归因）
_SINK_FAMILY: dict[str, str] = {
    "execute": "sql_injection", "executemany": "sql_injection", "executescript": "sql_injection",
    "eval": "code_injection", "exec": "code_injection", "compile": "code_injection",
    "loads": "deserialization", "load": "deserialization",
    "unsafe_load": "deserialization",
    "open": "path_traversal", "remove": "path_traversal", "rmdir": "path_traversal",
    "unlink": "path_traversal", "rmtree": "path_traversal", "move": "path_traversal",
    "copy": "path_traversal", "copy2": "path_traversal",
    "system": "cmd_injection", "popen": "cmd_injection", "spawn": "cmd_injection",
    "run": "cmd_injection", "Popen": "cmd_injection", "call": "cmd_injection",
    "check_call": "cmd_injection", "check_output": "cmd_injection",
    "getoutput": "cmd_injection",
    "get": "ssrf", "post": "ssrf", "put": "ssrf", "delete": "ssrf", "patch": "ssrf",
    "request": "ssrf", "urlopen": "ssrf",
    "fromstring": "xxe", "parse": "xxe", "XML": "xxe", "iterparse": "xxe",
    "parseString": "xxe",
    "Template": "ssti", "from_string": "ssti", "render_template_string": "ssti",
    "md5": "weak_hash", "sha1": "weak_hash", "sha256": "weak_hash", "new": "weak_hash",
    "pbkdf2_hmac": "weak_hash",
}


def _norm_route(path: str) -> str:
    import re as _re
    p = str(path or "")
    p = _re.sub(r"<[^>]*>", "x", p)
    p = _re.sub(r"\{[^}]*\}", "x", p)
    p = "/".join("x" if seg.isdigit() else seg for seg in p.split("/"))
    return p or "/"


#: 文件级 AST/路由/函数区间缓存：大文件上数百条 Finding 反复解析会导致动态独立发现卡死
_FILE_ROUTE_CACHE: dict[tuple[str, float], tuple[list[tuple[int, int, str]], dict[str, set]]] = {}
_EXPECTED_ROUTE_CACHE: dict[tuple[str, float, int], frozenset[tuple[str, str]]] = {}


def _expected_routes_for_finding(finding: Finding) -> set[tuple[str, str]]:
    """由 AST 找 Finding 所在函数对应的路由（Flask/FastAPI/Django），用于跨线程归因限定路由。

    :return: {(规范化 path, HTTP 方法)}；无法判定返回空集合（表示不限定）。
    """
    try:
        import ast as _ast
        from pathlib import Path as _Path
        from modules.context_enrichment.ast_extractor import RouteExtractor
        fp = _Path(str(finding.file_path or ""))
        if not fp.is_file() or not finding.location:
            return set()
        line = int(finding.location.start_line or 0)
        mtime = fp.stat().st_mtime
        ckey = (str(fp.resolve()), mtime, line)
        cached = _EXPECTED_ROUTE_CACHE.get(ckey)
        if cached is not None:
            return set(cached)
        fkey = (str(fp.resolve()), mtime)
        info = _FILE_ROUTE_CACHE.get(fkey)
        if info is None:
            tree = _ast.parse(fp.read_text(encoding="utf-8", errors="ignore"))
            spans: list[tuple[int, int, str]] = []
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    end = getattr(node, "end_lineno", None) or node.lineno
                    spans.append((node.lineno, end, node.name))
            by_func: dict[str, set] = {}
            for r in RouteExtractor().extract_from_file(fp):
                methods = [str(m).upper() for m in (r.http_methods or ["GET"])]
                for m in methods:
                    by_func.setdefault(r.handler_function, set()).add((_norm_route(r.path), m))
            info = (spans, by_func)
            if len(_FILE_ROUTE_CACHE) > 64:
                _FILE_ROUTE_CACHE.clear()
            _FILE_ROUTE_CACHE[fkey] = info
        spans, by_func = info
        func_name = ""
        best_span = 10**9
        for start, end, name in spans:
            if start <= line <= end and (end - start) < best_span:
                best_span = end - start
                func_name = name
        result = frozenset(by_func.get(func_name, set())) if func_name else frozenset()
        if len(_EXPECTED_ROUTE_CACHE) > 4096:
            _EXPECTED_ROUTE_CACHE.clear()
        _EXPECTED_ROUTE_CACHE[ckey] = result
        return set(result)
    except Exception:  # noqa: BLE001
        return set()


def _evidence_route_matches(ev: dict[str, Any],
                            expected: set[tuple[str, str]]) -> bool:
    if not expected:
        return False
    ev_route = _norm_route(str(ev.get("route") or ""))
    if not ev_route or ev_route == "/" and str(ev.get("route") or "") == "":
        return False
    ev_method = str(ev.get("method") or "").upper()
    for r, m in expected:
        if r == ev_route and (not ev_method or ev_method == m):
            return True
    return False


def _finding_categories(finding: Finding) -> set[str]:
    """汇总 Finding 的明确漏洞类别（字段 + 唯一 CWE 归一化 + 规则关键词）。

    多 CWE 通用规则不再把每个 CWE 都加入类别集合，避免 code-injection 等 Finding
    因附带 CWE-89 而被相邻 SQL sink 跨类别确认；类别不明确时宁可拒绝归因。
    """
    cats: set[str] = set()
    if finding.category:
        cats.add(str(finding.category))
    try:
        from modules.static_analysis.normalize import normalize_category
        nc = normalize_category(finding.rule_id, finding.cwe_ids)
        if nc:
            cats.add(nc)
    except Exception:  # noqa: BLE001
        pass
    cats.discard("")
    blob = f"{finding.rule_id} {finding.rule_name} {finding.message}".lower()
    if "sql" in blob:
        cats.add("sql_injection")
    if "pickle" in blob or "deserializ" in blob:
        cats.add("deserialization")
    if "ssti" in blob or "template-injection" in blob:
        cats.add("ssti")
    import re as _re
    if _re.search(r"\beval\b", blob) or "code-injection" in blob \
            or _re.search(r"\bexec\b", blob):
        cats.add("code_injection")
    if "log-injection" in blob or "log injection" in blob or "log_injection" in blob:
        cats.add("log_injection")
    if "insecure-random" in blob or "insecure_random" in blob or "weak random" in blob:
        cats.add("insecure_random")
    return cats


def collect_evidence(ta: Any, tb: Any, pc: Any, limit: int = 300) -> list[dict[str, Any]]:
    """聚合探针内三条记录流为 evidence 列表（按 file/line/sink/route/method 去重）。

    :param ta: SinkCallTracker（可为 None）。
    :param tb: TaintChecker（可为 None）。
    :param pc: PolicyChecker（可为 None）。
    :param limit: 最大条数（按 tainted/policy/hits 排序取前 N）。
    :return: evidence 列表。
    """
    entries: dict[tuple[str, int, str, str, str], dict[str, Any]] = {}

    def _get(rec: dict[str, Any]) -> dict[str, Any]:
        module = str(rec.get("module") or "")
        line = int(rec.get("line") or 0)
        sink = str(rec.get("sink_name") or "")
        route = str(rec.get("route") or "")
        method = str(rec.get("method") or "")
        k = (module, line, sink, route, method)
        e = entries.get(k)
        if e is None:
            e = {"file": module, "line": line, "sink": sink, "route": route,
                 "method": method, "hits": 0, "tainted": 0, "policy": 0,
                 "policies": [], "frames": []}
            entries[k] = e
        if module:
            pair = [module, line]
            if pair not in e["frames"]:
                e["frames"].append(pair)
        for fr in (rec.get("stack") or [])[:6]:
            if isinstance(fr, (list, tuple)) and len(fr) >= 2:
                pair = [str(fr[0]), int(fr[1] or 0)]
                if pair not in e["frames"]:
                    e["frames"].append(pair)
        return e

    try:
        for c in (ta.calls() if ta is not None else []):
            _get(c)["hits"] += 1
    except Exception:  # noqa: BLE001
        pass
    try:
        for h in (tb.hits() if tb is not None else []):
            _get(h)["tainted"] += 1
    except Exception:  # noqa: BLE001
        pass
    try:
        for p in (pc.hits() if pc is not None else []):
            e = _get(p)
            e["policy"] += 1
            pol = str(p.get("policy") or "")
            if pol and pol not in e["policies"]:
                e["policies"].append(pol)
    except Exception:  # noqa: BLE001
        pass

    out = [e for e in entries.values() if e["hits"] or e["tainted"] or e["policy"]]
    out.sort(key=lambda e: (-(e["tainted"] * 100 + e["policy"] * 10 + e["hits"]),
                            e["file"], e["line"], e["sink"]))
    return out[:limit]


def _norm(path: Any) -> str:
    return str(path or "").replace("\\", "/")


def _container_rel(path: str) -> str:
    """去掉容器挂载前缀，返回目标工程相对路径。"""
    p = _norm(path)
    for pref in ("/workspace/", "/target/"):
        if p.startswith(pref):
            return p[len(pref):]
    return p.lstrip("/")


def _same_file(container_file: str, host_file: str) -> bool:
    rel = _container_rel(container_file)
    h = _norm(host_file)
    if not rel or not h:
        return False
    return h == rel or h.endswith("/" + rel) or h.endswith(rel)


def _sink_compatible(ev: dict[str, Any], cats: set[str]) -> bool:
    """evidence 的 sink 家族与 Finding 类别是否明确兼容（类别未知时拒绝归因）。"""
    sc = _SINK_FAMILY.get(str(ev.get("sink") or ""))
    if not sc or not cats:
        return False
    if sc in cats:
        return True
    if sc == "weak_hash" and "weak_crypto" in cats:
        return True
    return False


def _is_library_path(path: Any) -> bool:
    """判断路径是否位于解释器/第三方库目录（库内调用不应作为目标工程漏洞证据）。"""
    p = _norm(path)
    return any(marker in p for marker in (
        "/site-packages/", "/dist-packages/", "/usr/lib/python", "/usr/local/lib/python",
        "/node_modules/",
    ))


def _evidence_is_library(ev: dict[str, Any]) -> bool:
    """证据是否完全来自库目录（主调用点与全部调用帧都不在目标工程内）。"""
    files: list[str] = []
    if ev.get("file"):
        files.append(str(ev.get("file")))
    for fr in ev.get("frames") or []:
        if isinstance(fr, (list, tuple)) and fr:
            files.append(str(fr[0]))
    return bool(files) and all(_is_library_path(f) for f in files)


def _route_match_key(path: str) -> str:
    """路由匹配键：参数占位/纯数字段统一为 x（如 /items/{id} 与 /items/1 → /items/x）。"""
    return _norm_route(path)


_ROUTE_HANDLER_CACHE: dict[str, dict[tuple[str, str], tuple[str, int]]] = {}


def _route_handler_index(target: Any) -> dict[tuple[str, str], tuple[str, int]]:
    """扫描目标工程路由 → {(规范化路由, 方法): (处理函数文件, 函数定义行号)}。

    用于库内/worker 线程 sink 证据（无目标工程调用帧）的位置回退：
    证据仍要求 tainted>0 + 已知 sink 家族，只是用路由把位置映射到处理函数。
    """
    cache_key = str(Path(str(target or "")).resolve())
    if cache_key in _ROUTE_HANDLER_CACHE:
        return _ROUTE_HANDLER_CACHE[cache_key]
    index: dict[tuple[str, str], tuple[str, int]] = {}
    index_tmp: dict[tuple[str, str], tuple[str, int]] = {}
    target_p = Path(cache_key)
    if not target_p.is_dir():
        _ROUTE_HANDLER_CACHE[cache_key] = index
        return index
    try:
        import ast as _ast
        from modules.context_enrichment.ast_extractor import RouteExtractor, parse_source
    except Exception:  # noqa: BLE001
        _ROUTE_HANDLER_CACHE[cache_key] = index
        return index
    skip_parts = {"venv", ".venv", "env", ".env", "node_modules", "__pycache__",
                  ".git", "site-packages", "dist-packages", ".tox", ".mypy_cache"}
    files: list[Path] = []
    try:
        for p in target_p.rglob("*.py"):
            try:
                rel = p.relative_to(target_p)
            except ValueError:
                continue
            if any(part in skip_parts for part in rel.parts):
                continue
            files.append(p)
            if len(files) >= 800:
                break
    except OSError:
        pass
    files.sort(key=lambda p: (len(p.relative_to(target_p).parts), str(p)))
    func_locs: dict[str, list[tuple[str, int]]] = {}
    for p in files:
        tree = parse_source(p)
        if tree is None:
            continue
        for node in _ast.walk(tree):
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                func_locs.setdefault(node.name, []).append(
                    (str(p), int(getattr(node, "lineno", 1) or 1)))
    ext = RouteExtractor()
    for p in files:
        try:
            routes = ext.extract_from_file(p)
        except Exception:  # noqa: BLE001
            continue
        for r in routes:
            loc_file = r.handler_file or str(p)
            line = int(getattr(getattr(r, "entry_location", None), "start_line", 1) or 1)
            if r.framework == "django":
                fn = (r.handler_function or "").split(".")[-1]
                cands = func_locs.get(fn, [])
                if len(cands) == 1:
                    loc_file, line = cands[0]
                elif "." in (r.handler_function or ""):
                    continue        # 无法唯一定位 Django 视图函数时不猜测
            key_path = _route_match_key(r.path)
            for m in (r.http_methods or ["GET"]):
                index_tmp.setdefault((key_path, str(m).upper()), (loc_file, line))
    index = index_tmp
    _ROUTE_HANDLER_CACHE[cache_key] = index
    return index


def _resolve_route_handler(target: Any, route: str, method: str) -> Optional[tuple[str, int]]:
    """把路由映射到目标工程处理函数 (文件, 定义行号)；无法定位返回 None。"""
    idx = _route_handler_index(target)
    if not idx:
        return None
    key = _route_match_key(route)
    m = str(method or "GET").upper()
    hit = idx.get((key, m))
    if hit:
        return hit
    for (kp, _km), loc in idx.items():
        if kp == key:
            return loc
    return None


def evidence_matches_finding(ev: dict[str, Any], finding: Finding,
                             line_tol: int = 10,
                             cats: Optional[set[str]] = None) -> bool:
    """判断一条 evidence 是否可归因到该 Finding（文件 + 行号邻近 + 类别兼容）。"""
    if cats is not None and not _sink_compatible(ev, cats):
        return False
    hf = finding.file_path
    fline = int(finding.location.start_line) if finding.location else 0
    frames = ev.get("frames") or [[ev.get("file"), ev.get("line")]]
    for fr in frames:
        try:
            f_file, f_line = str(fr[0]), int(fr[1] or 0)
        except (TypeError, ValueError, IndexError):
            continue
        if _same_file(f_file, hf):
            if not fline or not f_line or abs(fline - f_line) <= line_tol:
                return True
    # 兜底：同名文件 + 行号很近（跨挂载路径差异时）
    hb = _norm(hf).rsplit("/", 1)[-1]
    for fr in frames:
        try:
            f_file, f_line = str(fr[0]), int(fr[1] or 0)
        except (TypeError, ValueError, IndexError):
            continue
        if _norm(f_file).rsplit("/", 1)[-1] == hb and fline and f_line \
                and abs(fline - f_line) <= 6:
            return True
    return False


#: 动态独立发现：sink 类别 -> (CWE, 严重程度)
_DYNAMIC_SINK_CWE: dict[str, tuple[str, str]] = {
    "sql_injection": ("CWE-89", "high"),
    "code_injection": ("CWE-95", "high"),
    "deserialization": ("CWE-502", "high"),
    "cmd_injection": ("CWE-78", "high"),
    "ssrf": ("CWE-918", "high"),
    "path_traversal": ("CWE-22", "high"),
    "ssti": ("CWE-1336", "high"),
    "xxe": ("CWE-611", "high"),
}


def _container_to_host(container_file: str, config: Any) -> str:
    """容器内路径 -> 宿主机路径（/workspace 对应 workspace_root；/target 对应 target）。"""
    f = _norm(container_file)
    try:
        if f.startswith("/workspace/"):
            return str(Path(config.paths.workspace_root) / f[len("/workspace/"):])
        if f.startswith("/target/"):
            return str(Path(config.target) / f[len("/target/"):])
    except Exception:  # noqa: BLE001
        pass
    return f


def _host_file_in_scope(host_file: str, config: Any) -> bool:
    """宿主机路径是否落在 workspace_root/target 内（区分 Linux 绝对路径与未映射容器路径）。"""
    try:
        p = Path(host_file).resolve()
        roots = [Path(config.paths.workspace_root).resolve(),
                 Path(config.target).resolve()]
    except Exception:  # noqa: BLE001
        return False
    for root in roots:
        try:
            p.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def dynamic_findings_from_evidence(evidence_items: list[dict[str, Any]],
                                   existing: list[Any], config: Any) -> list[Any]:
    """P1：从探针证据中生成**独立于静态告警**的动态 Finding。

    只接受强证据：track_b（canary 从请求输入到达 sink）> 0、路由非空、sink 属于已知家族；
    与已有 Finding（文件+行号±10+类别兼容）重合的不再重复产出。

    :param evidence_items: 各探针 evidence 条目（可带 _framework/_params 附加键）。
    :param existing: 已有 Finding 列表（用于去重）。
    :param config: 全局配置（路径换算）。
    :return: 新 Finding 列表。
    """
    from models import (ConfidenceLevel, Finding, Location, Severity,
                        ToolName, VulnerabilityStatus)
    seen: set[tuple[str, int, str]] = set()
    out: list[Any] = []
    for ev in evidence_items:
        try:
            if int(ev.get("tainted") or 0) <= 0:
                continue
            sink = str(ev.get("sink") or "")
            cat = _SINK_FAMILY.get(sink)
            route = str(ev.get("route") or "")
            method = str(ev.get("method") or "")
            if not cat or not route or cat not in _DYNAMIC_SINK_CWE:
                continue
            host_file = _container_to_host(str(ev.get("file") or ""), config)
            line = int(ev.get("line") or 0)
            location_kind = "sink_line"
            # Linux 宿主映射后的绝对路径也以 "/" 开头：仅当不在 workspace_root/target
            # 范围内（真正未映射的容器路径）才走库内/路由回退，避免误杀 Linux 上的动态独立发现。
            if (not host_file
                    or (host_file.startswith("/") and not _host_file_in_scope(host_file, config))
                    or _is_library_path(host_file)):
                # 库内/worker 线程 sink（如 aiosqlite）：调用栈无目标工程帧，按路由映射到处理函数
                # 仅限 DB-API 执行类 sink；测试客户端/框架内部调用不得映射成业务路由 SSRF。
                if sink not in ("execute", "executemany", "executescript"):
                    continue
                hit = _resolve_route_handler(getattr(config, "target", ""), route, method)
                if hit is None:
                    continue
                host_file, line = hit
                location_kind = "route_handler"
            elif not host_file:
                continue
            # 同一 sink 行 + 同类别的动态证据只产出一条（避免同一 helper 被多路由重复计数）
            key = (host_file, line, cat)
            if key in seen:
                continue
            # 与已有 Finding 去重（位置邻近或同类别同路由）
            loc_ev = dict(ev)
            if location_kind == "route_handler":
                loc_ev["file"] = host_file
                loc_ev["line"] = line
                loc_ev["frames"] = [[host_file, line]]
            dup = False
            for f in existing:
                cats_f = _finding_categories(f)
                if not _sink_compatible(ev, cats_f):
                    continue
                if evidence_matches_finding(loc_ev, f, line_tol=15, cats=cats_f):
                    dup = True
                    break
                expected_f = _expected_routes_for_finding(f)
                if expected_f and _evidence_route_matches(
                        {"route": route, "method": method}, expected_f):
                    dup = True
                    break
            if dup:
                continue
            seen.add(key)
            cwe, sev_name = _DYNAMIC_SINK_CWE[cat]
            severity = Severity.HIGH if sev_name == "high" else Severity.MEDIUM
            rule_id = f"dynamic/{cat}"
            stubbed = list(ev.get("_stubbed") or [])
            if location_kind == "route_handler":
                message = (
                    f"动态探针在 {method} {route} 的库内/worker 线程 sink {sink} 检测到请求输入"
                    f"（canary）到达危险调用（{Path(str(ev.get('file') or '')).name}:"
                    f"{int(ev.get('line') or 0)}）；按路由映射到处理函数 "
                    f"{Path(host_file).name}:{line}（track_b 强证据）。")
            else:
                message = (
                    f"动态探针在 {method} {route} 触发 sink {sink}：请求输入（canary）"
                    f"到达危险调用 {Path(host_file).name}:{line}（track_b 强证据）。")
            dyn = {
                "verdict": "confirmed", "evidence": "dynamic-sink",
                "sink": sink, "sink_category": cat, "route": route, "method": method,
                "params_used": dict(ev.get("_params") or {}),
                "framework": str(ev.get("_framework") or ""),
                "track_a": int(ev.get("hits") or 0),
                "track_b": int(ev.get("tainted") or 0),
                "policy": int(ev.get("policy") or 0),
                "attribution": "dynamic_only",
                "location_kind": location_kind,
                "stubbed": stubbed[:50],
                "evidence_detail": [ev],
            }
            if location_kind == "route_handler":
                dyn["sink_file"] = str(ev.get("file") or "")
                dyn["sink_line"] = int(ev.get("line") or 0)
            req = ev.get("_request")
            if isinstance(req, dict) and req.get("route"):
                dyn["request"] = {
                    "route": str(req.get("route") or route),
                    "method": str(req.get("method") or method),
                    "kind": str(req.get("kind") or ""),
                    "params": dict(req.get("params") or {}),
                }
                if isinstance(req.get("cookies"), dict) and req.get("cookies"):
                    dyn["request"]["cookies"] = dict(req["cookies"])
                if isinstance(req.get("files"), dict) and req.get("files"):
                    dyn["request"]["files"] = dict(req["files"])
            else:
                dyn["request"] = {"route": route, "method": method,
                                  "kind": "", "params": dict(ev.get("_params") or {})}
            entry_meta = ev.get("_entry")
            if isinstance(entry_meta, dict) and entry_meta:
                dyn["entry"] = entry_meta
            f = Finding(
                id=f"DYNAMIC@{host_file}@{rule_id}@{line}",
                tool=ToolName.DYNAMIC, rule_id=rule_id,
                rule_name=f"Dynamic {cat} (sink: {sink})",
                severity=severity,
                message=message,
                cwe_ids=[cwe], category=cat, file_path=host_file,
                location=Location(file_path=host_file, start_line=line, end_line=line),
                confidence=ConfidenceLevel.MEDIUM if stubbed else ConfidenceLevel.HIGH,
                status=VulnerabilityStatus.DYNAMIC_CONFIRMED,
                metadata={"test_status": "confirmed", "dynamic": dyn},
            )
            out.append(f)
        except Exception:  # noqa: BLE001 - 单条证据异常忽略
            continue
    return out


def attribute_finding(finding: Finding, result: dict[str, Any]) -> dict[str, Any]:
    """把探针结果按证据归因到单个 Finding。

    :param finding: 待判定 Finding。
    :param result: 探针输出 JSON（含 evidence/track_a/track_b/policy）。
    :return: {matched, track_a, track_b, policy, evidence, evidence_total}。
    """
    ev_all: Optional[list[dict[str, Any]]] = None
    if isinstance(result.get("evidence"), list):
        ev_all = result["evidence"]
    global_a = int(result.get("track_a", 0) or 0)
    global_b = int(result.get("track_b", 0) or 0)
    global_p = int(result.get("policy", 0) or 0)
    if ev_all is None:
        # 旧探针/无 evidence 字段：退回全局计数（兼容）
        return {"matched": False, "track_a": global_a, "track_b": global_b,
                "policy": global_p, "evidence": [], "evidence_total": 0,
                "attribution": "global_fallback"}
    cats = _finding_categories(finding)
    weakness = str(finding.metadata.get("finding_kind") or "") == "weakness"
    target_ev = [e for e in ev_all if not _evidence_is_library(e)]
    matched = [e for e in target_ev if evidence_matches_finding(e, finding, cats=cats)]
    attribution = "evidence"
    if not matched and not weakness:
        # 跨线程场景（如 aiosqlite/SQLAlchemy 在 worker 线程执行 sink，调用栈中无目标文件帧）：
        # 仅在类别明确兼容、证据不在库目录、且 AST 能限定到 Finding 所属路由时允许按 sink 家族归因。
        expected = _expected_routes_for_finding(finding)
        fam = [e for e in target_ev
               if (int(e.get("tainted") or 0) > 0 or int(e.get("policy") or 0) > 0)
               and _sink_compatible(e, cats)
               and _evidence_route_matches(e, expected)]
        if fam:
            matched = fam
            attribution = "sink_family_fallback"
        else:
            # 跨线程异步驱动（如 aiosqlite）：证据完全位于库目录，但 canary 污点确实到达 sink，
            # 且 AST 路由与 Finding 类别明确匹配；只接受 tainted>0（不接受库内 policy）。
            lib_fam = [e for e in ev_all
                       if _evidence_is_library(e) and int(e.get("tainted") or 0) > 0
                       and _sink_compatible(e, cats)
                       and _evidence_route_matches(e, expected)]
            if lib_fam:
                matched = lib_fam
                attribution = "library_taint_fallback"
    a = sum(int(e.get("hits") or 0) for e in matched)
    b = sum(int(e.get("tainted") or 0) for e in matched)
    p = sum(int(e.get("policy") or 0) for e in matched)
    return {"matched": bool(matched), "track_a": a, "track_b": b, "policy": p,
            "evidence": matched[:20], "evidence_total": len(ev_all),
            "attribution": attribution}


def build_poc(finding: Finding, dynamic: dict[str, Any], config: Any,
              poc_file: str) -> dict[str, Any]:
    """构造可分享/可重放的 PoC 字典。"""
    loc = finding.location
    return {
        "schema_version": "1.0",
        "poc_kind": "dast" if str(dynamic.get("evidence") or "").startswith("dast/") else "finding",
        "poc_file": poc_file,
        "finding_id": finding.id,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "category": finding.category,
        "cwe_ids": list(finding.cwe_ids or []),
        "severity": finding.severity.value if finding.severity else "",
        "file": finding.file_path,
        "line": loc.start_line if loc else 0,
        "target": str(getattr(config, "target", "")),
        "framework": dynamic.get("framework", ""),
        "entry": dynamic.get("entry") or {},
        "verdict": dynamic.get("verdict", ""),
        "route": dynamic.get("route", ""),
        "method": dynamic.get("method", ""),
        "params": dynamic.get("params_used") or {},
        "request": dynamic.get("request") or {
            "route": dynamic.get("route", ""), "method": dynamic.get("method", ""),
            "kind": "", "params": dynamic.get("params_used") or {}},
        "evidence": dynamic.get("evidence") or [],
        "track_a": dynamic.get("track_a", 0),
        "track_b": dynamic.get("track_b", 0),
        "policy": dynamic.get("policy", 0),
        "attempts": dynamic.get("attempts") or [],
        "stubbed": dynamic.get("stubbed") or [],
        "probe_tail": str(dynamic.get("probe_tail") or "")[-600:],
    }
