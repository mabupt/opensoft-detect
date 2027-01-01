"""PoC 独立复验：不重跑静态/LLM，只用 PoC 文件在干净沙箱副本重放并核对动态证据。

用法::

    python scripts/verify_poc.py output/pocs/<hash>.json [<hash2>.json ...]

判定标准（与主流程一致，只看动态证据，不信任任何 LLM 文字）：
- 重新生成对应探针并在被测工程副本上执行；
- 用 evidence 归因（文件+行号/类别）核对：归属于该 Finding 的 track_b（canary 到达 sink）
  或类别匹配的策略命中 > 0，且（若 PoC 记录了 route）存在同 route/method 的强证据；
- 通过返回 0，失败返回 1；结果打印 JSON。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config import Config  # noqa: E402
from models import Finding, Location, Severity, ToolName  # noqa: E402
from modules.dynamic_verification.entry_driver import EntryDriver  # noqa: E402
from modules.dynamic_verification.evidence import attribute_finding  # noqa: E402
from modules.dynamic_verification.runner import (  # noqa: E402
    _app_requires, _policy_relevant, classify_dual_track)
from modules.dynamic_verification.sandbox import DockerExecutor  # noqa: E402


def _finding_from_poc(poc: dict[str, Any]) -> Finding:
    line = int(poc.get("line") or 1)
    return Finding(
        id=str(poc.get("finding_id") or "poc"),
        tool=ToolName.DYNAMIC,
        rule_id=str(poc.get("rule_id") or ""),
        rule_name=str(poc.get("rule_name") or ""),
        category=str(poc.get("category") or ""),
        cwe_ids=list(poc.get("cwe_ids") or []),
        message="",
        severity=Severity.HIGH,
        file_path=str(poc.get("file") or ""),
        location=Location(file_path=str(poc.get("file") or ""), start_line=line, end_line=line),
    )


#: 是否在复验前自动构建项目依赖镜像（--no-provision 可跳过，走基础镜像 + 浅依赖）
_PROVISION = True


def _verify_dast(poc_path: Path, poc: dict[str, Any], timeout: int = 180) -> dict[str, Any]:
    """DAST PoC 单请求复验：按记录的 route/method/params 重放并检查同一类 DAST 命中。"""
    target = Path(str(poc.get("target") or ""))
    if not target.is_dir():
        return {"poc": str(poc_path), "poc_kind": "dast", "passed": False,
                "reason": f"target 不存在：{target}"}
    rule = str(poc.get("rule_id") or "")
    framework = str(poc.get("framework") or "").lower()
    entry: dict[str, Any] = dict(poc.get("entry") or {})
    driver = EntryDriver()
    if not entry:
        if framework == "django":
            from modules.dynamic_verification.entry_driver import detect_project_entry
            entry = detect_project_entry(target) or {}
        elif framework == "fastapi":
            from modules.dynamic_verification.entry_driver import detect_project_entry_fastapi
            entry = detect_project_entry_fastapi(target) or {}
        else:
            from modules.dynamic_verification.entry_driver import detect_project_entry_flask
            entry = detect_project_entry_flask(target) or {}
    if not entry:
        return {"poc": str(poc_path), "poc_kind": "dast", "passed": False,
                "reason": "无法定位应用入口"}
    req = poc.get("request") if isinstance(poc.get("request"), dict) else {}
    route = str(req.get("route") or poc.get("route") or "/")
    method = str(req.get("method") or poc.get("method") or "GET").upper()
    params = {str(k): str(v) for k, v in (req.get("params") or {}).items()}
    marker = next((v for v in params.values() if "<" in v and ">" in v), "")
    if not marker:
        marker = next(iter(params.values()), "")
    replay = {"route": route, "method": method, "params": params,
              "rule": rule, "marker": marker}
    cfg = Config(target=target.resolve(), dynamic_attempts=True)
    ws = cfg.paths.workspace_root
    kind = framework or str(entry.get("kind") or "")
    if kind == "django":
        script = driver.build_dast_probe(entry, ws, replay=replay)
        pip: list[str] = ["requests"]
        run_timeout = max(timeout, 300)
    elif kind == "fastapi":
        script = driver.build_fastapi_dast(entry, ws, replay=replay)
        pip = ["fastapi", "httpx", "email-validator", "python-multipart", "jinja2"]
        run_timeout = max(timeout, 180)
        for dep in _app_requires(target):
            if dep.lower() not in {p.lower() for p in pip}:
                pip.append(dep)
    elif kind == "flask":
        script = driver.build_flask_dast(entry, ws, replay=replay)
        pip = ["flask", "requests"]
        run_timeout = min(timeout, 120)
        for dep in _app_requires(target):
            if dep.lower() not in {p.lower() for p in pip}:
                pip.append(dep)
    else:
        return {"poc": str(poc_path), "poc_kind": "dast", "passed": False,
                "reason": f"未知入口类型：{kind}"}
    if _PROVISION:
        try:
            from modules.dynamic_verification.provision import ensure_project_image
            tag = ensure_project_image(target, cfg)
            if tag:
                cfg.docker.image = tag
        except Exception:  # noqa: BLE001
            pass
    executor = DockerExecutor(cfg.docker)
    if not executor.available():
        return {"poc": str(poc_path), "poc_kind": "dast", "passed": False,
                "reason": "docker 不可用"}
    scratch = cfg.paths.output_dir / ".probe_tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    sp = scratch / f"verify_dast_{poc_path.stem}.py"
    sp.write_text(script, encoding="utf-8")
    res = executor.run_script(ws, sp, pip_install=pip, timeout=run_timeout,
                              protect=[cfg.target])
    stdout = (res.stdout or "") + (res.stderr or "")
    data = EntryDriver.parse_dast_full(stdout)
    routes_tried = int(data.get("routes_tried") or 0)
    hits: list[dict[str, Any]] = []
    if rule == "dast/reflected-xss":
        hits = [h for h in data.get("xss") or []
                if str(h.get("route") or "") == route
                and (not h.get("method") or str(h.get("method")).upper() == method)]
    elif rule == "dast/missing-auth":
        hits = [h for h in data.get("missing_auth") or []
                if str(h.get("route") or "") == route]
    elif rule == "dast/missing-csrf":
        hits = [h for h in data.get("csrf") or []
                if str(h.get("route") or "") == route]
    else:
        hits = []
    passed = bool(hits) and routes_tried == 1
    reason = "" if passed else (
        f"未复现 DAST 命中（rule={rule}，routes_tried={routes_tried}，"
        f"probe_tail={stdout[-200:]!r}）")
    return {
        "poc": str(poc_path), "poc_kind": "dast", "finding_id": poc.get("finding_id"),
        "passed": passed, "rule_id": rule, "expected_route": route,
        "expected_method": method, "replayed_request": replay,
        "routes_tried": routes_tried, "evidence": hits[:3], "reason": reason,
    }


def verify_one(poc_path: Path, timeout: int = 180) -> dict[str, Any]:
    """重放单个 PoC，返回验证结果字典。"""
    poc = json.loads(poc_path.read_text(encoding="utf-8"))
    if str(poc.get("poc_kind") or "") == "dast":
        return _verify_dast(poc_path, poc, timeout=timeout)
    target = Path(str(poc.get("target") or ""))
    if not target.is_dir():
        return {"poc": str(poc_path), "passed": False, "reason": f"target 不存在：{target}"}
    finding = _finding_from_poc(poc)
    cfg = Config(target=target.resolve(), dynamic_attempts=True)
    ws = cfg.paths.workspace_root
    driver = EntryDriver()
    entry: dict[str, Any] = poc.get("entry") or {}
    if not entry:
        try:
            entry = driver.detect(finding)
        except Exception as exc:  # noqa: BLE001
            return {"poc": str(poc_path), "passed": False, "reason": f"入口探测失败：{exc}"}
    kind = str(entry.get("kind") or poc.get("framework") or "")
    params = poc.get("params") or {}
    # 单请求重放规格（优先用记录的精确触发请求）
    replay = poc.get("request") if isinstance(poc.get("request"), dict) else None
    if not replay or not replay.get("route"):
        replay = {"route": str(poc.get("route") or "/"),
                  "method": str(poc.get("method") or "GET"),
                  "kind": "", "params": params}
    replay_used = False
    if kind == "flask":
        script = driver.build_probe_script(finding, ws, cfg.target,
                                           app_file=entry.get("app_file"), params=params,
                                           replay=replay)
        replay_used = True
        pip: list[str] = ["flask", "requests"]
        run_timeout = min(timeout, 120)
        for dep in _app_requires(target):
            if dep.lower() not in {p.lower() for p in pip}:
                pip.append(dep)
    elif kind == "fastapi":
        script = driver.build_fastapi_probe(finding, ws, entry, params=params,
                                            replay=replay)
        replay_used = True
        pip = ["fastapi", "httpx", "email-validator", "python-multipart", "jinja2"]
        run_timeout = max(timeout, 180)
        for dep in _app_requires(target):
            if dep.lower() not in {p.lower() for p in pip}:
                pip.append(dep)
    elif kind == "django":
        if bool(getattr(cfg, "dynamic_http", True)):
            script = driver.build_django_http_probe(finding, ws, entry, params=params,
                                                    replay=replay)
            replay_used = True
            pip = ["requests"]
            run_timeout = max(timeout, 240)
        else:
            script = driver.build_django_probe(finding, ws, entry)
            pip = ["django"]
            run_timeout = min(timeout, 120)
    else:
        return {"poc": str(poc_path), "passed": False, "reason": f"未知入口类型：{kind}"}

    # 与主流程一致：尽量复用已供给镜像
    if _PROVISION:
        try:
            from modules.dynamic_verification.provision import ensure_project_image
            tag = ensure_project_image(target, cfg)
            if tag:
                cfg.docker.image = tag
        except Exception:  # noqa: BLE001
            pass
    executor = DockerExecutor(cfg.docker)
    if not executor.available():
        return {"poc": str(poc_path), "passed": False, "reason": "docker 不可用"}
    scratch = cfg.paths.output_dir / ".probe_tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    sp = scratch / f"verify_{poc_path.stem}.py"
    sp.write_text(script, encoding="utf-8")
    res = executor.run_script(ws, sp, pip_install=pip, timeout=run_timeout,
                              protect=[cfg.target])
    stdout = (res.stdout or "") + (res.stderr or "")
    result = EntryDriver.parse_result(stdout)
    if result is None:
        return {"poc": str(poc_path), "passed": False,
                "reason": f"探针未输出结果：{stdout[-200:]}"}
    if "error" in result:
        return {"poc": str(poc_path), "passed": False,
                "reason": f"{result.get('error')}: {str(result.get('detail'))[:300]}"}
    attr = attribute_finding(finding, result)
    matched = attr.get("evidence") or []
    pol_names = sorted({pol for e in matched for pol in (e.get("policies") or [])})
    if attr.get("attribution") == "global_fallback":
        policy_rel = _policy_relevant(finding, result)
    else:
        policy_rel = bool(pol_names) and _policy_relevant(
            finding, {"policy_samples": [{"policy": n} for n in pol_names]})
    policy_used = int(attr.get("policy") or 0) if policy_rel else 0
    verdict = classify_dual_track(int(attr.get("track_a") or 0),
                                  int(attr.get("track_b") or 0), policy_used)
    expected_route = str(poc.get("route") or "")
    expected_method = str(poc.get("method") or "")
    strong = [e for e in matched if int(e.get("tainted") or 0) > 0
              or (policy_used > 0 and int(e.get("policy") or 0) > 0)]
    route_hits = [e for e in strong if not expected_route or e.get("route") == expected_route]
    if expected_method:
        route_hits = [e for e in route_hits if not e.get("method") or e.get("method") == expected_method]
    routes_tried = int(result.get("routes_tried") or 0)
    single_ok = (not replay_used) or routes_tried == 1
    passed = bool(route_hits) and verdict == "confirmed" and single_ok
    reason = ""
    if not passed:
        reason = (f"未复现（verdict={verdict}，route_hits={len(route_hits)}，"
                  f"routes_tried={routes_tried}）")
    return {
        "poc": str(poc_path),
        "finding_id": poc.get("finding_id"),
        "passed": passed,
        "verdict": verdict,
        "expected_route": expected_route,
        "expected_method": expected_method,
        "replayed_request": replay if replay_used else "",
        "routes_tried": routes_tried,
        "track_a": attr.get("track_a"),
        "track_b": attr.get("track_b"),
        "policy_used": policy_used,
        "attribution": attr.get("attribution"),
        "evidence": route_hits[:3] or matched[:3],
        "reason": reason,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="PoC 独立复验（沙箱重放，只看动态证据）")
    ap.add_argument("pocs", nargs="+", help="PoC JSON 文件路径")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--json", default="", help="结果写入 JSON 文件")
    ap.add_argument("--no-provision", action="store_true", default=False,
                    help="跳过项目依赖镜像自动构建（重型依赖工程/快速复验）")
    args = ap.parse_args()
    global _PROVISION
    _PROVISION = not bool(args.no_provision)
    results: list[dict[str, Any]] = []
    for p in args.pocs:
        r = verify_one(Path(p), timeout=args.timeout)
        results.append(r)
        print(json.dumps(r, ensure_ascii=False))
    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
    return 0 if all(r.get("passed") is not False for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
