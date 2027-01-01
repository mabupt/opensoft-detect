"""模块4 编排入口（runner）。

对模块3 研判后仍需确认的 Finding 做**动态验证**，产出
``output/dynamic_findings.json``。

流程：
1. 载入 verified_findings.json，筛出候选；
2. 判定部署 plan（compose / sqlite / non_db_only / unreachable）；
3. Docker 与镜像就绪（可拉取）后，逐候选尝试**应用入口驱动**：
   自包含 Flask 应用 -> 生成探针脚本进沙箱：先 install() 三层补丁再 import
   应用，开 source 注入兜底，用 test_client 命中路由并携带污点载荷；
4. 按**双轨判定**回写：
   - A+B 都触发 -> confirmed（status=DYNAMIC_CONFIRMED、test_status=confirmed、
     写 KB 闭环）
   - 仅 A -> retry_poc（标记被清洗/参数未到位，由反馈闭环继续重试）
   - 均未触发 -> not_reproduced（**保守：不自动降级为误报**）
5. 无法驱动/跑不起来 -> 降级 skip_reason（app_unreachable / no_entry_driver 等）。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from config import Config
from models import (ConfidenceLevel, Finding, Location, Severity, ToolName,
                    VulnerabilityStatus)
from modules.dynamic_verification.entry_driver import EntryDriver
from modules.dynamic_verification.evidence import (attribute_finding, build_poc,
                                                   dynamic_findings_from_evidence)
from modules.dynamic_verification.sandbox import DockerExecutor, decide_deployment

logger = logging.getLogger("opensoft_detect.dynamic_verification")

#: 单轮动态验证内的探针结果缓存（同一探针脚本只跑一次；大工程多个候选常生成相同脚本）
_PROBE_CACHE: dict[str, Any] = {}
_PROBE_LOCKS: dict[str, threading.Lock] = {}
_PROBE_CACHE_GUARD = threading.Lock()

#: DB 相关规则特征（non_db_only 时跳过数据库类漏洞）
_DB_HINTS: tuple[str, ...] = ("sql-", "sqlite", "sqli", "nosql", "database")

#: 探针 canary 令牌（与 entry_driver 模板里的常量保持一致）
_CANARY: str = "__OSD_CANARY_7f3a__"

#: 动态验证侧 LLM 端点熔断标志（一次调用失败后本轮不再重复调用，避免逐候选重试放大耗时）
_LLM_DOWN: bool = False

#: 策略类别 -> 该类别 Finding 的特征（规则/消息/CWE 子串，用于相关性闸门）
_POLICY_RELEVANCE: dict[str, tuple[str, ...]] = {
    "weak_hash": ("weak", "hash", "md5", "sha1", "cwe-327", "cwe-328", "cwe-916",
                  "cwe-759", "cwe-760", "hashing"),
}


def _app_requires(target: Path, limit: int = 30) -> list[str]:
    """从目标内的 ``*.dist-info/METADATA`` 提取依赖名（PyPI 已打包应用通用）。

    用于 FastAPI 探针安装依赖：wheel 分发的工程常没有 requirements/pyproject，
    但 dist-info/METADATA 里带 ``Requires-Dist``。

    :param target: 目标目录。
    :param limit: 最多返回条数。
    :return: 依赖名（含版本约束）列表。
    """
    out: list[str] = []
    try:
        for md in target.rglob("*.dist-info/METADATA"):
            for line in md.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.startswith("Requires-Dist:"):
                    continue
                spec = line.split(":", 1)[1].strip()
                if ";" in spec:                      # 去掉环境标记
                    spec = spec.split(";", 1)[0].strip()
                name = spec.split("[", 1)[0].split(" ")[0].split("=", 1)[0].split("<", 1)[0] \
                    .split(">", 1)[0].split("~", 1)[0].strip()
                if name and name not in out:
                    out.append(name)
                if len(out) >= limit:
                    return out
    except OSError:
        pass
    return out


def _auth_relevant(finding: Finding) -> bool:
    """Finding 是否属于"鉴权/访问控制"类，适用于缺鉴权差分断言。

    :param finding: 当前 Finding。
    :return: True 表示可用缺鉴权证据。
    """
    blob = f"{finding.rule_id} {finding.rule_name} {finding.message} {' '.join(finding.cwe_ids)}".lower()
    hints = ("auth", "login", "access", "permission", "broken", "session", "otp",
             "cwe-287", "cwe-306", "cwe-862", "cwe-863", "cwe-284", "privilege")
    return any(h in blob for h in hints)


def _policy_relevant(finding: Finding, result: dict) -> bool:
    """策略命中是否与 Finding 类别匹配（避免跨类别误确认）。

    :param finding: 当前 Finding。
    :param result: 探针输出（含 policy_samples）。
    :return: True 表示该策略命中可用于本 Finding 的 confirmed 判定。
    """
    kinds = {str(s.get("policy")) for s in (result.get("policy_samples") or [])}
    if not kinds:
        kinds = {"weak_hash"}
    blob = f"{finding.rule_id} {finding.rule_name} {finding.message} {' '.join(finding.cwe_ids)}".lower()
    for kind in kinds:
        hints = _POLICY_RELEVANCE.get(kind)
        if hints and any(h in blob for h in hints):
            return True
    return False


def _with_canary(value: Any) -> str:
    """把 LLM 参数值里的占位符（__CAN__ / __CANARY__）替换为真实 canary 令牌（支持嵌入值）。"""
    s = str(value)
    for tok in ("__CANARY__", "__CAN__"):
        s = s.replace(tok, _CANARY)
    return s


def _sanitize_llm_params(raw: Any, limit: int = 12) -> dict[str, str]:
    """清洗 LLM 给出的请求参数：过滤伪键/超长键，并保证每个值携带 canary 探针令牌。

    - 拒绝 ``__path__`` 之类双下划线伪键与含 ``:``/换行的键（如 ``cookie:preferences``）；
    - 占位符变体统一替换；值里仍无 canary 时追加 canary（邮箱类保持格式不动）；
    - 值截断到 2000 字符、最多 limit 个键。
    """
    out: dict[str, str] = {}
    if not isinstance(raw, dict):
        return out
    for k, v in list(raw.items())[:limit]:
        key = str(k).strip()
        if not key or len(key) > 64 or key.startswith("__") or ":" in key \
                or any(c in key for c in "\r\n\"'<>"):
            continue
        val = _with_canary(v)[:2000]
        if _CANARY not in val:
            low_key = key.lower()
            if "@" in val or low_key in ("email", "address"):
                # 邮箱类不破坏格式（可把 local part 换成 canary 保持合法）
                if "@" in val:
                    local, _, domain = val.partition("@")
                    val = f"{_CANARY}@{domain}" if domain else val
            else:
                val = val + _CANARY
        out[key] = val
    return out


def _llm_request_params(finding: Finding, config: Config) -> dict[str, str]:
    """让 LLM 依据代码上下文决定"哪个参数、什么值"能流到 sink。

    返回 {参数名: 值}，值中可用占位 __CAN__ 表示应注入 canary 令牌；
    无 Key/调用失败返回 {}（回退到 AST 通配参数）。

    :param finding: Django 候选 Finding。
    :param config: 全局配置。
    :return: 参数覆盖表。
    """
    global _LLM_DOWN
    if os.environ.get("OPENSOFT_DYNAMIC_LLM_PARAMS", "1").strip().lower() in (
            "0", "false", "no", "off"):
        return {}
    try:
        from modules.llm_analysis.roles import get_role_client
        client = get_role_client("poc_writer", config.llm)
        if _LLM_DOWN or not client.is_available():
            return {}
        ctx: dict = finding.metadata.get("code_context") or {}
        code: str = (ctx.get("text") or "")[:3000]
        route_hints: list = finding.metadata.get("route_summary") or []
        if not code:
            return {}
        system = (
            "# prompt_v=param.3\n你为 Web 漏洞动态验证设计请求参数。只输出 JSON，结构：\n"
            '{"params": {"<参数名>": "<值或 __CAN__>"}, "files": ["<文件字段名>"]}\n'
            "规则：把能到达 sink 的输入参数值设为 __CAN__（必须保留该占位符）；只需真正相关字段；"
            "键名用代码里真实读取的参数名，不要输出 __path__/cookie:xx 之类伪键；"
            "需要上传文件的视图在 files 中给出字段名。载荷模板示例："
            "SQL=\"__CAN__' OR '1'='1\"，命令=\"__CAN__; id\"，路径=\"../../__CAN__\"，"
            "SSTI=\"{{7*7}}__CAN__\"，SSRF=\"http://127.0.0.1:1/__CAN__\"。不要输出其它文字。")
        user = (
            f"rule={finding.rule_id}\nsink 行={finding.location.start_line if finding.location else '?'}\n"
            f"候选路由={route_hints}\n"
            f"代码上下文：\n```python\n{code}\n```\n请给出请求参数设计。")
        resp = client.chat_json(system, user)
        return _sanitize_llm_params(resp.get("params") or {})
    except Exception as exc:  # noqa: BLE001 - LLM 失败回退 AST 通配
        _LLM_DOWN = True
        logger.warning("LLM 参数规划失败，回退 AST 通配（本轮后续不再调用 LLM）：%s", exc)
        return {}


def classify_dual_track(track_a_count: int, track_b_count: int,
                        policy_count: int = 0) -> str:
    """判定：confirmed / retry_poc / not_reproduced。

    判据（满足其一即 confirmed）：
    1. 双轨均触发（A>0 且 B>0）—— 污点直达型；
    2. **类别化策略断言命中**（policy>0）—— 策略型（如 weak_hash 用了弱算法），
       canary 口径测不到，由 PolicyChecker 直接断言。

    :param track_a_count: 轨道A sink 调用数。
    :param track_b_count: 轨道B 污点命中数。
    :param policy_count: 策略断言命中数。
    :return: 判定字符串。
    """
    if policy_count > 0:
        return "confirmed"
    if track_a_count > 0 and track_b_count > 0:
        return "confirmed"
    if track_a_count > 0:
        return "retry_poc"
    return "not_reproduced"


def run(verified_path: Path, manifest_path: Path, config: Config) -> Path:
    """执行模块4动态验证。

    :param verified_path: 模块3 产物路径。
    :param manifest_path: 模块0 清单路径。
    :param config: 全局配置。
    :return: dynamic_findings.json 绝对路径。
    """
    global _LLM_DOWN
    _LLM_DOWN = False          # 每次运行重置 LLM 熔断状态
    _PROBE_CACHE.clear()
    _PROBE_LOCKS.clear()
    findings: list[Finding] = _load_findings(verified_path)
    manifest: dict[str, Any] = _load_manifest(manifest_path)
    logger.info("载入 %d 条 Finding 进入动态验证。", len(findings))

    executor = DockerExecutor(config.docker)
    docker_ok: bool = executor.available()
    plan: dict[str, Any] = decide_deployment(manifest, config.docker)
    attempt: bool = bool(getattr(config, "dynamic_attempts", False))

    # 自动供给：动态开启时，先确保"目标依赖已装"的项目镜像（缓存命中即复用）
    if attempt and docker_ok:
        try:
            from modules.dynamic_verification.provision import ensure_project_image
            tag = ensure_project_image(Path(manifest.get("target") or "."), config)
            if tag:
                config.docker.image = tag
                logger.info("动态使用自动供给镜像：%s", tag)
        except Exception as exc:  # noqa: BLE001 - 供给失败沿用原镜像
            logger.warning("自动供给失败（沿用原镜像）：%s", exc)

    # 镜像保障：开启真实探针且 Docker 可用时，缺镜像先尝试拉取一次
    image_ok: bool = False
    if docker_ok:
        image_ok = executor.image_available()
        if attempt and not image_ok:
            image_ok = executor.ensure_image()

    logger.info("部署计划 kind=%s | docker=%s | image=%s | attempt=%s | reason=%s",
                plan["kind"], docker_ok, image_ok, attempt, plan["reason"])

    driver = EntryDriver()
    scratch: Path = config.paths.output_dir / ".probe_tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    # 清空旧 PoC 产物，保证 output/pocs 与本次 dynamic_findings 一致
    pocs_dir = config.paths.output_dir / "pocs"
    if pocs_dir.is_dir():
        for _old in pocs_dir.glob("*.json"):
            try:
                _old.unlink()
            except OSError:
                pass

    candidates: list[Finding] = select_candidates(findings)
    logger.info("候选 Finding：%d / %d", len(candidates), len(findings))

    # 并发度：每个候选使用独立容器与独立副本目录，可并行；docker SDK 的 client 无线程锁，
    # 故每个工作线程使用自己的 DockerExecutor（线程局部）。
    try:
        dyn_concurrency: int = max(1, int(os.environ.get("OPENSOFT_DYNAMIC_CONCURRENCY") or 3))
    except ValueError:
        dyn_concurrency = 3
    http_mode: bool = bool(getattr(config, "dynamic_http", True))

    # 并发预计算：入口探测 + LLM 参数规划（串行时每个候选 1 次 LLM 调用，是动态阶段主要耗时）
    prep: dict[str, tuple[Optional[dict[str, Any]], Optional[dict[str, str]]]] = {}
    if attempt and docker_ok and image_ok and len(candidates) > 1:
        from concurrent.futures import ThreadPoolExecutor

        def _prep(f: Finding) -> tuple[str, dict[str, Any], dict[str, str]]:
            try:
                entry = driver.detect(f)
            except Exception:  # noqa: BLE001
                entry = {"kind": "unsupported"}
            params: dict[str, str] = {}
            kind: str = str(entry.get("kind", ""))
            if kind in ("fastapi", "flask") or (kind == "django" and http_mode):
                params = _llm_request_params(f, config)
            return f.id, entry, params

        with ThreadPoolExecutor(max_workers=dyn_concurrency) as ex:
            for fid, entry, params in ex.map(_prep, candidates):
                prep[fid] = (entry, params)
        logger.info("并发预计算完成：%d 个候选（并发度 %d）", len(prep), dyn_concurrency)

    _tls = threading.local()

    def _executor_for_thread() -> DockerExecutor:
        """线程局部 DockerExecutor（docker SDK client 非线程安全）。"""
        ex = getattr(_tls, "executor", None)
        if ex is None:
            ex = DockerExecutor(config.docker)
            ex.available()
            _tls.executor = ex
        return ex

    def _run_one(finding: Finding) -> dict[str, Any]:
        entry, params = prep.get(finding.id, (None, None))
        exec_ = _executor_for_thread() if dyn_concurrency > 1 else executor
        return _handle_one(finding, exec_, docker_ok, image_ok, plan,
                           manifest, attempt, driver, scratch, config,
                           pre_entry=entry, pre_params=params)

    if dyn_concurrency > 1 and len(candidates) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=dyn_concurrency) as ex:
            results = list(ex.map(_run_one, candidates))
    else:
        results = [_run_one(c) for c in candidates]

    # ---- 动态验证反馈闭环：retry_poc / 探针报错 → LLM 改进参数 → 重试（有界、并发）----
    feedback_stats: dict[str, Any] = {}
    if (os.environ.get("OPENSOFT_DYNAMIC_FEEDBACK", "1").strip().lower()
            not in ("0", "false", "no")):
        try:
            feedback_stats = _run_feedback_loop(
                candidates, results, prep, _executor_for_thread, docker_ok, image_ok,
                plan, manifest, attempt, driver, scratch, config, http_mode)
        except Exception as exc:  # noqa: BLE001
            logger.warning("动态反馈闭环异常（忽略）：%s", exc)

    confirmed_ids: list[str] = []
    pre_status: dict[str, str] = {f.id: f.status.value for f in candidates}
    for finding, dynamic in zip(candidates, results):
        finding.metadata["dynamic"] = dynamic
        if dynamic.get("verdict") == "confirmed":
            finding.status = VulnerabilityStatus.DYNAMIC_CONFIRMED
            finding.metadata["test_status"] = "confirmed"
            if dynamic.get("stubbed"):
                finding.confidence = ConfidenceLevel.MEDIUM
                dynamic["confidence_note"] = "stubbed_modules"
                logger.warning("动态 confirmed 依赖缺包桩（%d 个模块，标中等置信度）：%s",
                               len(dynamic.get("stubbed") or []), finding.id)
            confirmed_ids.append(finding.id)
            logger.info("动态验证 confirmed：%s", finding.id)
        elif dynamic.get("verdict") == "retry_poc":
            logger.warning("动态验证 retry_poc（标记被清洗/参数未到位）：%s", finding.id)
        else:
            logger.info("动态验证 %s：%s（%s）", dynamic.get("verdict"), finding.id,
                        dynamic.get("skip_reason") or dynamic.get("detail", "")[:60])

    _write_pocs(candidates, results, config)
    # 无候选（静态 0 告警或全 FP）时做一次应用级路由扫描，仍可动态独立发现
    route_scan_evidence: list[dict[str, Any]] = []
    if attempt and docker_ok and image_ok and not candidates:
        try:
            route_scan_evidence = _run_route_scan(manifest, config, executor, scratch, driver)
        except Exception as exc:  # noqa: BLE001
            logger.warning("无候选路由扫描异常（忽略）：%s", exc)
    # P1：动态独立发现——强证据（track_b）且不与已有 Finding 重合 → 新增 Finding + PoC
    raw_evidence: list[dict[str, Any]] = list(route_scan_evidence)
    for f, dyn in zip(candidates, results):
        ev_all = dyn.pop("_all_evidence", None)
        all_reqs = dyn.pop("_all_requests", None)
        if not isinstance(ev_all, list) or not ev_all:
            continue
        base_params = dyn.get("params_used") or {}
        framework = dyn.get("framework", "")
        stubbed = list(dyn.get("stubbed") or [])
        entry_meta = dyn.get("entry") or {}
        reqs = all_reqs if isinstance(all_reqs, list) else []
        for e in ev_all:
            if isinstance(e, dict):
                item = dict(e)
                item["_framework"] = framework
                item["_params"] = base_params
                item["_stubbed"] = stubbed
                item["_entry"] = entry_meta
                _rq = next((r for r in reqs if isinstance(r, dict)
                            and str(r.get("route") or "") == str(e.get("route") or "")
                            and str(r.get("method") or "").upper()
                            == str(e.get("method") or "").upper()), None)
                if _rq is not None:
                    item["_request"] = _rq
                    item["_params"] = dict(_rq.get("params") or {})
                raw_evidence.append(item)
    if raw_evidence:
        new_findings = dynamic_findings_from_evidence(raw_evidence, findings, config)
        if new_findings:
            findings.extend(new_findings)
            new_recs = [f.metadata["dynamic"] for f in new_findings]
            _write_pocs(new_findings, new_recs, config)
            logger.info("动态独立发现新增 %d 条 Finding（证据：track_b sink 命中）",
                        len(new_findings))
    _store_confirmed_to_kb(config, findings, confirmed_ids)

    # 路线级 DAST 小扫描（不依赖静态发现）：目前只做"缺鉴权"，产新 Finding
    if attempt and bool(getattr(config, "dynamic_dast", True)) and docker_ok and image_ok:
        try:
            dast = _run_dast_scan(manifest, config, executor, scratch)
            if dast:
                findings.extend(dast)
                _write_pocs(dast, [f.metadata.get("dynamic") or {} for f in dast], config)
                logger.info("DAST 缺鉴权扫描新增 %d 条 Finding。", len(dast))
        except Exception as exc:  # noqa: BLE001 - DAST 失败不影响主结果
            logger.warning("DAST 扫描失败（忽略）：%s", exc)

    # P2：动态上下文（运行期路由/覆盖/冲突），供报告与后续研判复用
    try:
        _write_dynamic_context(candidates, results, raw_evidence, pre_status, findings, config)
    except Exception as exc:  # noqa: BLE001
        logger.warning("写入 dynamic_context.json 失败（忽略）：%s", exc)

    out_path: Path = config.paths.default_dynamic_path
    summary: dict[str, int] = {}
    for f in findings:
        d = f.metadata.get("dynamic") or {}
        key = d.get("verdict", "not_tested")
        summary[key] = summary.get(key, 0) + 1
    payload: dict[str, Any] = {
        "version": "1.1",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "source": str(verified_path),
        "deploy_plan": plan,
        "docker_ok": docker_ok,
        "dynamic_summary": summary,
        "dynamic_feedback": feedback_stats,
        "findings": [f.to_dict() for f in findings],
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("动态验证写入：%s | 结果分布 %s", out_path, summary)
    return out_path


# ---------------------------------------------------------------------------
# 单条处理
# ---------------------------------------------------------------------------

def _handle_one(finding: Finding,
                executor: DockerExecutor,
                docker_ok: bool,
                image_ok: bool,
                plan: dict[str, Any],
                manifest: dict[str, Any],
                attempt: bool,
                driver: EntryDriver,
                scratch: Path,
                config: Config,
                pre_entry: Optional[dict[str, Any]] = None,
                pre_params: Optional[dict[str, str]] = None) -> dict[str, Any]:
    """按降级优先级处理单个候选，返回 dynamic 记录。

    :param pre_entry: 已预计算的入口探测结果（并发预计算时传入，避免重复探测）。
    :param pre_params: 已预计算的 LLM 参数规划结果（并发预计算时传入）。
    """
    base = {"rule": finding.rule_id,
            "attempted_at": datetime.now().isoformat(timespec="seconds")}
    if not docker_ok:
        return {**base, "verdict": "skipped", "skip_reason": "docker_unavailable",
                "detail": "Docker daemon 不可达，无法动态执行"}
    if plan["kind"] == "unreachable":
        return {**base, "verdict": "skipped", "skip_reason": "app_unreachable",
                "detail": plan["reason"]}
    if plan.get("kind") == "non_db_only" and _is_db_like(finding):
        return {**base, "verdict": "skipped", "skip_reason": "db_unreachable",
                "detail": "数据库不可达，仅验证非数据库类漏洞，本 Finding 跳过"}
    if not image_ok:
        return {**base, "verdict": "skipped", "skip_reason": "sandbox_image_missing",
                "detail": f"沙箱镜像 {executor.cfg.image} 未就绪"}
    if not attempt:
        return {**base, "verdict": "skipped", "skip_reason": "no_entry_driver",
                "detail": "未启用 dynamic_attempts（config），不做泛化探针"}

    # 入口驱动探测（Flask / Django）——并发预计算时直接复用
    entry = pre_entry if pre_entry is not None else driver.detect(finding)
    kind: str = entry.get("kind", "unsupported")
    if kind not in ("flask", "django", "fastapi"):
        return {**base, "verdict": "skipped", "skip_reason": "app_unreachable",
                "detail": f"该 Finding 无可用入口驱动（{kind}）：{entry.get('reason')}"}

    http_mode: bool = bool(getattr(config, "dynamic_http", True))
    if kind == "fastapi":
        # FastAPI：TestClient 同进程驱动（httpx 走 ASGI），参数由 LLM/AST 给出
        script = driver.build_fastapi_probe(
            finding, config.paths.workspace_root, entry,
            params=(pre_params if pre_params is not None else _llm_request_params(finding, config)))
        pip = ["fastapi", "httpx", "email-validator", "python-multipart", "jinja2"]
        # 目标若是 PyPI 已打包应用，从 dist-info/METADATA 补其自身依赖
        for dep in _app_requires(Path(entry.get("root") or config.target)):
            if dep.lower() not in {p.lower() for p in pip}:
                pip.append(dep)
        timeout = 300
    elif kind == "flask":
        script = driver.build_probe_script(
            finding, config.paths.workspace_root, config.target,
            app_file=entry.get("app_file"),
            params=(pre_params if pre_params is not None
                    else _llm_request_params(finding, config)))
        pip: list[str] = ["flask", "requests"]
        timeout: int = 120
    elif http_mode:
        # 真 HTTP：同进程 WSGI 起服 + 会话 + 免 CSRF + 按视图路由打点（更真实）
        # 参数：先让 LLM 依据代码上下文给出"流到 sink 的参数与值"，失败回退 AST 通配
        llm_params: dict[str, str] = (
            pre_params if pre_params is not None else _llm_request_params(finding, config))
        script = driver.build_django_http_probe(finding, config.paths.workspace_root,
                                                entry, params=llm_params)
        pip = ["requests"]       # 目标依赖应在沙箱镜像中；requests 是 HTTP 探针自身依赖
        timeout = 240
    else:
        script = driver.build_django_probe(finding, config.paths.workspace_root, entry)
        pip = ["django"]
        timeout = 120
    script_path = scratch / f"probe_{hashlib.sha256(finding.id.encode()).hexdigest()[:12]}.py"
    probe_key = hashlib.sha256(script.encode("utf-8")).hexdigest()
    with _PROBE_CACHE_GUARD:
        key_lock = _PROBE_LOCKS.setdefault(probe_key, threading.Lock())
    with key_lock:
        cached_res = _PROBE_CACHE.get(probe_key)
        if cached_res is not None:
            res = cached_res
        else:
            try:
                script_path.write_text(script, encoding="utf-8")
            except OSError as exc:
                return {**base, "verdict": "skipped", "skip_reason": "probe_write_failed",
                        "detail": str(exc)}
            res = executor.run_script(config.paths.workspace_root, script_path,
                                      pip_install=pip, timeout=timeout,
                                      protect=[config.target])
            _PROBE_CACHE[probe_key] = res
    stdout = (res.stdout or "") + (res.stderr or "")
    result = EntryDriver.parse_result(stdout)

    if result is None:
        return {**base, "verdict": "skipped", "skip_reason": "app_unreachable",
                "detail": f"容器未输出探针报告：{stdout[-400:]}",
                "probe_tail": stdout[-800:]}
    if "error" in result:
        err = str(result.get("error") or "")
        detail = str(result.get("detail") or "")
        skip_reason = "app_unreachable"
        if err == "lifespan_failed":
            skip_reason = "env_incompatible"
        elif err in ("import_failed", "django_setup_failed"):
            low = detail.lower()
            env_hints = ("typeerror", "attributeerror", "importerror", "syntaxerror",
                         "nameerror", "cannot import name", "has no attribute",
                         "takes 0 positional", "too few arguments", "maximum recursion")
            if any(h in low for h in env_hints):
                skip_reason = "env_incompatible"
        return {**base, "verdict": "skipped", "skip_reason": skip_reason,
                "detail": f"{err}: {detail[-400:]}",
                "probe_tail": (detail + "\n" + stdout[-600:])[-800:]}

    global_a = int(result.get("track_a", 0))
    global_b = int(result.get("track_b", 0))
    global_p = int(result.get("policy", 0))
    attr = attribute_finding(finding, result)
    a = int(attr.get("track_a", 0))
    b = int(attr.get("track_b", 0))
    p = int(attr.get("policy", 0))
    matched_ev = attr.get("evidence") or []
    pol_names = sorted({pol for e in matched_ev for pol in (e.get("policies") or [])})
    if attr.get("attribution") == "global_fallback":
        policy_rel = _policy_relevant(finding, result)
    else:
        policy_rel = bool(pol_names) and _policy_relevant(
            finding, {"policy_samples": [{"policy": n} for n in pol_names]})
    policy_used: int = p if policy_rel else 0
    if p > 0 and policy_used == 0:
        logger.info("策略命中 %d 条与 Finding 类别不符，已忽略：%s", p, finding.rule_id)
    if attr.get("attribution") == "evidence" and not attr.get("matched") and (global_a or global_b or global_p):
        logger.info("动态证据未归因到 Finding（全局 a=%d b=%d policy=%d），判定 not_reproduced：%s",
                    global_a, global_b, global_p, finding.id)
    verdict = classify_dual_track(a, b, policy_used)
    # 缺鉴权差分：仅对"鉴权/访问控制"类 Finding 生效（避免把公开页面误判）
    bypass_samples = [
        e for e in (result.get("auth_bypass") or [])
        if e.get("equal") and e.get("anon_status") == 200
        and e.get("auth_status") == 200 and int(e.get("anon_len", 0)) > 0
    ]
    auth_hit: bool = bool(bypass_samples) and _auth_relevant(finding)
    if auth_hit and verdict != "confirmed":
        verdict = "confirmed"
    hit_ev = next((e for e in matched_ev if (e.get("tainted") or e.get("policy"))),
                  matched_ev[0] if matched_ev else {})
    reqs = result.get("requests") if isinstance(result.get("requests"), list) else []
    _hr = str(hit_ev.get("route") or "")
    _hm = str(hit_ev.get("method") or "").upper()
    _req = next((r for r in reqs if isinstance(r, dict)
                 and str(r.get("route") or "") == _hr
                 and str(r.get("method") or "").upper() == _hm), None)
    exact_request = {
        "route": _hr, "method": _hm,
        "kind": str((_req or {}).get("kind") or ""),
        "params": dict((_req or {}).get("params") or {}) if _req else {},
    }
    if _req and isinstance(_req.get("cookies"), dict) and _req.get("cookies"):
        exact_request["cookies"] = dict(_req["cookies"])
    if _req and isinstance(_req.get("files"), dict) and _req.get("files"):
        exact_request["files"] = dict(_req["files"])
    rec = {**base, "verdict": verdict, "track_a": a, "track_b": b,
           "policy": p, "policy_used": policy_used,
           "track_a_total": global_a, "track_b_total": global_b,
           "policy_total": global_p, "attribution": attr.get("attribution", ""),
           "framework": kind, "route": hit_ev.get("route", ""),
           "method": hit_ev.get("method", ""),
           "entry": {k: entry.get(k) for k in ("kind", "root", "app_file", "settings")
                     if entry.get(k)},
           "params_used": {str(k): str(v) for k, v in (pre_params or {}).items()},
           "request": exact_request,
           "stubbed": list(result.get("stubbed") or [])[:50],
           "evidence": matched_ev[:10],
           "_all_evidence": result.get("evidence") if isinstance(result.get("evidence"), list) else None,
           "_all_requests": result.get("requests") if isinstance(result.get("requests"), list) else None,
           "auth_bypass_hit": auth_hit,
           "routes_tried": result.get("routes_tried", 0),
           "probe_tail": stdout[-600:]}
    if policy_used > 0:
        rec["policy_samples"] = result.get("policy_samples") or []
    if auth_hit:
        rec["auth_bypass_samples"] = bypass_samples[:3]
    return rec


# ---------------------------------------------------------------------------
# 动态验证反馈闭环（2.0 第二阶段）
# ---------------------------------------------------------------------------

def _run_feedback_loop(candidates: list[Finding], results: list[dict[str, Any]],
                       prep: dict[str, Any], executor_getter: Any,
                       docker_ok: bool, image_ok: bool, plan: dict[str, Any],
                       manifest: dict[str, Any], attempt: bool, driver: EntryDriver,
                       scratch: Path, config: Config, http_mode: bool
                       ) -> dict[str, Any]:
    """对 retry_poc / 探针报错的候选做有界反馈重试（并发 + 记忆 + 预算）。

    每轮把上一次参数/结果/探针输出交给 LLM（poc_writer 角色），由它给下一轮参数；
    确认或 give_up / 无新参数 / 轮数上限 / 预算耗尽即停。结果就地更新 ``results``。

    2.0 P4：候选并发（``OPENSOFT_DYNAMIC_FEEDBACK_CONCURRENCY``，默认 2，线程局部 executor）；
    成功参数模式写入 AgentMemory（``dynamic``），同 rule+category 的后续候选预填。

    :return: 汇总统计 dict（targets/attempted/confirmed/rounds/budget_exhausted/elapsed_s）。
    """
    stats: dict[str, Any] = {"targets": 0, "attempted": 0, "confirmed": 0, "rounds": 0,
                             "budget_exhausted": False, "elapsed_s": 0.0}
    try:
        max_cands = int(os.environ.get("OPENSOFT_DYNAMIC_FEEDBACK_MAX_CANDIDATES") or 6)
        max_rounds = int(os.environ.get("OPENSOFT_DYNAMIC_MAX_ROUNDS") or 2)
        concurrency = max(1, int(os.environ.get("OPENSOFT_DYNAMIC_FEEDBACK_CONCURRENCY") or 2))
    except ValueError:
        max_cands, max_rounds, concurrency = 6, 2, 2
    if max_cands <= 0 or max_rounds <= 0:
        return stats
    try:
        budget_s = float(os.environ.get("OPENSOFT_DYNAMIC_FEEDBACK_BUDGET_SECONDS") or 300.0)
    except ValueError:
        budget_s = 300.0
    import threading as _threading
    import time as _time
    started = _time.time()

    targets: list[tuple[int, int, Finding, dict[str, Any]]] = []
    for i, (f, rec) in enumerate(zip(candidates, results)):
        v = rec.get("verdict")
        if v == "retry_poc":
            targets.append((0, i, f, rec))
        elif v == "skipped" and rec.get("skip_reason") == "app_unreachable":
            tail = str(rec.get("probe_tail") or rec.get("detail") or "")
            if any(w in tail.lower() for w in ("traceback", "error", "未输出探针报告")):
                targets.append((1, i, f, rec))
    targets.sort(key=lambda x: (x[0], -(x[3].get("track_a") or 0)))
    targets = targets[:max_cands]
    stats["targets"] = len(targets)
    if not targets:
        return stats

    from modules.llm_analysis.roles import get_role_client
    client = get_role_client("poc_writer", config.llm)
    if not getattr(client, "is_available", lambda: False)():
        logger.info("动态反馈闭环：LLM 不可用，跳过")
        return stats

    from modules.dynamic_verification.feedback import build_feedback_prompt
    memory: Any = None
    try:
        from modules.llm_analysis.memory import AgentMemory
        memory = AgentMemory()
    except Exception:  # noqa: BLE001
        pass

    lock = _threading.Lock()
    logger.info("动态反馈闭环：目标 %d 条（最大轮数 %d，并发 %d）",
                len(targets), max_rounds, concurrency)

    def _time_over() -> bool:
        return budget_s > 0 and (_time.time() - started) > budget_s

    def _token_over() -> bool:
        try:
            from modules.llm_analysis.budget import get_budget
            return get_budget().exceeded()
        except Exception:  # noqa: BLE001
            return False

    def _work(item: tuple[int, int, Finding, dict[str, Any]]) -> None:
        _prio, idx, finding, rec = item
        if _time_over() or _token_over():
            with lock:
                stats["budget_exhausted"] = True
            return
        entry, params = prep.get(finding.id, (None, None))
        if entry is None:
            try:
                entry = driver.detect(finding)
            except Exception:  # noqa: BLE001
                entry = {"kind": "unsupported"}
        kind = str((entry or {}).get("kind") or "")
        # Flask / FastAPI / Django(HTTP 模式) 的探针均支持按参数重放
        if not (kind in ("fastapi", "flask") or (kind == "django" and http_mode)):
            return
        hint_key = hashlib.sha1(
            f"{finding.rule_id}|{finding.category}".encode()).hexdigest()[:16]
        cur_params: dict[str, str] = {}
        if memory is not None:
            hint = memory.get_dynamic_hint(hint_key)
            if hint and isinstance(hint.get("params"), dict):
                cur_params.update({str(k): str(v) for k, v in hint["params"].items()})
        cur_params.update({str(k): str(v) for k, v in (params or {}).items()})
        attempts: list[dict[str, Any]] = list(rec.get("attempts") or [])
        prev_analysis = ""
        last_rec = rec
        with lock:
            stats["attempted"] += 1
        for round_no in range(1, max_rounds + 1):
            if _time_over():
                with lock:
                    stats["budget_exhausted"] = True
                logger.warning("动态反馈闭环超出时间预算（%.0fs），提前结束", budget_s)
                break
            if _token_over():
                with lock:
                    stats["budget_exhausted"] = True
                logger.warning("token 预算已用尽，提前结束动态反馈闭环")
                break
            try:
                sys_p, usr_p = build_feedback_prompt(finding, last_rec, cur_params, prev_analysis)
                resp = client.chat_json(sys_p, usr_p)
            except Exception as exc:  # noqa: BLE001
                logger.warning("动态反馈 LLM 失败（结束该候选）：%s", exc)
                break
            with lock:
                stats["rounds"] += 1
            analysis = str(resp.get("analysis") or "")[:800]
            raw_next = resp.get("next_params") or {}
            next_params = _sanitize_llm_params(raw_next)
            give_up = bool(resp.get("give_up"))
            attempt: dict[str, Any] = {
                "round": round_no, "analysis": analysis[:400],
                "next_params": next_params, "give_up": give_up,
                "prev_verdict": last_rec.get("verdict"),
                "prev_a": last_rec.get("track_a"), "prev_b": last_rec.get("track_b"),
            }
            if give_up or not next_params:
                attempts.append(attempt)
                if give_up and last_rec.get("verdict") == "skipped" \
                        and last_rec.get("skip_reason") == "app_unreachable":
                    last_rec = {**last_rec, "skip_reason": "llm_judged_untestable",
                                "detail": (str(last_rec.get("detail") or "")
                                           + f" | LLM: {analysis}")[:600]}
                break
            cur_params = {**cur_params, **next_params}
            prev_analysis = analysis
            new_rec = _handle_one(finding, executor_getter(), docker_ok, image_ok, plan,
                                  manifest, attempt, driver, scratch, config,
                                  pre_entry=entry, pre_params=cur_params)
            attempt["result"] = {"verdict": new_rec.get("verdict"),
                                 "a": new_rec.get("track_a"),
                                 "b": new_rec.get("track_b"),
                                 "policy": new_rec.get("policy")}
            attempts.append(attempt)
            last_rec = new_rec
            if new_rec.get("verdict") == "confirmed":
                if memory is not None:
                    try:
                        memory.put_dynamic_hint(hint_key, {"params": cur_params,
                                                           "rounds": round_no})
                    except Exception:  # noqa: BLE001
                        pass
                with lock:
                    stats["confirmed"] += 1
                break
        if attempts:
            last_rec = dict(last_rec)
            last_rec["attempts"] = attempts
            with lock:
                results[idx] = last_rec
            logger.info("动态反馈：%s 轮次=%d → 最终 verdict=%s（a=%s b=%s）",
                        finding.id, len(attempts), last_rec.get("verdict"),
                        last_rec.get("track_a"), last_rec.get("track_b"))

    if concurrency > 1 and len(targets) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            list(ex.map(_work, targets))
    else:
        for t in targets:
            _work(t)
    stats["elapsed_s"] = round(_time.time() - started, 1)
    logger.info("动态反馈闭环完成：%s", json.dumps(stats, ensure_ascii=False))
    return stats


# ---------------------------------------------------------------------------
# 候选筛选 / KB 闭环
# ---------------------------------------------------------------------------

#: 不做运行时探针的类别（非污点/策略驱动，或审计类噪声；静态/报告仍保留）
_DYNAMIC_SKIP_CATS: frozenset[str] = frozenset({
    "log_injection", "sensitive_data_exposure", "hardcoded_secret",
    "weak_crypto", "insecure_random", "debug_exposure",
    "redos", "polynomial_redos",
})
_DYNAMIC_PRIORITY_CATS: dict[str, int] = {
    "cmd_injection": 0, "sql_injection": 0, "code_injection": 0,
    "deserialization": 0, "ssrf": 0, "path_traversal": 0,
    "ssti": 0, "xxe": 0, "xss": 0, "open_redirect": 0,
    "weak_hash": 1,
}


def _dynamic_candidate_rank(f: Finding) -> tuple[int, int, str]:
    """动态候选排序键（越小越优先）。"""
    cat = str(f.category or "")
    sev = str(getattr(f.severity, "value", f.severity) or "").lower()
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(sev, 4)
    return (_DYNAMIC_PRIORITY_CATS.get(cat, 2), sev_rank, f.rule_id)


def select_candidates(findings: list[Finding]) -> list[Finding]:
    """筛出值得动态验证的候选（过滤非运行时类别/弱点提示，并按优先级设上限）。"""
    out: list[Finding] = []
    for f in findings:
        if f.tool == ToolName.PIP_AUDIT:
            continue
        if f.status in (VulnerabilityStatus.FALSE_POSITIVE,
                        VulnerabilityStatus.FIX_SUGGESTED,
                        VulnerabilityStatus.DYNAMIC_CONFIRMED):
            continue
        if not f.file_path or not f.location:
            continue
        cat = str(f.category or "")
        if cat in _DYNAMIC_SKIP_CATS:
            continue
        # 弱点/审计提示（Bandit B404/B603/except-pass 等）是静态审计提示，不做运行时探针
        if str(f.metadata.get("finding_kind") or "") == "weakness":
            continue
        out.append(f)
    try:
        cap: int = int(os.environ.get("OPENSOFT_DYNAMIC_MAX_CANDIDATES") or 60)
    except ValueError:
        cap = 60
    if cap > 0 and len(out) > cap:
        out.sort(key=_dynamic_candidate_rank)
        out = out[:cap]
    return out


def _is_db_like(finding: Finding) -> bool:
    """是否数据库类漏洞。"""
    blob: str = f"{finding.rule_id} {finding.message}".lower()
    return any(h in blob for h in _DB_HINTS)


def _store_confirmed_to_kb(config: Config, findings: list[Finding],
                           confirmed_ids: list[str]) -> None:
    """把 confirmed 结果写入 KB 特征库。"""
    if not confirmed_ids:
        return
    try:
        from modules.llm_analysis.knowledge_base import VulnerabilityKB
        kb = VulnerabilityKB(config.qdrant)
        kb.ensure_collection()
        for f in findings:
            if f.id in confirmed_ids:
                kb.store_confirmed(f)
    except Exception as exc:  # noqa: BLE001
        logger.warning("写入 KB 闭环失败（不影响动态结果）：%s", exc)


def _run_route_scan(manifest: dict[str, Any], config: Config,
                    executor: DockerExecutor, scratch: Path,
                    driver: EntryDriver) -> list[dict[str, Any]]:
    """无候选路由扫描：利用探针枚举应用全部路由并注入 canary，返回 evidence 列表。"""
    from modules.dynamic_verification.entry_driver import (
        detect_project_entry, detect_project_entry_fastapi,
        detect_project_entry_flask)
    target = Path(manifest.get("target") or ".").resolve()
    entry = detect_project_entry(target)
    kind = "django"
    if entry is None:
        entry = detect_project_entry_fastapi(target)
        kind = "fastapi"
    if entry is None:
        entry = detect_project_entry_flask(target)
        kind = "flask"
    if entry is None:
        logger.info("无候选路由扫描：未定位 Flask/FastAPI/Django 工程入口，跳过。")
        return []
    app_file = str(entry.get("app_file") or target)
    dummy = Finding(
        id="ROUTE_SCAN", tool=ToolName.DYNAMIC, rule_id="dynamic/route-scan",
        message="route scan", file_path=app_file, severity=Severity.INFO,
        location=Location(file_path=app_file, start_line=1, end_line=1),
    )
    if kind == "flask":
        script = driver.build_probe_script(dummy, config.paths.workspace_root, config.target,
                                           app_file=entry.get("app_file"), params={})
        pip: list[str] = ["flask", "requests"]
        run_timeout = 120
    elif kind == "fastapi":
        script = driver.build_fastapi_probe(dummy, config.paths.workspace_root, entry, params={})
        pip = ["fastapi", "httpx", "email-validator", "python-multipart", "jinja2"]
        run_timeout = 300
    else:
        script = driver.build_django_http_probe(dummy, config.paths.workspace_root, entry,
                                                params={}, routes_override=[])
        pip = ["requests"]
        run_timeout = 240
    for dep in _app_requires(target):
        if dep.lower() not in {p.lower() for p in pip}:
            pip.append(dep)
    sp = scratch / "route_scan.py"
    sp.write_text(script, encoding="utf-8")
    res = executor.run_script(config.paths.workspace_root, sp, pip_install=pip,
                              timeout=run_timeout, protect=[config.target])
    stdout = (res.stdout or "") + (res.stderr or "")
    result = EntryDriver.parse_result(stdout)
    if result is None or "error" in result:
        logger.info("无候选路由扫描未产出探针结果：%s",
                    (str(result.get("detail"))[:200] if isinstance(result, dict) else stdout[-200:]))
        return []
    evs = result.get("evidence") or []
    reqs = result.get("requests") or []
    stubbed = list(result.get("stubbed") or [])
    out: list[dict[str, Any]] = []
    for e in evs:
        if not isinstance(e, dict):
            continue
        item = dict(e)
        item["_framework"] = kind
        item["_entry"] = entry
        item["_stubbed"] = stubbed
        rq = next((r for r in reqs if isinstance(r, dict)
                   and str(r.get("route") or "") == str(e.get("route") or "")
                   and str(r.get("method") or "").upper()
                   == str(e.get("method") or "").upper()), None)
        if rq is not None:
            item["_request"] = rq
            item["_params"] = dict(rq.get("params") or {})
        out.append(item)
    logger.info("无候选路由扫描完成：入口=%s，routes_tried=%s，evidence=%d",
                kind, result.get("routes_tried"), len(out))
    return out


def _write_pocs(findings: list[Finding], results: list[dict[str, Any]],
                config: Config) -> None:
    """把 confirmed 结果写为可分享/可重放的 PoC 文件（output/pocs/*.json + index.json）。"""
    out_dir = config.paths.output_dir / "pocs"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("PoC 目录创建失败（忽略）：%s", exc)
        return
    index: dict[str, dict[str, Any]] = {}
    idx_path = out_dir / "index.json"
    if idx_path.is_file():
        try:
            old_idx = json.loads(idx_path.read_text(encoding="utf-8"))
            if isinstance(old_idx.get("pocs"), dict):
                index.update(old_idx["pocs"])
        except Exception:  # noqa: BLE001
            pass
    for finding, dyn in zip(findings, results):
        if dyn.get("verdict") != "confirmed":
            continue
        pid = hashlib.sha1(finding.id.encode()).hexdigest()[:16]
        path = out_dir / f"{pid}.json"
        try:
            rel = os.path.relpath(str(path), str(Path(__file__).resolve().parents[2]))
            rel = rel.replace("\\", "/")
        except Exception:  # noqa: BLE001
            rel = str(path)
        poc = build_poc(finding, dyn, config, rel)
        try:
            path.write_text(json.dumps(poc, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            continue
        dyn["poc_file"] = rel
        index[finding.id] = {"file": rel, "rule_id": finding.rule_id,
                             "route": dyn.get("route", ""), "method": dyn.get("method", "")}
    try:
        idx_path.write_text(json.dumps(
            {"schema_version": "1.0",
             "generated_at": datetime.now().isoformat(timespec="seconds"),
             "pocs": index}, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass
    if index:
        logger.info("PoC 已写出：%d 个 → %s", len(index), out_dir)


def _write_dynamic_context(candidates: list[Finding], results: list[dict[str, Any]],
                           raw_evidence: list[dict[str, Any]],
                           pre_status: dict[str, str], findings: list[Finding],
                           config: Config) -> None:
    """写出 output/dynamic_context.json：运行期路由、覆盖统计、LLM/动态冲突。"""
    from collections import Counter
    routes: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in raw_evidence:
        route = str(ev.get("route") or "")
        if not route:
            continue
        key = (route, str(ev.get("method") or ""))
        if key not in routes:
            routes[key] = {"route": route, "method": key[1],
                           "framework": str(ev.get("_framework") or ""),
                           "sinks": []}
    for ev in raw_evidence:
        route = str(ev.get("route") or "")
        if not route:
            continue
        ent = routes[(route, str(ev.get("method") or ""))]
        sink = str(ev.get("sink") or "")
        if sink and sink not in ent["sinks"]:
            ent["sinks"].append(sink)

    conflicts: list[dict[str, Any]] = []
    finding_ctx: dict[str, dict[str, Any]] = {}
    for f, dyn in zip(candidates, results):
        if not isinstance(dyn, dict):
            continue
        v = str(dyn.get("verdict") or "")
        finding_ctx[f.id] = {
            "verdict": v, "framework": dyn.get("framework", ""),
            "route": dyn.get("route", ""), "method": dyn.get("method", ""),
            "track_a": dyn.get("track_a", 0), "track_b": dyn.get("track_b", 0),
            "policy": dyn.get("policy", 0),
            "attribution": dyn.get("attribution", ""),
            "poc_file": dyn.get("poc_file", ""),
            "skip_reason": dyn.get("skip_reason", ""),
        }
        llm = pre_status.get(f.id, "")
        if v == "confirmed" and llm == "false_positive":
            conflicts.append({"finding_id": f.id, "kind": "llm_fp_dynamic_confirmed",
                              "llm": llm, "dynamic": v})
        elif llm == "true_positive" and v in ("not_reproduced", "skipped"):
            conflicts.append({"finding_id": f.id, "kind": "llm_tp_dynamic_not_reproduced",
                              "llm": llm, "dynamic": v,
                              "detail": str(dyn.get("skip_reason") or "")[:80]})
    skip_reasons = Counter(str((d or {}).get("skip_reason") or "none")
                           for d in results if isinstance(d, dict)
                           and d.get("verdict") == "skipped")
    summary = Counter(str(f.metadata.get("dynamic", {}).get("verdict", "not_tested"))
                      for f in findings)
    ctx = {
        "version": "1.0",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": str(config.target),
        "candidates": len(candidates),
        "verdict_summary": dict(summary),
        "skip_reasons": dict(skip_reasons),
        "routes": sorted(routes.values(), key=lambda r: (r["route"], r["method"])),
        "conflicts": conflicts,
        "findings": finding_ctx,
    }
    out = config.paths.output_dir / "dynamic_context.json"
    try:
        out.write_text(json.dumps(ctx, ensure_ascii=False, indent=2), encoding="utf-8")
        logger.info("动态上下文已写入：%s（路由 %d 条，冲突 %d 条）",
                    out, len(routes), len(conflicts))
    except OSError:
        pass


# ---------------------------------------------------------------------------
# IO 辅助
# ---------------------------------------------------------------------------

def _dast_xss_findings(hits: list[dict[str, Any]], target: Path,
                       framework: str, entry: Optional[dict[str, Any]] = None) -> list[Finding]:
    """把 DAST 反射 XSS 命中转为 Finding 列表。"""
    out: list[Finding] = []
    fw = framework.lower()
    for h in hits:
        route = str(h.get("route") or "")
        if not route:
            continue
        method = str(h.get("method") or "GET").upper()
        marker = str(h.get("marker") or "x")
        dyn: dict[str, Any] = {
            "verdict": "confirmed", "evidence": "dast/reflected-xss",
            "route": route, "method": method, "framework": fw,
            "entry": entry or {},
            "request": {"route": route, "method": method, "kind": "query",
                        "params": {k: marker for k in (
                            "q", "name", "search", "msg", "comment", "text", "id", "val")}},
        }
        out.append(Finding(
            id=f"DAST@dast/reflected-xss@{route}", tool=ToolName.DYNAMIC,
            rule_id="dast/reflected-xss", rule_name="Reflected XSS (DAST)",
            severity=Severity.HIGH,
            message=(f"{framework} 路由 {route}（{method}）将带 HTML 元字符的"
                     f"输入原样回显（marker={marker}），存在反射型 XSS（CWE-79）。"),
            cwe_ids=["CWE-79"], file_path=str(target) + route,
            location=Location(file_path=str(target) + route, start_line=1, end_line=1),
            confidence=ConfidenceLevel.HIGH,
            status=VulnerabilityStatus.DYNAMIC_CONFIRMED,
            metadata={"test_status": "confirmed", "dynamic": dyn}))
    return out


def _run_dast_scan(manifest: dict[str, Any], config: Config,
                   executor: DockerExecutor, scratch: Path) -> list[Finding]:
    """路线级 DAST 扫描：Django（缺鉴权/XSS/CSRF）、FastAPI/Flask（反射 XSS）。

    :param manifest: file_manifest.json。
    :param config: 全局配置。
    :param executor: Docker 执行器。
    :param scratch: 探针脚本目录。
    :return: 新增 Finding 列表。
    """
    from modules.dynamic_verification.entry_driver import (EntryDriver,
                                                           detect_project_entry,
                                                           detect_project_entry_fastapi,
                                                           detect_project_entry_flask)
    target = Path(manifest.get("target") or ".").resolve()
    entry = detect_project_entry(target)
    driver = EntryDriver()
    if entry is None:
        # 非 Django：尝试 FastAPI / Flask（DAST 只做反射 XSS）
        fe = detect_project_entry_fastapi(target)
        if fe is not None:
            script = driver.build_fastapi_dast(fe, config.paths.workspace_root)
            sp = scratch / "dast_fastapi.py"
            sp.write_text(script, encoding="utf-8")
            pip_list = ["fastapi", "httpx"]
            for dep in _app_requires(target):
                if dep.lower() not in {p.lower() for p in pip_list}:
                    pip_list.append(dep)
            res = executor.run_script(config.paths.workspace_root, sp,
                                      pip_install=pip_list, timeout=300,
                                      protect=[config.target])
            data = driver.parse_dast_full((res.stdout or "") + (res.stderr or ""))
            return _dast_xss_findings(data["xss"], target, "FastAPI", fe)
        fl = detect_project_entry_flask(target)
        if fl is None:
            logger.info("DAST：未定位到 Django/FastAPI/Flask 工程入口，跳过。")
            return []
        script = driver.build_flask_dast(fl, config.paths.workspace_root)
        sp = scratch / "dast_flask.py"
        sp.write_text(script, encoding="utf-8")
        pip_list = ["flask", "requests"]
        for dep in _app_requires(target):
            if dep.lower() not in {p.lower() for p in pip_list}:
                pip_list.append(dep)
        res = executor.run_script(config.paths.workspace_root, sp,
                                  pip_install=pip_list, timeout=180,
                                  protect=[config.target])
        data = driver.parse_dast_full((res.stdout or "") + (res.stderr or ""))
        return _dast_xss_findings(data["xss"], target, "Flask", fl)
    script = driver.build_dast_probe(entry, config.paths.workspace_root)
    sp = scratch / "dast_scan.py"
    sp.write_text(script, encoding="utf-8")
    res = executor.run_script(config.paths.workspace_root, sp, pip_install=[],
                              timeout=420, protect=[config.target])
    data = driver.parse_dast_full((res.stdout or "") + (res.stderr or ""))
    out: list[Finding] = []

    def _mk(rule: str, name: str, cwe: str, sev: Severity, route: str,
            message: str, extra: dict[str, Any]) -> Finding:
        """构造一条 DAST 新 Finding。"""
        sink = f"{rule}@{route}"
        method = str(extra.get("method") or ("POST" if rule.endswith("csrf") else "GET")).upper()
        _marker = str(extra.get("marker") or _CANARY)
        if rule == "dast/reflected-xss":
            _rparams = {k: _marker for k in (
                "q", "name", "search", "msg", "comment", "text", "id", "val")}
        else:
            _rparams = {"q": _marker}
        dyn: dict[str, Any] = {
            "verdict": "confirmed", "evidence": rule, "route": route,
            "method": method, "framework": "django", "entry": entry or {},
            "request": {"route": route, "method": method, "kind": "query",
                        "params": _rparams},
            **extra,
        }
        return Finding(
            id=f"DAST@{sink}",
            tool=ToolName.DYNAMIC,
            rule_id=rule,
            rule_name=name,
            severity=sev,
            message=message,
            cwe_ids=[cwe],
            file_path=str(target) + route,
            location=Location(file_path=str(target) + route, start_line=1, end_line=1),
            confidence=ConfidenceLevel.HIGH,
            status=VulnerabilityStatus.DYNAMIC_CONFIRMED,
            metadata={"test_status": "confirmed", "dynamic": dyn},
        )

    for h in data["missing_auth"]:
        route = str(h.get("route") or "")
        if route:
            out.append(_mk("dast/missing-auth", "Missing Authentication (DAST)",
                           "CWE-306", Severity.HIGH, route,
                           (f"路由 {route} 匿名即可访问，且响应体与已认证完全一致"
                            f"（anon={h.get('anon_status')} auth={h.get('auth_status')}，"
                            f"len={h.get('len')}），疑似缺失鉴权（CWE-306）。"),
                           {"anon_status": h.get("anon_status"),
                            "auth_status": h.get("auth_status"), "len": h.get("len")}))
    for h in data["xss"]:
        route = str(h.get("route") or "")
        if route:
            out.append(_mk("dast/reflected-xss", "Reflected XSS (DAST)",
                           "CWE-79", Severity.HIGH, route,
                           (f"路由 {route}（{h.get('method')}）将带 HTML 元字符的输入"
                            f"原样回显（marker={h.get('marker')}），存在反射型 XSS（CWE-79）。"),
                           {"method": h.get("method"), "marker": h.get("marker"),
                            "status": h.get("status")}))
    for h in data["csrf"]:
        route = str(h.get("route") or "")
        if route:
            out.append(_mk("dast/missing-csrf", "Missing CSRF Protection (DAST)",
                           "CWE-352", Severity.MEDIUM, route,
                           (f"路由 {route} 接受『无 CSRF token』的 POST（status="
                            f"{h.get('status_no_token')}），疑似缺失 CSRF 防护（CWE-352）。"),
                           {"status_no_token": h.get("status_no_token")}))
    return out


def _load_findings(path: Path) -> list[Finding]:
    """宽容读取发现文件。"""
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("findings") if isinstance(raw, dict) else raw
    return [Finding.from_dict(x) for x in (items or []) if isinstance(x, dict)]


def _load_manifest(path: Path) -> dict[str, Any]:
    """读取清单。"""
    return json.loads(path.read_text(encoding="utf-8"))
