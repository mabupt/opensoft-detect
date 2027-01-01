"""模块3 编排入口（runner）。

对模块2 富化后的 Finding 执行：**预过滤 -> LLM 误报研判 -> 特征闭环**，
产出 ``output/verified_findings.json``。

流程：
1. 载入 enriched_findings.json；
2. Prefilter 过滤明显误报，丢弃清单落盘 ``output/prefilter_dropped.json``；
3. 构造 VulnerabilityKB 并确保特征集合存在（Qdrant 不可达则降级为空）；
4. 逐条调用 FalsePositiveJudge 研判（LLM 无 Key / 调用失败时对该条降级标记）；
5. 汇总落盘。

产物（verified_findings.json）结构：::

    {
      "version": "1.1",
      "generated_at": "...",
      "source": "<enriched 路径>",
      "dropped": N,
      "llm_available": true/false,
      "verdict_summary": {"true_positive": n, "false_positive": n, "unverified": n},
      "findings": [ Finding.to_dict() ... ]
    }
"""

from __future__ import annotations

import json
import logging
import os
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from config import Config
from models import (ConfidenceLevel, Finding, ToolName, VulnerabilityStatus)
from modules.llm_analysis.client import LLMClient
from modules.llm_analysis.fp_judge import PROMPT_VERSION, FalsePositiveJudge
from modules.llm_analysis.knowledge_base import VulnerabilityKB
from modules.llm_analysis.prefilter import DropReport, Prefilter

logger = logging.getLogger("opensoft_detect.llm_analysis")


#: LLM 研判优先级（越大工程越需要先研判能动态验证的高危类别）
_LLM_PRIORITY_CATS: dict[str, int] = {
    "cmd_injection": 0, "sql_injection": 0, "code_injection": 0,
    "deserialization": 0, "ssrf": 0, "path_traversal": 0,
    "ssti": 0, "xxe": 0, "xss": 0, "open_redirect": 0,
    "weak_hash": 1,
    "log_injection": 3, "sensitive_data_exposure": 3, "debug_exposure": 3,
}


def _llm_priority(f: Finding) -> tuple[int, int, int]:
    """LLM triage 队列排序键（越小越优先）。"""
    cat = str(f.category or "")
    sev = str(getattr(f.severity, "value", f.severity) or "").lower()
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(sev, 4)
    weak = 2 if str(f.metadata.get("finding_kind") or "") == "weakness" else 0
    return (_LLM_PRIORITY_CATS.get(cat, 2), weak, sev_rank)


def run(enriched_path: Path, config: Config) -> Path:
    """执行模块3 LLM 误报研判。

    :param enriched_path: 模块2 产出的 enriched_findings.json 路径。
    :param config: 全局配置（llm / qdrant / fix_suggest）。
    :return: verified_findings.json 绝对路径。
    """
    findings: list[Finding] = _load_findings(enriched_path)
    logger.info("载入 %d 条富化后 Finding 进入研判。", len(findings))

    # ---- 预过滤 ----
    prefilter = Prefilter(config)
    kept, dropped = prefilter.apply(findings)
    _save_dropped(dropped, config)
    logger.info("预过滤：保留 %d，丢弃 %d。", len(kept), len(dropped))
    if not kept:
        logger.warning("预过滤后无剩余 Finding，直接写空结果。")

    # ---- 知识库（降级容忍）----
    kb: Optional[VulnerabilityKB] = None
    try:
        kb = VulnerabilityKB(config.qdrant)
        kb.ensure_collection()
    except Exception as exc:  # noqa: BLE001
        logger.warning("漏洞知识库不可用，本轮不做特征闭环：%s", exc)
        kb = None

    # ---- LLM 研判 ----
    from modules.llm_analysis.roles import get_role_client
    client = get_role_client("triage", config.llm)
    llm_available: bool = client.is_available()
    if not llm_available:
        logger.warning("未配置 LLM API Key（ANTHROPIC_API_KEY/OPENAI_API_KEY），"
                       "本轮跳过 LLM 研判，仅保留预过滤结果。")
    judge = FalsePositiveJudge(client, kb=kb, fix_suggest=config.fix_suggest)

    # triage 记忆：规则 + 代码模式签名 → 历史 triage 结论（跨 run 复用，省 LLM 调用）
    triage_memory: Any = None
    if llm_available:
        try:
            from modules.llm_analysis.memory import AgentMemory
            triage_memory = AgentMemory()
        except Exception as exc:  # noqa: BLE001
            logger.warning("triage 记忆不可用（忽略）：%s", exc)

    routing: dict[str, int] = {"dependency_factual": 0, "policy_decidable": 0,
                               "audit_hint": 0, "llm": 0, "memory_hit": 0,
                               "escalated": 0, "no_key": 0, "endpoint_down": 0}
    escalation_model: str = os.environ.get("OPENSOFT_LLM_ESCALATION_MODEL", "").strip()
    verified: list[Finding] = kept

    # ---- 1) 确定性路由（不调用 LLM）：依赖事实 / 策略可判 / 无 Key ----
    llm_queue: list[Finding] = []
    for finding in verified:
        # 路由1：依赖漏洞（pip-audit/OSV）是事实性结论，不调 LLM
        if finding.tool == ToolName.PIP_AUDIT:
            finding.status = VulnerabilityStatus.TRUE_POSITIVE
            finding.confidence = ConfidenceLevel.HIGH
            finding.metadata.setdefault("llm", {})["skipped"] = "dependency-factual"
            routing["dependency_factual"] += 1
            continue
        # 路由1.5：审计提示/弱点类（weakness）确定性降为低置信待动态复核，不送 LLM
        # （真实项目上 B404/B603/B324/except-pass 等大量审计提示会拖慢 LLM 且易被判 TP）
        if _audit_hint_no_llm(finding):
            finding.status = VulnerabilityStatus.UNVERIFIED
            finding.confidence = ConfidenceLevel.LOW
            finding.metadata.setdefault("llm", {})["skipped"] = "audit-hint-weakness"
            routing["audit_hint"] += 1
            continue
        # 路由2：规则明确类（弱哈希等）——策略可判，跳过 LLM（省调用，结论稳定）
        if _policy_decidable(finding):
            finding.status = VulnerabilityStatus.TRUE_POSITIVE
            finding.confidence = ConfidenceLevel.HIGH
            finding.metadata.setdefault("llm", {})["skipped"] = "policy-decidable"
            routing["policy_decidable"] += 1
            continue
        if not llm_available:
            finding.metadata.setdefault("llm", {})["skipped"] = "no_api_key"
            routing["no_key"] += 1
            continue
        # 路由2.5：triage 记忆命中（同规则 + 同代码模式的历史结论）→ 直接复用
        if triage_memory is not None:
            hit = triage_memory.get_triage(AgentMemory.triage_signature(finding))
            if hit and str(hit.get("prompt_version") or "") == PROMPT_VERSION:
                _apply_triage_memory(finding, hit)
                _apply_fp_review_policy(finding)
                routing["memory_hit"] += 1
                continue
        llm_queue.append(finding)

    # ---- 2) LLM 研判（线程池并发；共享熔断状态用锁保护）----
    # 性能：串行时每次调用 20-40s（推理模型更久），15 条即 5-10 分钟；
    # 并发度由 OPENSOFT_LLM_CONCURRENCY 控制（默认 3）。
    # 大工程（数百条告警，如 CodeQL 在单文件上大量 log-injection/stack-trace）逐条研判
    # 成本不可控：按类别/严重度优先，超出预算的保持 unverified 低置信（仍可被动态验证）。
    try:
        triage_max: int = int(os.environ.get("OPENSOFT_LLM_TRIAGE_MAX") or 120)
    except ValueError:
        triage_max = 120
    if triage_max > 0 and len(llm_queue) > triage_max:
        llm_queue.sort(key=_llm_priority)
        overflow = llm_queue[triage_max:]
        llm_queue = llm_queue[:triage_max]
        for f in overflow:
            f.status = VulnerabilityStatus.UNVERIFIED
            f.confidence = ConfidenceLevel.LOW
            f.metadata.setdefault("llm", {})["skipped"] = "llm_queue_budget"
        logger.warning("LLM 研判预算：%d 条待研判超出上限 %d，其余 %d 条保留 unverified 低置信"
                       "（OPENSOFT_LLM_TRIAGE_MAX）", len(llm_queue) + len(overflow),
                       triage_max, len(overflow))
    if llm_queue:
        import threading
        from concurrent.futures import ThreadPoolExecutor

        concurrency: int = max(1, int(os.environ.get("OPENSOFT_LLM_CONCURRENCY") or 3))
        lock = threading.Lock()
        state: dict[str, Any] = {"consecutive_fail": 0, "endpoint_down": False}

        def _judge_one(finding: Finding) -> None:
            """对单条 Finding 执行研判（含可选升级模型复核）。"""
            with lock:
                # 端点熔断：连续失败达阈值即放弃本轮剩余 LLM 调用
                if state["endpoint_down"]:
                    finding.metadata.setdefault("llm", {})["skipped"] = "llm_endpoint_down"
                    routing["endpoint_down"] += 1
                    return
            try:
                _tri_sig = AgentMemory.triage_signature(finding) if triage_memory is not None else ""
                judge.judge(finding)
                if _apply_fp_review_policy(finding):
                    logger.info("FP 排除策略：%s 由 false_positive 降为待复核（%s）",
                                finding.id, finding.metadata.get("llm", {}).get(
                                    "fp_policy_review", {}).get("reason"))
                if triage_memory is not None and finding.status in (
                        VulnerabilityStatus.TRUE_POSITIVE,
                        VulnerabilityStatus.FALSE_POSITIVE):
                    try:
                        llm_meta = finding.metadata.get("llm") or {}
                        triage_memory.put_triage(_tri_sig, {
                            "status": finding.status.value,
                            "confidence": finding.confidence.value,
                            "reason": finding.llm_verdict_reason,
                            "cwe_ids": list(finding.cwe_ids or []),
                            "fp_factors": list(llm_meta.get("fp_factors") or []),
                            "checked": dict(llm_meta.get("checked") or {}),
                            "prompt_version": llm_meta.get("prompt_version", ""),
                        })
                    except Exception:  # noqa: BLE001
                        pass
                with lock:
                    state["consecutive_fail"] = 0
                    routing["llm"] += 1
                # 路由3：仍不确定 → 若配置了升级模型，用它复核一次（分级调用，省钱）
                if escalation_model and finding.status == VulnerabilityStatus.UNVERIFIED:
                    try:
                        from dataclasses import replace as _replace
                        esc_client = LLMClient(_replace(config.llm, model=escalation_model))
                        FalsePositiveJudge(esc_client, kb=kb,
                                           fix_suggest=config.fix_suggest).judge(finding)
                        with lock:
                            routing["escalated"] += 1
                        logger.info("升级模型复核 %s -> %s", finding.id, finding.status.value)
                    except Exception as exc2:  # noqa: BLE001
                        logger.warning("升级模型复核失败（保留原判定）：%s", exc2)
                logger.info("研判 %s -> %s (confidence=%s)", finding.id,
                            finding.status.value, finding.confidence.value)
            except Exception as exc:  # noqa: BLE001 - 单条研判失败降级
                finding.status = VulnerabilityStatus.UNVERIFIED
                finding.metadata.setdefault("llm", {})["error"] = str(exc)
                with lock:
                    state["consecutive_fail"] += 1
                    fails = state["consecutive_fail"]
                    tripped = False
                    if fails >= 3 and not state["endpoint_down"]:
                        state["endpoint_down"] = True
                        tripped = True
                logger.error("研判 %s 失败（连续 %d 次），标记 unverified：%s",
                             finding.id, fails, exc)
                if tripped:
                    logger.warning("LLM 端点连续失败 %d 次，**熔断本轮剩余调用**"
                                   "（避免重试放大耗时）。", fails)

        if concurrency <= 1:
            for f in llm_queue:
                _judge_one(f)
        else:
            logger.info("LLM 研判并发度：%d（待研判 %d 条）", concurrency, len(llm_queue))
            with ThreadPoolExecutor(max_workers=concurrency) as ex:
                list(ex.map(_judge_one, llm_queue))

    # ---- 3) Investigator Agent（按需探索）+ 独立复核（verifier）----
    # 预算口径：triage 消耗不占可选阶段（agent/verifier/动态反馈）预算
    try:
        from modules.llm_analysis.budget import get_budget
        get_budget().mark_optional_start()
    except Exception:  # noqa: BLE001
        pass
    agent_stats: dict[str, Any] = {"enabled": False, "targets": 0, "investigated": 0,
                                   "verifier_calls": 0, "debate_calls": 0, "memory_hits": 0,
                                   "steps": 0, "tool_calls": 0}
    agent_enabled: bool = os.environ.get("OPENSOFT_AGENT_ENABLE", "1").strip().lower() \
        not in ("0", "false", "no")
    if agent_enabled and llm_available and kept:
        try:
            _run_agent_stage(kept, config, kb, agent_stats)
        except Exception as exc:  # noqa: BLE001 - agent 失败不影响 triage 结论
            logger.warning("agent 阶段异常（忽略，保留 triage 结论）：%s", exc)
    logger.info("agent 阶段统计：%s", json.dumps(agent_stats, ensure_ascii=False))

    summary: dict[str, int] = dict(Counter(f.status.value for f in verified))
    out_path: Path = config.paths.default_verdict_path
    payload: dict[str, Any] = {
        "version": "1.1",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "source": str(enriched_path),
        "dropped": len(dropped),
        "llm_available": llm_available,
        "verdict_summary": summary,
        "llm_routing": routing,
        "agent_stats": agent_stats,
        "findings": [f.to_dict() for f in verified],
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("研判完成写入：%s | verdict 分布 %s", out_path, summary)
    return out_path


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------

def _apply_triage_memory(finding: Finding, hit: dict[str, Any]) -> None:
    """把 triage 记忆中的历史结论写回 Finding（标记 memory_hit）。"""
    try:
        status = VulnerabilityStatus(str(hit.get("status") or ""))
    except ValueError:
        status = VulnerabilityStatus.UNVERIFIED
    if status not in (VulnerabilityStatus.TRUE_POSITIVE, VulnerabilityStatus.FALSE_POSITIVE):
        status = VulnerabilityStatus.UNVERIFIED
    finding.status = status
    conf = str(hit.get("confidence") or "medium").lower()
    finding.confidence = {"high": ConfidenceLevel.HIGH, "medium": ConfidenceLevel.MEDIUM,
                          "low": ConfidenceLevel.LOW}.get(conf, ConfidenceLevel.MEDIUM)
    if hit.get("reason"):
        finding.llm_verdict_reason = str(hit["reason"])
    if isinstance(hit.get("cwe_ids"), list) and hit["cwe_ids"]:
        finding.cwe_ids = [str(c) for c in hit["cwe_ids"]][:10]
    finding.metadata["llm"] = {
        "prompt_version": hit.get("prompt_version", ""),
        "memory_hit": True,
        "fp_factors": list(hit.get("fp_factors") or []),
        "checked": dict(hit.get("checked") or {}),
    }


def _verdict_to_status(verdict: str) -> VulnerabilityStatus:
    """agent/verifier 的 verdict 字符串 → 生命周期状态。"""
    v = str(verdict or "").strip().lower()
    if v == "true_positive":
        return VulnerabilityStatus.TRUE_POSITIVE
    if v == "false_positive":
        return VulnerabilityStatus.FALSE_POSITIVE
    return VulnerabilityStatus.UNVERIFIED


def _is_credential_like(finding: Finding) -> bool:
    """是否为硬编码凭据/密钥/口令类 Finding（这类不因测试/配置理由自动排除）。"""
    cat = str(finding.category or "").strip().lower()
    if cat in ("hardcoded_secret", "hardcoded_credentials", "credential", "credentials"):
        return True
    cwes = {str(c).upper().replace("CWE-0", "CWE-") for c in (finding.cwe_ids or [])}
    if cwes & {"CWE-798", "CWE-259", "CWE-321", "CWE-521", "CWE-522"}:
        return True
    # 已有明确非凭据类别（如 sql_injection）时，不因规则名含 hardcoded 等词误判
    if cat and cat not in ("unknown", "other"):
        return False
    rid = str(finding.rule_id or "").lower()
    return any(k in rid for k in ("hardcoded", "password", "secret", "api-key",
                                  "credential", "empty-db-password"))


def _apply_fp_review_policy(finding: Finding) -> bool:
    """收紧自动排除：低置信 FP 与凭据类 FP 降为待复核，不再静默丢弃。

    实测依据（RealVuln dvblab）：LLM 曾以“测试/初始化配置”为由把真实
    ``SECRET_KEY`` 判为 false_positive（confidence=medium），导致召回损失。
    规则：
    - 仅 confidence=high 的 false_positive 才保持自动排除；
    - medium/low 的 false_positive → unverified（报告归 possible，交人工/后续复核）；
    - 硬编码凭据/密钥类即使 high-confidence false_positive 也 → unverified，
      防止“非外部可控/测试数据”等理由误杀真实配置密钥。
    """
    if finding.status != VulnerabilityStatus.FALSE_POSITIVE:
        return False
    cred = _is_credential_like(finding)
    low_conf = finding.confidence in (ConfidenceLevel.MEDIUM, ConfidenceLevel.LOW)
    if not cred and not low_conf:
        return False
    old_conf = finding.confidence.value if hasattr(finding.confidence, "value") \
        else str(finding.confidence)
    finding.metadata.setdefault("llm", {})["fp_policy_review"] = {
        "original_status": "false_positive",
        "original_confidence": old_conf,
        "reason": "credential_category" if cred else "non_high_confidence_fp",
    }
    finding.status = VulnerabilityStatus.UNVERIFIED
    return True


def _select_investigation_targets(findings: list[Finding], max_n: int) -> list[Finding]:
    """挑选进入 agent 按需探索的 findings（预算内，按优先级）。

    优先级：triage 判 uncertain(unverified) > TRUE_POSITIVE 且置信度中/低 > 尚未研判(new)。
    """
    scored: list[tuple[int, int, Finding]] = []
    for idx, f in enumerate(findings):
        if f.tool == ToolName.PIP_AUDIT:
            continue
        if str(f.metadata.get("finding_kind") or "") == "weakness":
            continue
        if (f.metadata.get("llm") or {}).get("skipped") == "audit-hint-weakness":
            continue
        if f.status == VulnerabilityStatus.UNVERIFIED:
            scored.append((0, idx, f))
        elif f.status == VulnerabilityStatus.TRUE_POSITIVE and f.confidence in (
                ConfidenceLevel.MEDIUM, ConfidenceLevel.LOW):
            scored.append((1, idx, f))
        elif f.status == VulnerabilityStatus.NEW:
            scored.append((2, idx, f))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [f for _, _, f in scored[:max(0, max_n)]]


def _apply_agent_result(finding: Finding, res: dict[str, Any], stats: dict[str, Any]) -> None:
    """把 agent 结论写回 Finding。"""
    status = _verdict_to_status(res.get("verdict", "uncertain"))
    conf = str(res.get("confidence") or "").lower()
    # agent 读了代码并给出结论 → 以 agent 为准（确定性 guard 是子串启发式，可能误命中
    # docstring/注释——如 SecurityEval 片段里 docstring 写了 validate 导致误降级）；
    # 但把冲突记录下来供审计。
    guard = (finding.metadata.get("guard_postfilter") or {})
    guard_conflict = bool(guard.get("downgraded")) and status == VulnerabilityStatus.TRUE_POSITIVE
    if guard_conflict:
        finding.metadata["agent_guard_conflict"] = True
        logger.info("agent 判 TP 且与确定性守卫后过滤冲突 → 以 agent（已读代码）为准：%s",
                    finding.id)

    finding.status = status
    if conf in ("high", "medium", "low"):
        finding.confidence = {"high": ConfidenceLevel.HIGH,
                              "medium": ConfidenceLevel.MEDIUM,
                              "low": ConfidenceLevel.LOW}[conf]
    if res.get("reason"):
        finding.llm_verdict_reason = str(res["reason"])[:1500]
    if isinstance(res.get("cwe_ids"), list) and res["cwe_ids"]:
        finding.cwe_ids = [str(c) for c in res["cwe_ids"]][:10]
    finding.metadata["agent"] = {
        "verdict": res.get("verdict"), "confidence": conf,
        "reason": str(res.get("reason") or "")[:800],
        "evidence": res.get("evidence") or [],
        "codeql_verified": res.get("codeql_verified") or "",
        "steps": res.get("steps"), "tool_calls": res.get("tool_calls") or [],
        "memory_hit": bool(res.get("memory_hit")),
        "guard_conflict": guard_conflict,
    }
    if res.get("memory_hit"):
        stats["memory_hits"] = stats.get("memory_hits", 0) + 1


def _apply_verifier_result(finding: Finding, vr: dict[str, Any]) -> None:
    """把 verifier 的独立复核结论写回 Finding。"""
    finding.status = _verdict_to_status(vr.get("verdict", "uncertain"))
    conf = str(vr.get("confidence") or "").lower()
    if conf in ("high", "medium", "low"):
        finding.confidence = {"high": ConfidenceLevel.HIGH,
                              "medium": ConfidenceLevel.MEDIUM,
                              "low": ConfidenceLevel.LOW}[conf]
    if vr.get("reason"):
        finding.llm_verdict_reason = str(vr["reason"])[:1500]
    if isinstance(vr.get("cwe_ids"), list) and vr["cwe_ids"]:
        finding.cwe_ids = [str(c) for c in vr["cwe_ids"]][:10]
    finding.metadata["verifier"] = {"verdict": vr.get("verdict"),
                                    "confidence": conf,
                                    "reason": str(vr.get("reason") or "")[:600]}


def _run_agent_stage(findings: list[Finding], config: Config, kb: Optional[VulnerabilityKB],
                     stats: dict[str, Any]) -> None:
    """Investigator Agent 阶段：对预算内目标做按需探索，冲突/不确定时走独立复核。"""
    from modules.llm_analysis.agent import (FindingInvestigator, debate_verdict,
                                             independent_verify)
    from modules.llm_analysis.memory import AgentMemory
    from modules.llm_analysis.roles import get_role_client

    try:
        max_n = int(os.environ.get("OPENSOFT_AGENT_MAX_FINDINGS") or 5)
    except ValueError:
        max_n = 5
    targets = _select_investigation_targets(findings, max_n)
    stats["enabled"] = True
    stats["targets"] = len(targets)
    if not targets:
        return
    inv_client = get_role_client("investigator", config.llm)
    ver_client = get_role_client("verifier", config.llm)
    memory = AgentMemory()
    investigator = FindingInvestigator(inv_client, config.target, memory=memory)
    logger.info("agent 阶段：目标 %d 条（max_findings=%d, max_steps=%d）",
                len(targets), max_n, investigator.max_steps)

    for f in targets:
        try:
            from modules.llm_analysis.budget import get_budget
            if get_budget().exceeded():
                logger.warning("token 预算已用尽，跳过剩余 agent 目标（%d 条）", len(targets))
                break
        except Exception:  # noqa: BLE001
            pass
        before = f.status
        res = investigator.investigate(f)
        if res is None:
            continue
        _apply_agent_result(f, res, stats)
        agent_status = f.status
        # 冲突或仍不确定 → 独立复核（verifier）
        need_verify = (res.get("verdict") == "uncertain"
                       or (before != VulnerabilityStatus.UNVERIFIED and agent_status != before))
        if need_verify:
            vr = None
            try:
                from modules.llm_analysis.budget import get_budget
                budget_ok = not get_budget().exceeded()
            except Exception:  # noqa: BLE001
                budget_ok = True
            if budget_ok:
                # 多智能体 debate（TP 辩护 vs FP 质疑 → 裁判），借鉴 "Does Architecture Matter?"
                vr = debate_verdict(ver_client, f)
                stats["debate_calls"] = stats.get("debate_calls", 0) + 1
            if vr is None:
                vr = independent_verify(ver_client, f)
                stats["verifier_calls"] = stats.get("verifier_calls", 0) + 1
            if vr is not None:
                _apply_verifier_result(f, vr)
        _apply_fp_review_policy(f)
        if kb is not None:
            try:
                kb.store_adjudicated(f)
            except Exception:  # noqa: BLE001
                pass
        logger.info("agent %s -> %s（triage=%s, steps=%s, tools=%s）",
                    f.id, f.status.value, before.value, res.get("steps"),
                    len(res.get("tool_calls") or []))

    stats["investigated"] = investigator.stats.get("investigated", 0)
    stats["steps"] = investigator.stats.get("steps", 0)
    stats["tool_calls"] = investigator.stats.get("tool_calls", 0)
    stats["memory_hits"] = investigator.stats.get("memory_hits", 0)
    stats["memory"] = memory.stats()
    try:
        from modules.llm_analysis.budget import get_budget
        stats["token_budget"] = get_budget().stats()
    except Exception:  # noqa: BLE001
        pass


def _audit_hint_no_llm(finding: Finding) -> bool:
    """审计提示/弱点类（weakness）跳过 LLM；凭据类除外（仍走研判/复核策略）。"""
    if str(finding.metadata.get("finding_kind") or "") != "weakness":
        return False
    if _is_credential_like(finding):
        return False
    return True


def _policy_decidable(finding: Finding) -> bool:
    """规则明确、可由确定性策略判定的类别（弱哈希等），跳过 LLM。

    :param finding: 待路由 Finding。
    :return: True 表示走"策略直判"，不调用大模型。
    """
    blob = f"{finding.rule_id} {finding.rule_name} {finding.message} {' '.join(finding.cwe_ids)}".lower()
    hints = ("weak-sensitive-data-hashing", "weak-cryptographic-algorithm",
             "md5", "sha1", "cwe-327", "cwe-328", "cwe-916", "cwe-759", "cwe-760")
    return any(h in blob for h in hints)


def _load_findings(path: Path) -> list[Finding]:
    """宽容读取发现文件（wrapper 或裸列表）。"""
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("findings") if isinstance(raw, dict) else raw
    return [Finding.from_dict(x) for x in (items or []) if isinstance(x, dict)]


def _save_dropped(dropped: list[DropReport], config: Config) -> None:
    """把预过滤丢弃记录落盘（透明可审计）。"""
    out = config.paths.findings_dir / "prefilter_dropped.json"
    try:
        out.write_text(json.dumps(
            {"generated_at": datetime.now().isoformat(timespec="seconds"),
             "dropped": len(dropped),
             "records": [d.to_dict() for d in dropped]},
            ensure_ascii=False, indent=2), encoding="utf-8")
        logger.info("预过滤丢弃记录已写入：%s", out)
    except OSError as exc:
        logger.warning("写入预过滤丢弃记录失败：%s", exc)
