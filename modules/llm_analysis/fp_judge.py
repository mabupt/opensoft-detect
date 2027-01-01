"""误报研判器（FalsePositiveJudge）。

针对单条富化后的 Finding 构造结构化 Prompt 交给 :class:`LLMClient` 研判，
解析其 JSON 输出并把结论回写 Finding。

Prompt 组装内容（模块2 已在 metadata 就位）：
- ``code_context.text``：按工具粒度切好的代码上下文
- ``route_summary``：可达路由
- ``cwe_descriptions``：命中 CWE 的官方描述
- ``vector_hits``：安全知识库语义命中
- 可选：VulnerabilityKB 检索出的**历史确认相似案例**（score>0.85 才附加）

期望模型输出 JSON：::

    {
      "verdict": "true_positive" | "false_positive" | "uncertain",
      "confidence": "high" | "medium" | "low",
      "reason": "...",
      "cwe_ids": ["CWE-78"],
      "fix": {"summary": "...", "diff": "...", "references": []}   # 可选
    }
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from models import (ConfidenceLevel, Finding, FixSuggestion, VulnerabilityStatus)
from modules.llm_analysis.client import LLMClient
from modules.llm_analysis.knowledge_base import VulnerabilityKB

logger = logging.getLogger("opensoft_detect.llm_analysis.judge")

#: Prompt 版本号（嵌入 prompt 便于追踪与迭代）
PROMPT_VERSION: str = "2.0"

#: Few-shot 双例（真实案例）：一个真漏洞 + 一个"有守卫的误报"，
#: 让模型对"跨文件守卫"这种静态易误报的情形有一致判据（可用 use_few_shot=False 关闭做 A/B）。
FEW_SHOT_EXAMPLES: str = (
    "示例A（真漏洞）：`os.system('ping ' + request.GET.get('ip'))` —— 外部输入直达危险 sink，"
    "无任何校验 => {\"verdict\":\"true_positive\",\"reason\":\"外部输入直达 os.system，无消毒\"}\n"
    "示例B（误报）：`p=(base/filename).resolve()` + `if not is_path_inside(p, base): raise` "
    "后再 `FileResponse(p)` —— 已有路径包含性校验（守卫函数可能在其它文件）"
    " => {\"verdict\":\"false_positive\",\"reason\":\"已有校验，越界路径被拒绝\"}"
)

#: verdict 字符串 -> 生命周期状态
_VERDICT_MAP: dict[str, VulnerabilityStatus] = {
    "true_positive": VulnerabilityStatus.TRUE_POSITIVE,
    "false_positive": VulnerabilityStatus.FALSE_POSITIVE,
    "uncertain": VulnerabilityStatus.UNVERIFIED,
}

#: 置信度字符串 -> 枚举
_CONF_MAP: dict[str, ConfidenceLevel] = {
    "high": ConfidenceLevel.HIGH,
    "medium": ConfidenceLevel.MEDIUM,
    "low": ConfidenceLevel.LOW,
}

#: 守卫/消毒函数名特征（确定性后过滤用；不依赖 LLM 判断）
GUARD_HINTS: tuple[str, ...] = (
    "is_path_inside", "secure_filename", "html.escape", "escape(",
    "sanitize", "validate", "whitelist", "allowlist", "normalize",
    "is_relative_to", "commonpath", "literal_eval", "quote(",
    "parameterized", "shlex.quote", "os.path.realpath",
)


def detect_guard_in_context(code_text: str) -> list[str]:
    """在切片文本里找出命中的守卫/消毒函数名（确定性，供后过滤使用）。

    :param code_text: code_context 文本。
    :return: 命中的守卫特征列表（去重）。
    """
    if not code_text:
        return []
    low = code_text.lower()
    return [g for g in GUARD_HINTS if g.lower() in low]


class FalsePositiveJudge:
    """基于大模型的漏洞误报研判器。"""

    def __init__(self, client: LLMClient, kb: Optional[VulnerabilityKB] = None,
                 fix_suggest: bool = False, use_few_shot: bool = True) -> None:
        """构造研判器。

        :param client: LLM 客户端。
        :param kb: 漏洞知识库（提供历史相似案例先验）；可为空。
        :param fix_suggest: 是否要求同时给出修复建议。
        :param use_few_shot: 是否在 system prompt 注入 Few-shot 双例（A/B 评测可关）。
        """
        self.client: LLMClient = client
        self.kb: Optional[VulnerabilityKB] = kb
        self.fix_suggest: bool = fix_suggest
        self.use_few_shot: bool = use_few_shot

    # ------------------------------------------------------------------
    def judge(self, finding: Finding) -> Finding:
        """对单个 Finding 完成研判，返回更新后的对象。

        :param finding: 富化后的 Finding。
        :return: 更新研判状态后的 Finding。
        :raises RuntimeError: LLM 调用/解析失败（由调用方降级处理）。
        """
        # 1) 检索历史相似确认案例（score>0.85），构造先验
        prior_hits: list[dict[str, Any]] = []
        if self.kb is not None:
            try:
                prior_hits = self.kb.search_prior(finding)
            except Exception as exc:  # noqa: BLE001
                logger.warning("检索历史案例失败：%s", exc)
        if prior_hits:
            finding.metadata["kb_prior"] = [
                {"score": round(h["score"], 4),
                 "rule_id": h["payload"].get("rule_id"),
                 "pattern": h["payload"].get("code_pattern", "")[:120]}
                for h in prior_hits]

        # 2) 构造并调用
        system_prompt: str = self._build_system_prompt()
        user_prompt: str = self._build_user_prompt(finding, prior_hits)
        response: dict[str, Any] = self.client.chat_json(system_prompt, user_prompt)

        # 3) 解析并回写
        finding.status = self._map_status(response.get("verdict"))
        finding.confidence = self._map_confidence(response.get("confidence"))
        finding.llm_verdict_reason = str(response.get("reason", "")).strip()
        if isinstance(response.get("cwe_ids"), list):
            finding.cwe_ids = [str(c) for c in response["cwe_ids"]]
        if self.fix_suggest and isinstance(response.get("fix"), dict):
            fix = response["fix"]
            finding.fix_suggestion = FixSuggestion(
                summary=str(fix.get("summary", "")),
                diff=str(fix.get("diff", "")),
                references=[str(r) for r in (fix.get("references") or [])])
        finding.metadata["llm"] = {"prompt_version": PROMPT_VERSION,
                                   "judged_at": datetime.now().isoformat(timespec="seconds"),
                                   "fp_factors": list(response.get("fp_factors") or []),
                                   "checked": response.get("checked") if isinstance(
                                       response.get("checked"), dict) else {}}

        # 3.5) 确定性守卫后过滤：切片里若出现针对输入的校验/消毒调用，
        #      即便 LLM 判 TP 也降级为"待复核"（治自定义消毒函数导致的 FP，
        #      如 chainlit 的 is_path_inside）。不依赖 LLM 稳定性。
        ctx_text: str = (finding.metadata.get("code_context") or {}).get("text", "")
        guards = detect_guard_in_context(ctx_text)
        if guards and finding.status == VulnerabilityStatus.TRUE_POSITIVE:
            finding.status = VulnerabilityStatus.UNVERIFIED
            finding.confidence = ConfidenceLevel.MEDIUM
            finding.metadata["guard_postfilter"] = {
                "downgraded": True, "guards": guards,
                "reason": "切片中存在校验/消毒调用，需人工确认是否有效防护",
            }
            logger.info("守卫后过滤：%s 由 TP 降级为待复核（命中 %s）",
                        finding.id, guards)

        # 4) 闭环入库：FP → 误报集合；TP → 仅动态确认后入漏洞集合
        if self.kb is not None:
            try:
                self.kb.store_adjudicated(finding)
            except Exception as exc:  # noqa: BLE001 - 入库失败不影响研判结果
                logger.warning("案例入库失败（忽略）：%s", exc)
        return finding

    # ------------------------------------------------------------------
    # Prompt 构造
    # ------------------------------------------------------------------
    def _build_system_prompt(self) -> str:
        """系统提示词：角色 + 输出 JSON schema 约束。

        :return: 系统提示词文本。
        """
        return (
            f"# prompt_v={PROMPT_VERSION}\n"
            "你是一名资深应用安全代码审计专家，负责对静态分析工具产出的漏洞告警做误报研判。\n"
            "请基于提供的代码切片、路由可达性与 CWE 描述，判断告警是否为真实可利用漏洞。\n"
            "只输出一个 JSON 对象（不要输出其它任何文字、解释或 markdown），结构如下：\n"
            "{\n"
            '  "verdict": "true_positive" | "false_positive" | "uncertain",\n'
            '  "confidence": "high" | "medium" | "low",\n'
            '  "fp_factors": ["若可能为误报，在此逐条列出理由（如：已有参数化/路径校验/不可达）"],\n'
            '  "checked": {                                     // 逐项自检（yes/no/unknown）\n'
            '    "input_controlled": "yes|no|unknown",          // 该 sink 参数是否来自外部可控输入\n'
            '    "sanitized": "yes|no|unknown",                 // 是否存在有效消毒/校验（需读函数体确认语义）\n'
            '    "reachable": "yes|no|unknown",                 // 路由/入口是否可达\n'
            '    "constant_or_config": "yes|no|unknown",        // 是否常量/配置而非用户输入\n'
            '    "test_or_example": "yes|no|unknown",           // 是否测试/示例/文档代码\n'
            '    "corroborated": "yes|no|unknown"               // 是否多引擎印证\n'
            '  },\n'
            '  "reason": "简要中文推理",\n'
            '  "cwe_ids": ["CWE-xxx"],\n'
            '  "fix": {"summary": "修复思路", "diff": "可应用补丁(unified diff)", "references": []}\n'
            "}\n"
            "先按 checked 清单逐项核对（这是常见误报原因的固定检查单），再给 verdict；"
            "input_controlled=no 或 sanitized=yes ⇒ 倾向 false_positive。\n"
            "判定要点：外部输入确实流向危险函数且无消毒 => true_positive；"
            "存在消毒/参数化/不可达 => false_positive；证据不足 => uncertain。\n"
            "特别注意：切片中可能包含**跨文件被调函数**（如 is_path_inside / sanitize / "
            "validate / escape / normalize / resolve 后的边界校验）。请先找出所有"
            "针对该输入的校验或消毒调用；若已有有效防护（例如路径包含性校验、参数化查询、"
            "白名单），应判 false_positive。\n"
            "关于新增证据段：\n"
            "- 「污点路径」是静态引擎给出的 source→sink 传播链：路径完整且中间没有 sanitizer "
            "时倾向 true_positive；路径中出现 sanitizer/校验时倾向 false_positive；\n"
            "- 「多引擎证据」表示同一漏洞位被多个引擎检出——可据此提高置信度，但**不能替代代码证据**"
            "（仍需自行确认输入是否可控、是否被消毒）；\n"
            "- 「守卫/消毒命中」是切片中识别到的校验函数名，应逐一确认是否对本次输入生效；\n"
            "- 「依赖使用位置」列出该组件在项目中的 import 位置：完全未被使用时，该依赖漏洞的"
            "实际影响应相应降低（写入 fp_factors 或 reason）。\n"
            "新增约束（prompt v1.8）：\n"
            "- **硬编码凭据/密钥类（hardcoded_secret、CWE-798/259/321/521/522）**：只要该值被应用"
            "实际使用（如 Flask `SECRET_KEY`、数据库口令、API Key、登录校验口令），即使位于 config.py、"
            "初始化脚本或测试种子数据中，也应判 true_positive；只有明确为占位符/示例值"
            "（如 `changeme`、`<your-key>`、`example`）或完全无使用点时才能判 false_positive。\n"
            "- **false_positive 必须 confidence=high**：如果对结论没有把握，请输出 uncertain + "
            "medium/low，不要用 false_positive 表达不确定性。\n"
            "- **真实项目常见误报（B310/B324/B615 等）**：WebSocket 握手/协议规范要求的 SHA-1、固定官方下载 URL、"
            "用户本地 CLI 自己指定的 endpoint/model、内部参数化的 subprocess 调用（shell=False）都不是漏洞，应判 false_positive；"
            "只有外部可控输入直达危险 sink 且无有效防护才判 true_positive。\n"
            "- **XXE**：`XMLParser(dtd_validation=True)` / `no_network=False` / `resolve_entities=True` 都**不是**有效防护"
            "（DTD 校验与外部实体解析可同时启用）；只有 `defusedxml`、`resolve_entities=False`、"
            "`FEATURE_SECURE_PROCESSING` 等明确禁用外部实体才算消毒，否则应判 true_positive。"
            + (f"\n\n{FEW_SHOT_EXAMPLES}" if self.use_few_shot else "")
        )

    def _build_user_prompt(self, finding: Finding,
                           prior_hits: list[dict[str, Any]]) -> str:
        """用户提示词：把告警与全部富化上下文拼进去。

        :param finding: 目标 Finding。
        :param prior_hits: 历史相似案例（可能为空）。
        :return: 用户提示词文本。
        """
        ctx: dict = finding.metadata.get("code_context") or {}
        route_sum: list = finding.metadata.get("route_summary") or []
        cwes: dict = finding.metadata.get("cwe_descriptions") or {}
        vhits: list = finding.metadata.get("vector_hits") or []
        cwe_desc_text: str = "\n".join(f"- {k}: {v}" for k, v in cwes.items()) or "(无)"
        vector_text: str = "\n".join(
            f"- ({h.get('source')}) {h.get('id')}: {h.get('name')}" for h in vhits) or "(无)"
        prior_text: str = VulnerabilityKB.prior_to_prompt(prior_hits)
        sink_line: str = f"{finding.file_path}:{finding.location.start_line}" \
            if finding.location else finding.file_path
        # 2.0：CodeQL 规则精度/安全评分（0-10）与 relatedLocations（其它相关位置）
        precision: str = str(finding.metadata.get("precision") or "")
        sec_sev = finding.metadata.get("security_severity")
        rel_locs: list = finding.metadata.get("related_locations") or []
        rel_text: str = "\n".join(
            f"- {Path(str(r.get('file') or '')).name}:{r.get('line')}"
            + (f" `{str(r.get('snippet') or '')[:100]}`" if r.get("snippet") else "")
            + (f" — {str(r.get('message') or '')[:80]}" if r.get("message") else "")
            for r in rel_locs[:8])

        # ---- 2.0 新增证据段（均为"有才显示"）----
        taint_text: str = str(finding.metadata.get("taint_summary") or "").strip()
        corr: list = finding.metadata.get("corroboration") or []
        guards: list = finding.metadata.get("guards") or []
        same_file: list = finding.metadata.get("same_file_findings") or []
        usage_sites: list = finding.metadata.get("usage_sites") or []
        usage_total = finding.metadata.get("usage_site_total")

        corr_text: str = "\n".join(
            f"- {c.get('tool')} · {c.get('rule_id')} · {c.get('severity')}"
            + (f" · line {c.get('line')}" if c.get("line") else "")
            for c in corr)
        guards_text: str = ", ".join(str(g) for g in guards)
        same_text: str = "\n".join(
            f"- {s.get('tool')} · {s.get('rule_id')} · line {s.get('line')}"
            for s in same_file)
        usage_text: str = ""
        if usage_sites or usage_total is not None:
            n_usage = usage_total if usage_total is not None else len(usage_sites)
            if n_usage:
                usage_text = (f"该组件在项目中被 import {n_usage} 处（前 {len(usage_sites)} 处）：\n"
                              + "\n".join(f"- {Path(str(u.get('file'))).name}:{u.get('line')}"
                                          for u in usage_sites))
            else:
                usage_text = "该项目中未发现该组件的 import 使用点（实际影响范围可能有限）。"

        extra_sections: str = ""
        if taint_text:
            extra_sections += f"\n## 污点路径（引擎给出）\n{taint_text}\n"
        if len(corr) > 1:
            extra_sections += f"\n## 多引擎证据（同一漏洞位被以下引擎检出）\n{corr_text}\n"
        if rel_text:
            extra_sections += f"\n## 相关位置（CodeQL relatedLocations）\n{rel_text}\n"
        if guards_text:
            extra_sections += f"\n## 守卫/消毒命中（切片中识别到的校验函数）\n{guards_text}\n"
        if same_text:
            extra_sections += f"\n## 同文件其它告警\n{same_text}\n"
        if usage_text:
            extra_sections += f"\n## 依赖使用位置（pip_audit）\n{usage_text}\n"

        return (
            f"## 告警基本信息\n"
            f"- finding_id: {finding.id}\n"
            f"- 规则: {finding.rule_id} ({finding.rule_name or 'n/a'})\n"
            f"- 严重程度: {finding.severity.value} | 命中位置: {sink_line}\n"
            + (f"- 规则精度: {precision}"
               + (f" | 安全评分(CodeQL security-severity): {sec_sev}" if sec_sev is not None else "")
               + "\n" if precision or sec_sev is not None else "")
            + f"- 告警描述: {finding.message}\n"
            f"- 相关 CWE: {', '.join(finding.cwe_ids) or '(无)'}\n\n"
            f"## CWE 官方描述\n{cwe_desc_text}\n\n"
            f"## 路由可达性（若命中文件有路由）\n"
            f"{chr(10).join(route_sum) if route_sum else '(该文件未识别到路由)'}\n\n"
            f"## 知识库语义命中（供交叉验证）\n{vector_text}\n\n"
            + extra_sections
            + f"## 代码上下文（切片）\n"
            f"```python\n{ctx.get('text') or '(未获取到代码上下文)'}\n```\n"
            + (f"\n## {prior_text}\n" if prior_text else "")
            + "\n请据此给出你的研判 JSON。"
        )

    # ------------------------------------------------------------------
    # 解析映射
    # ------------------------------------------------------------------
    @staticmethod
    def _map_status(text: Any) -> VulnerabilityStatus:
        """verdict 字符串 -> 状态枚举（未识别回落 UNVERIFIED）。"""
        return _VERDICT_MAP.get(str(text or "").strip().lower(),
                                VulnerabilityStatus.UNVERIFIED)

    @staticmethod
    def _map_confidence(text: Any) -> ConfidenceLevel:
        """置信度字符串 -> 枚举（未识别回落 MEDIUM）。"""
        return _CONF_MAP.get(str(text or "").strip().lower(),
                             ConfidenceLevel.MEDIUM)
