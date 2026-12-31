"""动态验证反馈闭环的 Prompt 构建（2.0 第二阶段）。

第一次探针结果为 ``retry_poc``（轨道 A 触发、轨道 B 污点未到达）或探针报错时，
把"上一次的请求参数 + 探针统计 + 探针输出尾部（traceback/日志）"交给 LLM，请它分析原因
并给出下一轮的请求参数（或判断无法验证）。由 ``runner._run_feedback_loop`` 负责重试与记账。
"""

from __future__ import annotations

import json
import logging
from typing import Any

from models import Finding

logger = logging.getLogger("opensoft_detect.dynamic_verification.feedback")

PROMPT_VERSION: str = "dynfb.2"


def _system_prompt() -> str:
    return (
        f"# prompt_v={PROMPT_VERSION}\n"
        "你是 Web 安全工程师，正在调试一个漏洞验证探针。\n"
        "我们对一条静态分析告警运行了动态探针：\n"
        "- track_a：危险 sink 被调用的次数；track_b：污点标记（canary）到达 sink 的次数。\n"
        "- verdict=retry_poc 表示 track_a>0 但 track_b=0（污点可能被清洗/参数不对/路由不对）。\n"
        "- 或者探针直接报错（见 probe_tail / detail）。\n"
        "请分析原因并给出下一轮请求参数（参数名 → 值；值里必须包含 __CAN__ 占位符表示注入 canary），"
        "或者判断无法验证（give_up=true）。\n"
        "参数名必须是代码里真实读取的参数；不要编造 __path__ / cookie:xx 等伪键。\n"
        "载荷模板（把 __CAN__ 嵌入其中）：SQL=\"__CAN__' OR '1'='1\"，命令=\"__CAN__; id\"，"
        "路径=\"../../__CAN__\"，SSTI=\"{{7*7}}__CAN__\"，SSRF=\"http://127.0.0.1:1/__CAN__\"。\n"
        '只输出 JSON 对象：{"analysis":"中文分析","next_params":{"k":"v"},"give_up":false,'
        '"fix_hint":"可选：探针报错时说明要改什么"}'
    )


def build_feedback_prompt(finding: Finding, rec: dict[str, Any],
                          params: dict[str, Any], prev_analysis: str = "") -> tuple[str, str]:
    """构建反馈闭环的 (system_prompt, user_prompt)。

    :param finding: 当前候选 Finding。
    :param rec: 上一次探针记录（verdict/track_a/track_b/policy/probe_tail/detail…）。
    :param params: 上一次使用的请求参数。
    :param prev_analysis: 上一轮 LLM 的分析（若有）。
    :return: (system_prompt, user_prompt)。
    """
    meta = finding.metadata or {}
    ctx = (meta.get("code_context") or {}).get("text") or "(无切片)"
    routes = meta.get("route_summary") or []
    loc = finding.location
    lines = [
        "## 告警",
        f"- 规则: {finding.rule_id} ({finding.rule_name or 'n/a'})",
        f"- 位置: {finding.file_path}:{loc.start_line if loc else '?'}",
        f"- 描述: {finding.message}",
        f"- CWE: {', '.join(finding.cwe_ids) or '(无)'}",
        f"\n## 路由\n" + ("\n".join(str(r) for r in routes[:12]) or "(无)"),
        f"\n## 上一次探针结果\n"
        f"- verdict: {rec.get('verdict')} | track_a={rec.get('track_a')} | "
        f"track_b={rec.get('track_b')} | policy={rec.get('policy')} | "
        f"routes_tried={rec.get('routes_tried')}",
    ]
    if rec.get("skip_reason"):
        lines.append(f"- skip_reason: {rec.get('skip_reason')} | detail: {str(rec.get('detail') or '')[:400]}")
    tail = str(rec.get("probe_tail") or "")[-1200:]
    if tail.strip():
        lines.append(f"\n## 探针输出尾部\n```\n{tail}\n```")
    lines.append(f"\n## 上一次请求参数\n{json.dumps(params or {}, ensure_ascii=False)[:1000]}")
    lines.append(f"\n## 代码上下文（切片，截断）\n```python\n{ctx[:2500]}\n```")
    if prev_analysis:
        lines.append(f"\n## 你上一轮的分析\n{prev_analysis[:800]}")
    lines.append("\n请给下一轮参数 JSON（或 give_up）。")
    return _system_prompt(), "\n".join(lines)
