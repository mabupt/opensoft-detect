"""跨引擎漏洞类别归一化（2.0 互补去重的基础）。

三个引擎对同一类漏洞的命名互不相同（CodeQL 的 ``py/command-line-injection``、
Semgrep 的 ``python.taint.request-to-dangerous``、pip-audit 的 CVE 编号），
导致"同一漏洞被两个引擎分别报出"时无法识别、更无法合并证据。

本模块把 ``(rule_id, cwe_ids)`` 映射到**统一漏洞类别**（如 ``cmd_injection``）：

1. 先看 CWE —— 仅当 CWE 集合映射出的类别**唯一**时采用（多类别说明该规则覆盖面
   很宽，例如通用 taint 规则同时列了 CWE-78/95/502/89，不能代表具体类别）；
2. 否则退到 rule_id 关键词匹配；
3. 都没有则返回空串（调用方退回"同位置"合并）。
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

#: CWE 编号 -> 漏洞类别（CWE 需先去前导零，见 :func:`canonical_cwe`）
CWE_CATEGORY: dict[str, str] = {
    "CWE-78": "cmd_injection",
    "CWE-77": "cmd_injection",
    "CWE-88": "cmd_injection",
    "CWE-94": "code_injection",
    "CWE-95": "code_injection",
    "CWE-89": "sql_injection",
    "CWE-22": "path_traversal",
    "CWE-23": "path_traversal",
    "CWE-36": "path_traversal",
    "CWE-918": "ssrf",
    "CWE-611": "xxe",
    "CWE-827": "xxe",
    "CWE-1336": "ssti",
    "CWE-502": "deserialization",
    "CWE-327": "weak_crypto",
    "CWE-328": "weak_hash",
    "CWE-916": "weak_hash",
    "CWE-759": "weak_hash",
    "CWE-330": "insecure_random",
    "CWE-331": "insecure_random",
    "CWE-338": "insecure_random",
    "CWE-117": "log_injection",
    "CWE-1004": "cookie_security",
    "CWE-614": "cookie_security",
    "CWE-312": "sensitive_data_exposure",
    "CWE-315": "sensitive_data_exposure",
    "CWE-359": "sensitive_data_exposure",
    "CWE-532": "sensitive_data_exposure",
    "CWE-200": "sensitive_data_exposure",
    "CWE-209": "sensitive_data_exposure",
    "CWE-215": "debug_exposure",
    "CWE-489": "debug_exposure",
    "CWE-601": "open_redirect",
    "CWE-79": "xss",
    "CWE-352": "csrf",
    "CWE-798": "hardcoded_secret",
    "CWE-259": "hardcoded_secret",
    "CWE-321": "hardcoded_secret",
}

#: rule_id 关键词 -> 漏洞类别（按顺序匹配，先命中先用；CWE 无法唯一判定时启用）
_RULE_KEYWORD_CATEGORY: tuple[tuple[str, str], ...] = (
    ("command-line-injection", "cmd_injection"),
    ("os-command", "cmd_injection"),
    ("shell-injection", "cmd_injection"),
    ("command_injection", "cmd_injection"),
    ("code-injection", "code_injection"),
    ("unsafe-code", "code_injection"),
    ("eval-usage", "code_injection"),
    ("code_injection", "code_injection"),
    ("sql-injection", "sql_injection"),
    ("sql_injection", "sql_injection"),
    ("sqli", "sql_injection"),
    ("path-injection", "path_traversal"),
    ("path-traversal", "path_traversal"),
    ("path_traversal", "path_traversal"),
    ("ssrf", "ssrf"),
    ("request-forgery", "ssrf"),
    ("xxe", "xxe"),
    ("template-injection", "ssti"),
    ("ssti", "ssti"),
    ("unsafe-deserialization", "deserialization"),
    ("deserial", "deserialization"),
    ("pickle", "deserialization"),
    ("weak-sensitive-data-hashing", "weak_hash"),
    ("weak-hash", "weak_hash"),
    ("weak_hash", "weak_hash"),
    ("weak-cryptographic", "weak_crypto"),
    ("weak-crypto", "weak_crypto"),
    ("insecure-random", "insecure_random"),
    ("insecure_random", "insecure_random"),
    ("log-injection", "log_injection"),
    ("log_injection", "log_injection"),
    ("cookie-injection", "cookie_injection"),
    ("client-exposed-cookie", "cookie_security"),
    ("cookie", "cookie_security"),
    ("clear-text-logging", "sensitive_data_exposure"),
    ("clear-text-storage", "sensitive_data_exposure"),
    ("sensitive-data", "sensitive_data_exposure"),
    ("stack-trace-exposure", "sensitive_data_exposure"),
    ("flask-debug", "debug_exposure"),
    ("open-redirect", "open_redirect"),
    ("csrf", "csrf"),
    ("xss", "xss"),
    ("hard-coded", "hardcoded_secret"),
    ("hardcoded", "hardcoded_secret"),
)

_CWE_NUM_RE = re.compile(r"CWE[-_ ]?0*(\d+)", re.IGNORECASE)


def canonical_cwe(value: str) -> str:
    """把 CWE 编号规范化为 ``CWE-<数字>``（去掉前导零，如 ``CWE-078`` → ``CWE-78``）。

    :param value: 任意 CWE 形式字符串（大小写/前导零可能不一致）。
    :return: 规范形式；无法识别时返回去空白后的大写原串。
    """
    text = str(value or "").strip()
    m = _CWE_NUM_RE.fullmatch(text)
    if m:
        return f"CWE-{int(m.group(1))}"
    return text.upper() if text.upper().startswith("CWE") else text


def normalize_category(rule_id: str, cwe_ids: Optional[Iterable[str]] = None) -> str:
    """把一条告警归一化为统一的漏洞类别。

    优先级：CWE（唯一类别时） > rule_id 关键词 > 空串。

    :param rule_id: 规则 ID（CodeQL 的 ``py/...`` / Semgrep 的 ``python....``）。
    :param cwe_ids: 该告警关联的 CWE 列表（可为空）。
    :return: 类别短名（如 ``cmd_injection``）；无法判定返回 ``""``。
    """
    cats: set[str] = set()
    for raw in cwe_ids or []:
        cat = CWE_CATEGORY.get(canonical_cwe(str(raw)))
        if cat:
            cats.add(cat)
    if len(cats) == 1:
        return next(iter(cats))

    rid = (rule_id or "").lower()
    for needle, cat in _RULE_KEYWORD_CATEGORY:
        if needle in rid:
            return cat
    return ""
