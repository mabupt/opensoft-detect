"""工具输出归一化解析器（parsers）。

把三个静态工具异构的输出解析为统一的 :class:`models.Finding`：

- Semgrep：``--json`` 输出（results/errors 结构）
- CodeQL：SARIF 2.1.0
- pip-audit：``--format json`` 输出（新旧两种容器结构都兼容）

所有解析函数都做**宽容处理**：字段缺失回落到默认值、单个条目损坏跳过其余
照常解析，保证"一个坏结果不毁掉整批结果"。
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Iterable, Optional

from models import (ConfidenceLevel, Finding, Location, Severity, TaintStep,
                    ToolName, VulnerabilityStatus)

logger = logging.getLogger("opensoft_detect.static_analysis.parsers")

#: 从任意文本中抽取 CWE 编号
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


# ---------------------------------------------------------------------------
# 通用辅助
# ---------------------------------------------------------------------------

def _cwe(cwe_ids: Iterable[str]) -> list[str]:
    """把任意来源的 CWE 表述统一为去重、大写编号列表。"""
    seen: set[str] = set()
    out: list[str] = []
    for item in cwe_ids:
        for m in _CWE_RE.findall(str(item)):
            norm = m.upper()
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
    return out


def make_id(tool: ToolName, file_path: str, rule_id: str, line: int = 0) -> str:
    """构造稳定、可读、可去重的 Finding.id。

    形如：``SEMGREP@path/to/file.py@rule.id@12``。

    :param tool: 来源工具。
    :param file_path: 文件绝对路径。
    :param rule_id: 规则 ID。
    :param line: 起始行号。
    :return: id 字符串。
    """
    return f"{tool.value.upper()}@{file_path}@{rule_id}@{line}"


def _safe_int(value: Any, default: int = 0) -> int:
    """宽容转 int。"""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _snippet_of(text: Any, max_len: int = 2000) -> str:
    """把 lines/snippet 文本截断到 max_len。"""
    return str(text or "")[:max_len]


# ---------------------------------------------------------------------------
# 污点路径解析辅助（2.0：Semgrep dataflow_trace / CodeQL SARIF codeFlows）
# ---------------------------------------------------------------------------

#: 判定某一步是否为"消毒/校验"的描述关键词（用于 node_type 归类）
_SANITIZER_KEYWORDS: tuple[str, ...] = ("sanitiz", "validat", "escape", "check",
                                        "verify", "normalize", "whitelist", "allowlist")


def _semgrep_step_location(raw_loc: Any, fallback_path: str) -> Location:
    """把 Semgrep dataflow 里的 location 结构转为 :class:`Location`。

    :param raw_loc: Semgrep location 字典（``{path,start,end}``）。
    :param fallback_path: 缺路径时回落到的告警文件路径。
    :return: Location。
    """
    if isinstance(raw_loc, dict) and isinstance(raw_loc.get("location"), dict):
        raw_loc = raw_loc["location"]
    if not isinstance(raw_loc, dict):
        return Location(file_path=fallback_path, start_line=1, end_line=1)
    path: str = str(raw_loc.get("path") or raw_loc.get("file") or fallback_path)
    start: dict = raw_loc.get("start") or {}
    end: dict = raw_loc.get("end") or start
    return Location(
        file_path=path,
        start_line=_safe_int(start.get("line"), 1),
        end_line=_safe_int(end.get("line"), start.get("line", 1)),
        start_col=_safe_int(start.get("col"), 1),
        end_col=_safe_int(end.get("col"), start.get("col", 1)),
    )


def _semgrep_trace(extra: dict[str, Any], file_path: str) -> list[TaintStep]:
    """解析 Semgrep ``--dataflow-traces`` 的 ``extra.dataflow_trace`` 为污点路径。

    Semgrep JSON 结构（taint 模式）::

        {"taint_source": ["CliLoc", [{path,start,end}, "request.args.get"]],
         "intermediate_vars": [{"location": {...}, "content": "x"}],
         "taint_sink": ["CliLoc", [{...}, "eval(...)"]]}

    宽容处理：任一段缺失/格式异常只跳过该步，绝不让单条结果解析失败。

    :param extra: Semgrep 结果的 ``extra`` 段。
    :param file_path: 告警文件路径（定位缺失时的回落）。
    :return: TaintStep 列表（无 trace 返回空列表）。
    """
    trace = extra.get("dataflow_trace")
    if not isinstance(trace, dict):
        return []
    steps: list[TaintStep] = []

    def _loc_payload(value: Any) -> tuple[Any, str]:
        """从 ``["CliLoc", [loc, content]]`` / ``[loc, content]`` 中取 (loc, content)。"""
        if isinstance(value, list) and len(value) >= 2 and isinstance(value[1], list) \
                and len(value[1]) >= 2:
            return value[1][0], str(value[1][1])
        if isinstance(value, list) and len(value) >= 2:
            return value[0], str(value[1])
        if isinstance(value, dict):
            return value.get("location") or value, str(value.get("content") or "")
        return None, ""

    def _add(node_type: str, value: Any) -> None:
        loc_raw, content = _loc_payload(value)
        if loc_raw is None:
            return
        steps.append(TaintStep(
            node_type=node_type,
            location=_semgrep_step_location(loc_raw, file_path),
            description=content[:200],
        ))

    _add("source", trace.get("taint_source"))
    for item in trace.get("intermediate_vars") or []:
        try:
            loc_raw, content = _loc_payload(item)
            if loc_raw is None:
                continue
            low = content.lower()
            node = "sanitizer" if any(w in low for w in _SANITIZER_KEYWORDS) else "propagator"
            steps.append(TaintStep(
                node_type=node,
                location=_semgrep_step_location(loc_raw, file_path),
                description=content[:200],
            ))
        except Exception:  # noqa: BLE001 - 单步损坏跳过
            continue
    _add("sink", trace.get("taint_sink"))
    return steps


_CODEQL_LINE_CACHE: dict[str, list[str]] = {}


def _line_snippet(path: str, line: int, max_len: int = 160) -> str:
    """读取源码某行作为 snippet（CodeQL SARIF 默认不带 region.snippet，需自行补）。

    :param path: 源码文件绝对路径。
    :param line: 行号（1 起始）。
    :param max_len: 截断长度。
    :return: 该行源码文本（去首尾空白）；读不到返回空串。
    """
    if not path or line <= 0:
        return ""
    try:
        lines = _CODEQL_LINE_CACHE.get(path)
        if lines is None:
            if len(_CODEQL_LINE_CACHE) > 512:
                _CODEQL_LINE_CACHE.clear()
            lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
            _CODEQL_LINE_CACHE[path] = lines
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()[:max_len]
    except OSError:
        pass
    return ""


def _codeql_steps_from_threadflow(tf: Any, target_root: Optional[Path]) -> list[TaintStep]:
    """把一个 SARIF threadFlow 的 locations 转成 TaintStep 列表。"""
    if not isinstance(tf, dict):
        return []
    locs = tf.get("locations") or []
    steps: list[TaintStep] = []
    for i, entry in enumerate(locs):
        try:
            loc = (entry or {}).get("location") or {}
            phys = loc.get("physicalLocation") or {}
            region = phys.get("region") or {}
            path = _uri_to_path((phys.get("artifactLocation") or {}).get("uri"), target_root)
            msg = str((loc.get("message") or {}).get("text") or "")
            if i == 0:
                node = "source"
            elif i == len(locs) - 1:
                node = "sink"
            elif any(w in msg.lower() for w in _SANITIZER_KEYWORDS):
                node = "sanitizer"
            else:
                node = "propagator"
            start = _safe_int(region.get("startLine"), 1)
            var = ""
            m = re.search(r"for\s+([A-Za-z_][\w.]*)", msg)
            if m:
                var = m.group(1)
            steps.append(TaintStep(
                node_type=node,
                location=Location(
                    file_path=path, start_line=start,
                    end_line=_safe_int(region.get("endLine"), start),
                    start_col=_safe_int(region.get("startColumn"), 1),
                    end_col=_safe_int(region.get("endColumn"), 1),
                    snippet=_line_snippet(path, start)),
                variable=var,
                description=msg[:200],
            ))
        except Exception:  # noqa: BLE001 - 单步损坏跳过
            continue
    return steps


def _codeql_codeflow_steps(result: dict[str, Any],
                           target_root: Optional[Path]) -> list[TaintStep]:
    """解析 CodeQL SARIF 的全部 ``codeFlows``，取**最长**的一条 threadFlow 作为污点路径。

    2.0 增强：旧实现只看首个 flow/threadFlow（可能不是最完整的路径），且不带源码行；
    现在遍历全部 flow 选最长路径，并为每步补上源码行 snippet（供 LLM 直接看到代码）。

    :param result: SARIF ``runs[0].results[i]``。
    :param target_root: 目标根（把相对 uri 归一化为绝对路径）。
    :return: TaintStep 列表（无 codeFlows 返回空列表）。
    """
    flows = result.get("codeFlows") or []
    best: list[TaintStep] = []
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        for tf in flow.get("threadFlows") or []:
            steps = _codeql_steps_from_threadflow(tf, target_root)
            if len(steps) > len(best):
                best = steps
    return best


def _codeql_related(result: dict[str, Any], target_root: Optional[Path]) -> list[dict[str, Any]]:
    """解析 SARIF ``relatedLocations`` 为 ``[{file, line, message}]``。

    :param result: SARIF 结果项。
    :param target_root: 目标根。
    :return: 相关的其它位置列表。
    """
    out: list[dict[str, Any]] = []
    for item in result.get("relatedLocations") or []:
        try:
            phys = (item or {}).get("physicalLocation") or {}
            region = phys.get("region") or {}
            path = _uri_to_path((phys.get("artifactLocation") or {}).get("uri"), target_root)
            msg_obj = (item or {}).get("message")
            msg = str(msg_obj.get("text") or "") if isinstance(msg_obj, dict) else str(msg_obj or "")
            start_line = _safe_int(region.get("startLine"), 0)
            out.append({"file": path,
                        "line": start_line,
                        "message": msg[:200],
                        "snippet": _line_snippet(path, start_line)})
        except Exception:  # noqa: BLE001
            continue
    return out


def _fingerprint_of(partial: Any) -> str:
    """从 SARIF ``partialFingerprints`` 中取一个稳定的主指纹字符串。

    :param partial: partialFingerprints 字典。
    :return: 主指纹；无则空串。
    """
    if isinstance(partial, dict) and partial:
        for key in ("primaryLocationLineHash", "primaryLocationStartColumnFingerprint"):
            if partial.get(key):
                return str(partial[key])
        return str(next(iter(partial.values())))
    return ""


# ---------------------------------------------------------------------------
# Semgrep JSON 解析
# ---------------------------------------------------------------------------

#: Semgrep severity -> 内部 Severity
_SEMGREP_SEV = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


def parse_semgrep_json(text: str) -> list[Finding]:
    """解析 Semgrep ``--json`` 输出文本为 Finding 列表。

    Semgrep 结果结构：``results[]`` 每个含 check_id / path / start|end / extra
    （message / severity / metadata.cwe / lines / fix 等）。

    :param text: Semgrep 原始 stdout。
    :return: Finding 列表（无结果返回空列表）。
    :raises json.JSONDecodeError: 输出不是合法 JSON（由上层捕获降级）。
    """
    raw: dict[str, Any] = json.loads(text)
    results: list[dict[str, Any]] = raw.get("results") or []
    findings: list[Finding] = []

    # errors 段只做日志留痕，不中断结果解析
    for err in raw.get("errors") or []:
        logger.warning("Semgrep 报告错误: %s", err.get("message") or err)

    for res in results:
        try:
            extra: dict[str, Any] = res.get("extra") or {}
            metadata: dict[str, Any] = extra.get("metadata") or {}
            file_path: str = str(res.get("path") or "")
            start: dict[str, Any] = res.get("start") or {}
            end: dict[str, Any] = res.get("end") or start

            severity: Severity = _SEMGREP_SEV.get(
                str(extra.get("severity", "WARNING")).upper(), Severity.MEDIUM)
            rule_id: str = str(res.get("check_id") or "unknown")
            loc = Location(
                file_path=file_path,
                start_line=_safe_int(start.get("line"), 1),
                end_line=_safe_int(end.get("line"), start.get("line", 1)),
                start_col=_safe_int(start.get("col"), 1),
                end_col=_safe_int(end.get("col"), start.get("col", 1)),
                snippet=_snippet_of(extra.get("lines")),
            )
            findings.append(Finding(
                id=make_id(ToolName.SEMGREP, file_path, rule_id, loc.start_line),
                tool=ToolName.SEMGREP,
                rule_id=rule_id,
                rule_name=str(extra.get("message") or "")[:120],
                rule_url=str(metadata.get("source") or "") if metadata.get("source") else "",
                severity=severity,
                message=str(extra.get("message") or rule_id),
                cwe_ids=_cwe(metadata.get("cwe") or []),
                file_path=file_path,
                location=loc,
                taint_flow=_semgrep_trace(extra, file_path),
                confidence=ConfidenceLevel.MEDIUM,
                status=VulnerabilityStatus.NEW,
                raw=res,
                metadata={
                    "confidence": str(metadata.get("confidence", "")),
                    "tags": list(metadata.get("technology") or []),
                    # 2.0：稳定指纹 / 自动修复文本 / 规则参考链接（原先丢弃）
                    "fingerprint": str(extra.get("fingerprint") or ""),
                    "autofix": (str(extra.get("fix") or "")[:2000]),
                    "references": [str(r) for r in (metadata.get("references") or [])][:10],
                    # 弱点分级：规则 metadata 里标 weakness:true 的（except-pass/硬编码口令等）属
                    # "弱点/审计提示"，不按可利用漏洞口径计误报率
                    "finding_kind": "weakness" if metadata.get("weakness") else "",
                },
            ))
        except Exception:  # noqa: BLE001 - 单条损坏跳过，不影响整体
            logger.warning("解析 Semgrep 单条结果失败，已跳过", exc_info=True)
    return findings


# ---------------------------------------------------------------------------
# CodeQL SARIF 2.1.0 解析
# ---------------------------------------------------------------------------

#: SARIF level -> 内部 Severity
_SARIF_LEVEL = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def _uri_to_path(uri: Any, target_root: Optional[Path]) -> str:
    """把 SARIF 的 artifactLocation.uri 转成本机绝对路径。

    CodeQL 在未加 ``--sarif-add-snippets`` 等选项时，uri 通常是相对 source-root
    的 POSIX 路径；若以 file:// 开头则剥掉 scheme；相对路径用 target_root 补齐。

    :param uri: SARIF uri（任意类型）。
    :param target_root: manifest target 根目录。
    :return: 归一化绝对路径字符串。
    """
    text: str = str(uri or "").replace("\\", "/")
    if text.startswith("file://"):
        text = text[len("file://"):]
    p = Path(text)
    if p.is_absolute():
        return str(p)
    if target_root is not None:
        return str(target_root / p)
    return text


#: CodeQL 部分规则的 SARIF CWE 标签不够具体，补映射（如 template-injection 标签为 CWE-074，
#: 实际对应 CWE-1336 SSTI；不改变规则本身，只补齐评测/报告使用的 CWE 集）
_CODEQL_RULE_EXTRA_CWE: dict[str, list[str]] = {
    "py/template-injection": ["CWE-1336", "CWE-94", "CWE-95"],
}


def parse_codeql_sarif(raw: dict[str, Any], target_root: Optional[Path] = None) -> list[Finding]:
    """解析 CodeQL 的 SARIF 2.1.0 JSON 为 Finding 列表。

    支持 ``runs[0]`` 单 run；rules 与 results 通过 ruleIndex/ruleId 关联。
    位置信息取自 ``locations[0].physicalLocation.region``。

    :param raw: json.loads 后的 SARIF 字典。
    :param target_root: 目标工程根目录（用于把相对 uri 归一化为绝对路径）。
    :return: Finding 列表。
    """
    runs: list[dict[str, Any]] = raw.get("runs") or []
    if not runs:
        return []
    run: dict[str, Any] = runs[0]

    # 规则表：ruleIndex -> rule 元数据
    driver: dict[str, Any] = run.get("tool", {}).get("driver", {}) or {}
    rules: list[dict[str, Any]] = driver.get("rules") or []
    rule_meta: dict[int, dict[str, Any]] = {}
    for idx, rule in enumerate(rules):
        props = rule.get("properties") or {}
        desc = (rule.get("fullDescription") or {}).get("text") \
            or (rule.get("shortDescription") or {}).get("text") or ""
        rule_meta[idx] = {
            "id": str(rule.get("id") or ""),
            "name": str(rule.get("name") or ""),
            "message": str(desc),
            "tags": list(props.get("tags") or []),
            "level": str(((rule.get("defaultConfiguration") or {}).get("level")) or "warning"),
            "help": str(props.get("help", "") or ""),
            # 2.0：规则精度与安全评分（用于排序/研判上下文），以及规则文档链接
            "security_severity": props.get("security-severity"),
            "precision": str(props.get("precision") or ""),
            "help_uri": str(rule.get("helpUri") or ""),
        }

    findings: list[Finding] = []
    for res in run.get("results") or []:
        try:
            rid: str = str(res.get("ruleId") or "")
            rule = rule_meta.get(_safe_int(res.get("ruleIndex"), -1)) \
                or {"id": rid, "message": rid, "tags": [], "level": "warning",
                    "security_severity": None, "precision": "", "help_uri": ""}
            level: str = str(res.get("level") or rule["level"]).lower()
            severity: Severity = _SARIF_LEVEL.get(level, Severity.MEDIUM)

            # 取第一个物理位置（多位置告警只取主位置）
            locs = res.get("locations") or []
            phys = (locs[0].get("physicalLocation") if locs else {}) or {}
            artifact = phys.get("artifactLocation") or {}
            region = phys.get("region") or {}
            file_path: str = _uri_to_path(artifact.get("uri"), target_root)

            start_line: int = _safe_int(region.get("startLine"), 1)
            loc = Location(
                file_path=file_path,
                start_line=start_line,
                end_line=_safe_int(region.get("endLine"), start_line),
                start_col=_safe_int(region.get("startColumn"), 1),
                end_col=_safe_int(region.get("endColumn"), 1),
                snippet=_snippet_of((region.get("snippet") or {}).get("text")),
            )

            message: str = str((res.get("message") or {}).get("text") or rule["message"])
            # 2.0：安全评分（0-10）与精度用于排序/上下文；codeFlows 即引擎给出的完整污点路径
            sec_sev_raw = rule.get("security_severity")
            try:
                sec_sev: Optional[float] = float(sec_sev_raw) if sec_sev_raw not in (None, "") else None
            except (TypeError, ValueError):
                sec_sev = None
            findings.append(Finding(
                id=make_id(ToolName.CODEQL, file_path, rid, start_line),
                tool=ToolName.CODEQL,
                rule_id=rid,
                rule_name=str(rule["name"]) if rule["name"] else rid,
                rule_url=str(rule.get("help_uri") or ""),
                severity=severity,
                message=message,
                cwe_ids=_cwe(rule["tags"] + [rid]
                             + _CODEQL_RULE_EXTRA_CWE.get(rid, [])),
                file_path=file_path,
                location=loc,
                taint_flow=_codeql_codeflow_steps(res, target_root),
                confidence=ConfidenceLevel.MEDIUM,
                status=VulnerabilityStatus.NEW,
                raw=res,
                metadata={
                    "codeql_tags": rule["tags"],
                    "security_severity": sec_sev,
                    "precision": str(rule.get("precision") or ""),
                    "fingerprint": _fingerprint_of(res.get("partialFingerprints")),
                    "related_locations": _codeql_related(res, target_root),
                },
            ))
        except Exception:  # noqa: BLE001
            logger.warning("解析 CodeQL SARIF 单条结果失败，已跳过", exc_info=True)
    return findings


# ---------------------------------------------------------------------------
# pip-audit JSON 解析
# ---------------------------------------------------------------------------

def _severity_from_cvss(score: Any) -> Severity:
    """按 CVSS 分数映射严重程度。

    :param score: cvss 分值（可空/字符串）。
    :return: 对应 Severity。
    """
    try:
        s = float(score)
    except (TypeError, ValueError):
        return Severity.MEDIUM
    if s >= 9.0:
        return Severity.CRITICAL
    if s >= 7.0:
        return Severity.HIGH
    if s >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def parse_pip_audit_json(raw: Any, dep_file: str = "") -> list[Finding]:
    """解析 pip-audit JSON 输出为 Finding 列表。

    兼容两种容器结构：
    - 新版对象：``{"dependencies": [{"name","version","vulns":[...]}]}``
    - 旧版数组：``[{"name","version","vulns":[...]}]``

    每个 vuln 含 id（PYSEC-*/CVE-*）、aliases、fix_versions、description 等。

    :param raw: pip-audit 输出（dict 或 list）。
    :param dep_file: 对应的依赖清单文件路径（作为 Finding.file_path 标注）。
    :return: Finding 列表。
    """
    deps: list[dict[str, Any]]
    if isinstance(raw, dict):
        deps = raw.get("dependencies") or []
    elif isinstance(raw, list):
        deps = raw
    else:
        return []

    findings: list[Finding] = []
    for dep in deps:
        try:
            name: str = str(dep.get("name") or "")
            version: str = str(dep.get("version") or "?")
            for vuln in dep.get("vulns") or []:
                aliases: list[str] = [str(a) for a in (vuln.get("aliases") or [])]
                vuln_id: str = str(vuln.get("id") or "")
                # 优先 CVE 编号做 rule_id（更可读），否则用 PYSEC
                rule_id: str = next((a for a in aliases if a.upper().startswith("CVE-")), vuln_id)
                cvss: Any = (vuln.get("cvss_v3") or {}).get("score") \
                    if isinstance(vuln.get("cvss_v3"), dict) else vuln.get("cvss")
                severity: Severity = _severity_from_cvss(cvss)
                cwes: list[str] = _cwe(aliases + [vuln_id])  # aliases 内可能有 CWE
                description: str = _snippet_of(vuln.get("description") or
                                               vuln.get("advisory") or vuln_id, 500)
                message = (f"[{name}=={version}] {description} "
                           f"(修复版本: {', '.join(vuln.get('fix_versions') or []) or '无'})")
                findings.append(Finding(
                    id=make_id(ToolName.PIP_AUDIT, dep_file, rule_id),
                    tool=ToolName.PIP_AUDIT,
                    rule_id=rule_id,
                    rule_name=f"dependency-{name}",
                    severity=severity,
                    message=message.strip(),
                    cwe_ids=cwes,
                    file_path=dep_file,
                    location=Location(file_path=dep_file, start_line=1, end_line=1),
                    confidence=ConfidenceLevel.HIGH,   # 依赖漏洞是事实性结论，初值给高
                    status=VulnerabilityStatus.NEW,
                    raw=dep,
                    metadata={"package": name, "version": version,
                              "fix_versions": list(vuln.get("fix_versions") or []),
                              "aliases": aliases},
                ))
        except Exception:  # noqa: BLE001
            logger.warning("解析 pip-audit 单条依赖失败，已跳过", exc_info=True)
    return findings


# ---------------------------------------------------------------------------
# Bandit JSON 解析
# ---------------------------------------------------------------------------

#: Bandit 中属于"弱审计提示"而非可利用漏洞的检查项（不计入漏洞误报率口径）
_BANDIT_WEAKNESS_TESTS: frozenset[str] = frozenset({
    "B101",  # assert_used
    "B105", "B106", "B107",  # hardcoded_password_*
    "B110",  # try_except_pass
    "B112",  # try_except_continue
    "B403",  # blacklist: import pickle（仅审计提示）
    "B404",  # blacklist: import subprocess（仅审计提示）
    "B413",  # blacklist: import pycryptodome（仅审计提示）
    "B603",  # subprocess_without_shell_equals_true（仅审计提示）
    "B607",  # start_process_with_partial_path（仅审计提示）
    "B615",  # huggingface_unsafe_download（仅审计提示）
})

_BANDIT_SEVERITY: dict[str, Severity] = {
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
}

_BANDIT_CONFIDENCE: dict[str, ConfidenceLevel] = {
    "LOW": ConfidenceLevel.LOW,
    "MEDIUM": ConfidenceLevel.MEDIUM,
    "HIGH": ConfidenceLevel.HIGH,
}


def parse_bandit_json(text_or_raw: Any) -> list[Finding]:
    """解析 Bandit ``-f json`` 输出为 Finding 列表。

    Bandit JSON 结构：``{"results": [{"filename","line_number","code","test_id",
    "test_name","issue_severity","issue_confidence","issue_cwe":{"id","link"},
    "issue_text","more_info"}], "errors": [...]}``。

    :param text_or_raw: Bandit 输出文本（str）或已解析的 dict。
    :return: Finding 列表（宽容解析，单条异常跳过）。
    """
    raw: Any = text_or_raw
    if isinstance(text_or_raw, str):
        try:
            raw = json.loads(text_or_raw)
        except json.JSONDecodeError:
            logger.warning("Bandit JSON 解析失败（输出非 JSON）")
            return []
    if not isinstance(raw, dict):
        return []

    findings: list[Finding] = []
    for r in raw.get("results") or []:
        try:
            if not isinstance(r, dict):
                continue
            file_path: str = str(r.get("filename") or r.get("file_path") or "")
            line: int = _safe_int(r.get("line_number"), 1)
            test_id: str = str(r.get("test_id") or "").strip()
            test_name: str = str(r.get("test_name") or "").strip()
            rule_id: str = f"{test_id}:{test_name}" if test_id and test_name \
                else (test_id or test_name)
            cwe_obj: Any = r.get("issue_cwe")
            cwes: list[str] = []
            cwe_link: str = ""
            if isinstance(cwe_obj, dict) and cwe_obj.get("id") is not None:
                try:
                    cwes = [f"CWE-{int(cwe_obj['id']):03d}"]
                except (TypeError, ValueError):
                    cwes = _cwe([str(cwe_obj.get("id"))])
                cwe_link = str(cwe_obj.get("link") or "")
            sev: Severity = _BANDIT_SEVERITY.get(
                str(r.get("issue_severity") or "").upper(), Severity.MEDIUM)
            conf: ConfidenceLevel = _BANDIT_CONFIDENCE.get(
                str(r.get("issue_confidence") or "").upper(), ConfidenceLevel.MEDIUM)
            message: str = str(r.get("issue_text") or "").strip()
            more_info: str = str(r.get("more_info") or "")
            snippet: str = _snippet_of(str(r.get("code") or "").strip(), 500)
            loc = Location(file_path=file_path, start_line=line, end_line=line,
                           snippet=snippet)
            meta: dict[str, Any] = {
                "bandit": {"test_id": test_id, "test_name": test_name,
                           "issue_confidence": str(r.get("issue_confidence") or ""),
                           "cwe_link": cwe_link, "more_info": more_info},
                "rule_url": more_info or cwe_link,
            }
            if test_id in _BANDIT_WEAKNESS_TESTS:
                meta["finding_kind"] = "weakness"
            findings.append(Finding(
                id=make_id(ToolName.BANDIT, file_path, rule_id, line),
                tool=ToolName.BANDIT,
                rule_id=rule_id,
                rule_name=test_name,
                rule_url=more_info or cwe_link,
                severity=sev,
                message=message,
                cwe_ids=cwes,
                file_path=file_path,
                location=loc,
                confidence=conf,
                status=VulnerabilityStatus.NEW,
                raw=r,
                metadata=meta,
            ))
        except Exception:  # noqa: BLE001 - 单条坏数据不影响整批
            logger.warning("解析 Bandit 单条结果失败，已跳过", exc_info=True)
    return findings


# ---------------------------------------------------------------------------
# 外部工具子进程通用执行
# ---------------------------------------------------------------------------

def run_subprocess(cmd: list[str], timeout: int, cwd: Optional[Path] = None,
                   env: Optional[dict[str, str]] = None) -> tuple[int, str, str]:
    """以子进程方式执行外部工具并返回 (returncode, stdout, stderr)。

    统一在此封装 subprocess，所有模块1 引擎调用都走这里，便于集中：
    - 编码处理（Windows 下外部工具可能输出 GBK/UTF-8，宽容解码）
    - 超时转异常
    - 子进程非零退出不在此抛错（返回 returncode 由调用方判读并打日志）

    :param cmd: argv 命令。
    :param timeout: 超时秒数。
    :param cwd: 工作目录（可选）。
    :param env: 需要注入的额外环境变量（合并进 os.environ 后传给子进程）。
    :return: (returncode, stdout, stderr)。
    :raises RuntimeError: 启动失败 / 超时。
    """
    import subprocess
    proc_env: Optional[dict] = None
    if env:
        proc_env = dict(os.environ)
        proc_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=proc_env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"外部工具执行超时（>{timeout}s）: {' '.join(cmd[:3])}…") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"外部工具启动失败: {exc}") from exc

    # 宽容解码：优先 UTF-8，失败降级本地编码
    def _decode(data: bytes) -> str:
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, AttributeError):
                continue
        return data.decode("utf-8", errors="replace")

    return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)
