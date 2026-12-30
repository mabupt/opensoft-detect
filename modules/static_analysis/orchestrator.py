"""静态工具调度与聚合（orchestrator）。

顺序调度各 AnalyzerBase（Semgrep / CodeQL / DepChecker），实现：
1. **可用性预检**：工具未安装的引擎直接跳过并记入 engine_results；
2. **失败隔离**：单个引擎异常被捕获记录，不影响其它引擎（降级运行）；
3. **合并去重**：跨引擎/跨批次结果合并。先按精确键去重，再把同一"漏洞位"的
   跨引擎命中（同文件同类且行距≤3、或同一行）**合并为一条**，其余引擎的证据保留在
   ``metadata.corroboration``（不再像 1.x 那样直接丢弃）；依赖漏洞只做精确去重；
4. **统一落盘**：把结果与 engine_results 一起写入 ``output/findings.json``。

findings.json 顶层结构：::

    {
      "version": "1.0",
      "generated_at": "...",
      "manifest": "<file_manifest.json 路径>",
      "engine_results": [{"engine": "semgrep", "status": "ok", "findings": 3}, ...],
      "total_findings": 5,
      "findings": [ Finding.to_dict(), ... ]
    }
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from config import Config
from models import ConfidenceLevel, Finding, Severity, ToolName
from modules.static_analysis.base import AnalyzerBase
from modules.static_analysis.normalize import canonical_cwe, normalize_category

logger = logging.getLogger("opensoft_detect.static_analysis")


#: 跨工具折叠时的工具优先级（值越小越优先保留）
_TOOL_PRIORITY: dict[str, int] = {
    "codeql": 0,
    "semgrep": 1,
    "bandit": 2,
    "pip_audit": 3,
    "dynamic": 4,
    "llm": 5,
}
#: 严重程度排序（值越大越严重，用于排序与折叠）
_SEV_ORDER: dict[str, int] = {
    Severity.CRITICAL.value: 5, Severity.HIGH.value: 4, Severity.MEDIUM.value: 3,
    Severity.LOW.value: 2, Severity.INFO.value: 1,
}
#: 置信度排序（值越大越可信，用于同组选主条）
_CONF_ORDER: dict[str, int] = {
    ConfidenceLevel.HIGH.value: 3, ConfidenceLevel.MEDIUM.value: 2,
    ConfidenceLevel.LOW.value: 1,
}


class StaticOrchestrator:
    """调度全部静态分析器并聚合结果。"""

    def __init__(self, config: Config,
                 analyzers: Optional[list[AnalyzerBase]] = None) -> None:
        """构造调度器。

        未显式传入 analyzers 时，运行时按 is_available() 预检决定启用哪些引擎。

        :param config: 全局配置。
        :param analyzers: 自定义分析器列表（测试可注入 mock）。
        """
        self.config: Config = config
        self.analyzers: list[AnalyzerBase] = list(analyzers or [])
        self.engine_results: list[dict[str, Any]] = []
        self.last_manifest_path: Optional[Path] = None

    def register(self, analyzer: AnalyzerBase) -> None:
        """注册单个分析器。

        :param analyzer: 分析器实例。
        """
        self.analyzers.append(analyzer)

    def _default_analyzers(self) -> list[AnalyzerBase]:
        """构造默认引擎（懒导入避免循环依赖）。

        :return: 分析器实例列表。
        """
        from modules.static_analysis.bandit_runner import BanditRunner
        from modules.static_analysis.codeql_runner import CodeQLRunner
        from modules.static_analysis.dep_checker import DepChecker
        from modules.static_analysis.semgrep_runner import SemgrepRunner

        return [
            SemgrepRunner(self.config.tools),
            BanditRunner(self.config.tools),
            CodeQLRunner(self.config.tools),
            DepChecker(self.config.tools),
        ]

    def analyze_all(self, manifest_path: Path) -> list[Finding]:
        """运行全部启用引擎并合并结果。

        引擎失败/不可用时只记录，不中断整体。

        :param manifest_path: file_manifest.json 路径。
        :return: 合并后的全部 Finding（未排序去重，交给调用方）。
        """
        self.last_manifest_path = manifest_path
        engines: list[AnalyzerBase] = self.analyzers or self._default_analyzers()
        all_findings: list[Finding] = []
        self.engine_results = []

        for engine in engines:
            record: dict[str, Any] = {"engine": engine.tool.value, "status": "ok",
                                      "reason": "", "findings": 0}
            if not engine.is_available():
                record["status"] = "skipped"
                record["reason"] = "工具未安装或规则/可执行文件缺失"
                self.engine_results.append(record)
                continue
            try:
                batch = engine.run(manifest_path)
                batch = engine.post_process(batch)
                all_findings.extend(batch)
                record["findings"] = len(batch)
                # 引擎内部做了降级（子步骤失败但未完全崩溃）时如实反映状态
                if engine.last_error:
                    record["status"] = "partial" if len(batch) else "error"
                    record["reason"] = engine.last_error
                    logger.warning("引擎 %s 运行中有失败（%s），已降级产出 %d 条。",
                                   engine.tool.value, engine.last_error, len(batch))
                else:
                    logger.info("引擎 %s 完成，产出 %d 条。", engine.tool.value, len(batch))
            except Exception as exc:  # noqa: BLE001 - 失败隔离，不中断其它引擎
                record["status"] = "error"
                record["reason"] = f"{type(exc).__name__}: {exc}"
                logger.error("引擎 %s 执行异常（已降级跳过）：%s", engine.tool.value, exc,
                             exc_info=True)
            finally:
                engine.last_error = None   # 复位，避免污染下次运行
            self.engine_results.append(record)
        return all_findings

    def save_findings(self, findings: list[Finding], out_path: Path) -> str:
        """把去重排序后的结果与 engine_results 一起落盘。

        :param findings: 待写出的 Finding。
        :param out_path: 输出文件路径。
        :return: 写入完成的绝对路径字符串。
        """
        out_path = out_path.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "version": "1.0",
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "manifest": str(self.last_manifest_path) if self.last_manifest_path else "",
            "engine_results": self.engine_results,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        out_path.write_text(
            __import__("json").dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        logger.info("统一 findings 已写入：%s（共 %d 条）", out_path, len(findings))
        return str(out_path)


# ---------------------------------------------------------------------------
# 去重 / 排序
# ---------------------------------------------------------------------------

def _uf_find(parent: dict[int, int], x: int) -> int:
    """并查集查找（路径压缩）。"""
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x


def _uf_union(parent: dict[int, int], a: int, b: int) -> None:
    """并查集合并。"""
    ra, rb = _uf_find(parent, a), _uf_find(parent, b)
    if ra != rb:
        parent[rb] = ra


def _primary_sort_key(f: Finding) -> tuple:
    """同组选主条排序键：严重度 > security_severity > 工具优先级 > 置信度 > 行号。"""
    meta = f.metadata if isinstance(f.metadata, dict) else {}
    try:
        sec = float(meta.get("security_severity") or 0)
    except (TypeError, ValueError):
        sec = 0.0
    line = f.location.start_line if f.location else 0
    col = f.location.start_col if f.location else 0
    return (-_SEV_ORDER.get(f.severity.value, 0), -sec,
            _TOOL_PRIORITY.get(f.tool.value, 9),
            -_CONF_ORDER.get(f.confidence.value, 0), line, col, f.rule_id)


def _merge_group(primary: Finding, members: list[Finding]) -> None:
    """把同组其它引擎的证据并入主条（不丢证据，只是合并）。

    :param primary: 组内主条（已按 :func:`_primary_sort_key` 选出）。
    :param members: 组内全部 Finding（含主条）。
    """
    meta = primary.metadata if isinstance(primary.metadata, dict) else {}
    corroboration: list[dict[str, Any]] = []
    tools: list[str] = []
    for m in members:
        mm = m.metadata if isinstance(m.metadata, dict) else {}
        corroboration.append({
            "tool": m.tool.value, "rule_id": m.rule_id,
            "severity": m.severity.value,
            "line": m.location.start_line if m.location else 0,
            "category": m.category,
            "precision": mm.get("precision") or "",
            "security_severity": mm.get("security_severity"),
            "fingerprint": mm.get("fingerprint") or "",
        })
        if m.tool.value not in tools:
            tools.append(m.tool.value)
    meta["corroboration"] = corroboration
    meta["corroborated_by"] = tools
    meta["multi_engine"] = len(tools) > 1
    primary.metadata = meta

    # CWE 并集（按规范化编号去重）
    seen: set[str] = {canonical_cwe(c) for c in primary.cwe_ids}
    for m in members:
        for c in m.cwe_ids:
            canon = canonical_cwe(c)
            if canon not in seen:
                seen.add(canon)
                primary.cwe_ids.append(c)

    # 污点路径：主条没有则取成员中最长的（CodeQL 的 codeFlows 通常更细）
    if not primary.taint_flow:
        best = max((m for m in members if m.taint_flow),
                   key=lambda m: len(m.taint_flow), default=None)
        if best is not None:
            primary.taint_flow = list(best.taint_flow)

    # 类别：主条缺失时从成员补
    if not primary.category:
        primary.category = next((m.category for m in members if m.category), "")


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """去重并按"同一漏洞位"合并跨引擎命中（2.0 互补去重）。

    步骤：
    1. 精确键去重（``tool|file|rule|line``）；
    2. 所有 Finding 归一化漏洞类别（``Finding.category``，见 ``normalize`` 模块）；
    3. 代码类引擎（CodeQL/Semgrep）按"同一漏洞位"并组：
       - 同文件 + 同类别 + 行距 ≤ 3（跨引擎同类命中，如 ``py/command-line-injection``
         与 ``python.taint.request-to-dangerous``）；
       - 同文件 + 同一行（旧版"同位置"语义的保留，列号不再要求一致）；
       组内选主条（严重度 → security_severity → 工具优先级 → 置信度），其余成员证据
       写入主条 ``metadata.corroboration`` / ``corroborated_by`` / ``multi_engine``；
    4. 依赖漏洞（pip-audit）只做精确去重，绝不按位置折叠。

    :param findings: 原始 Finding 列表。
    :return: 去重/合并后的列表。
    """
    # 1) 精确去重
    by_key: dict[str, Finding] = {}
    for f in findings:
        key = f.dedupe_key()
        if key not in by_key:
            by_key[key] = f
    unique: list[Finding] = list(by_key.values())

    # 2) 类别归一化（所有引擎通用；pip_audit 一般为空）
    for f in unique:
        if not f.category:
            f.category = normalize_category(f.rule_id, f.cwe_ids)

    # 3) 代码类引擎按漏洞位并组；其余（依赖/无位置）原样保留
    code_idx: list[int] = [i for i, f in enumerate(unique)
                           if f.tool in (ToolName.CODEQL, ToolName.SEMGREP, ToolName.BANDIT)
                           and f.location is not None]
    code_set: set[int] = set(code_idx)
    others: list[Finding] = [f for i, f in enumerate(unique) if i not in code_set]

    parent: dict[int, int] = {i: i for i in code_idx}
    by_pos: dict[tuple, list[int]] = {}
    by_line: dict[tuple, list[int]] = {}
    by_cat: dict[tuple, list[int]] = {}
    for i in code_idx:
        f = unique[i]
        loc = f.location
        by_pos.setdefault((f.file_path, loc.start_line, loc.start_col), []).append(i)  # type: ignore[union-attr]
        by_line.setdefault((f.file_path, loc.start_line), []).append(i)               # type: ignore[union-attr]
        if f.category:
            by_cat.setdefault((f.file_path, f.category), []).append(i)
    for group in list(by_pos.values()) + list(by_line.values()):
        for j in group[1:]:
            _uf_union(parent, group[0], j)
    for group in by_cat.values():
        ordered = sorted(group, key=lambda i: unique[i].location.start_line)  # type: ignore[union-attr]
        for a, b in zip(ordered, ordered[1:]):
            if (unique[b].location.start_line - unique[a].location.start_line) <= 3:  # type: ignore[union-attr]
                _uf_union(parent, a, b)

    groups: dict[int, list[int]] = {}
    for i in code_idx:
        groups.setdefault(_uf_find(parent, i), []).append(i)

    merged: list[Finding] = list(others)
    multi_engine_count: int = 0
    for group in groups.values():
        if len(group) == 1:
            merged.append(unique[group[0]])
            continue
        members: list[Finding] = sorted((unique[i] for i in group), key=_primary_sort_key)
        primary: Finding = members[0]
        _merge_group(primary, members)
        if primary.metadata.get("multi_engine"):
            multi_engine_count += 1
        merged.append(primary)

    logger.info("去重合并：%d -> %d 条（多引擎印证 %d 条）",
                len(findings), len(merged), multi_engine_count)
    return merged


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """稳定排序：严重程度降序，其次文件路径字典序。

    :param findings: Finding 列表。
    :return: 排序后的新列表。
    """
    return sorted(
        findings,
        key=lambda f: (-_SEV_ORDER.get(f.severity.value, 0), f.file_path),
    )
