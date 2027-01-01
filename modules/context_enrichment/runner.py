"""模块2 编排入口（runner）。

对模块1 产出的每个 Finding 做上下文富化，产出 ``output/enriched_findings.json``。

富化内容（可单条降级，不互相拖累）：
1. **代码切片**：按工具粒度提取函数体上下文（写入 metadata.code_context）；
2. **路由信息**：提取命中文件暴露的路由（Flask/FastAPI/Django），判断外部可达性
   （写入 finding.related_routes 与 metadata.route_summary）；
3. **CWE 描述**：启动时从 Qdrant 预载 CWE 描述映射，逐条补充
   （写入 metadata.cwe_descriptions）；
4. **向量知识支撑**：把切片向量化后在 security_knowledge 检索相似 CWE/ATT&CK/KEV
   条目（写入 metadata.vector_hits）。

Qdrant 不可达时步骤 3/4 整体降级（打一次 warning），切片与路由仍正常产出。
"""

from __future__ import annotations

import logging
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from config import Config
from models import Finding, RouteInfo, ToolName
from modules.context_enrichment.ast_extractor import RouteExtractor
from modules.context_enrichment.slicer import build_context_for_finding
from modules.context_enrichment.vector_store import QdrantVectorStore

logger = logging.getLogger("opensoft_detect.context_enrichment")

#: 依赖使用点扫描时的 import 行匹配（from X import / import X）
_IMPORT_FROM_RE = re.compile(r"^\s*from\s+(?P<mod>[\w\.]+)\s+import\b")
_IMPORT_RE = re.compile(r"^\s*import\s+(?P<mods>[\w\.\s,]+)")


#: 向量检索优先级：可动态验证/高危类别优先，日志/敏感信息类等审计告警靠后
_RAG_PRIORITY_CATS: dict[str, int] = {
    "cmd_injection": 0, "sql_injection": 0, "code_injection": 0,
    "deserialization": 0, "ssrf": 0, "path_traversal": 0,
    "ssti": 0, "xxe": 0, "xss": 0, "open_redirect": 0,
    "weak_hash": 1,
    "log_injection": 3, "sensitive_data_exposure": 3, "debug_exposure": 3,
}


def _rag_priority(f: Finding) -> tuple[int, int, int]:
    """大工程向量检索排序键（越小越优先）。"""
    cat = str(f.category or "")
    sev = str(getattr(f.severity, "value", f.severity) or "").lower()
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(sev, 4)
    weak = 2 if str(f.metadata.get("finding_kind") or "") == "weakness" else 0
    return (_RAG_PRIORITY_CATS.get(cat, 2), weak, sev_rank)


def run(findings_path: Path, manifest_path: Path, config: Config) -> Path:
    """执行模块2上下文富化。

    :param findings_path: 模块1 产出的 findings.json 路径。
    :param manifest_path: 模块0 清单路径（当前阶段仅用于解析目标根，可空传）。
    :param config: 全局配置。
    :return: enriched_findings.json 绝对路径。
    """
    findings: list[Finding] = _load_findings(findings_path)
    logger.info("载入 %d 条 Finding 开始富化。", len(findings))

    # ---- 准备 Qdrant（失败则整体降级，不影响切片/路由）----
    store: Optional[QdrantVectorStore] = None
    cwe_map: dict[str, str] = {}
    try:
        store = QdrantVectorStore(config.qdrant)
        store.ensure_collection(config.qdrant.collection_name, sparse=True)
        cwe_map = store.get_cwe_map()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Qdrant 不可用，本阶段跳过向量检索与 CWE 描述：%s", exc)

    # 路由提取器按文件缓存，避免重复解析
    route_extractor = RouteExtractor()
    route_cache: dict[str, list[RouteInfo]] = {}

    # 向量检索预算：大工程（数百条告警）逐条嵌入+检索会拖到十几分钟；按类别/严重度
    # 优先保留高价值 Finding 的检索，其余仍做 AST 切片/路由/同文件等廉价富化。
    try:
        rag_max: int = int(os.environ.get("OPENSOFT_ENRICH_RAG_MAX") or 120)
    except ValueError:
        rag_max = 120
    rag_ids: Optional[set[int]] = None
    if rag_max > 0 and len(findings) > rag_max:
        rag_ids = {id(f) for f in sorted(findings, key=_rag_priority)[:rag_max]}
        logger.info("向量检索预算：%d 条 Finding 中优先检索 %d 条（OPENSOFT_ENRICH_RAG_MAX）",
                    len(findings), rag_max)

    enriched: list[Finding] = []
    vector_ok: bool = store is not None   # 向量检索可用性（嵌入失败后整体降级，不再逐条报错）
    roots: list[Path] = [config.target] if config.target else []

    # 2.0：同文件告警索引（让每条 Finding 知道自己同文件还有哪些告警）
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file_path, []).append(f)
    # 2.0：依赖 import 索引（仅当存在 pip_audit Finding 时构建；一次性扫目标工程）
    import_index: Optional[dict[str, list[dict[str, Any]]]] = None
    if any(f.tool == ToolName.PIP_AUDIT for f in findings):
        try:
            import_index = _build_import_index(Path(config.target))
        except Exception as exc:  # noqa: BLE001
            logger.warning("依赖使用点索引构建失败（跳过）：%s", exc)
            import_index = None

    for finding in findings:
        finding.metadata.setdefault("enrichment", {})
        _enrich_code_context(finding, search_roots=roots)
        _enrich_routes(finding, route_extractor, route_cache)
        _enrich_taint_summary(finding)
        _enrich_guards(finding)
        _enrich_same_file(finding, by_file)
        if import_index is not None and finding.tool == ToolName.PIP_AUDIT:
            _enrich_dependency_usage(finding, import_index)
        if store is not None:
            _enrich_cwe(finding, cwe_map)
            # 依赖漏洞（pip_audit）在模块3 走事实性直判、不送 LLM，无需向量检索：
            # pygoat 上 387 条依赖 × 嵌入+检索曾占模块2 绝大部分耗时（~24s）。
            if vector_ok and finding.tool != ToolName.PIP_AUDIT:
                if rag_ids is not None and id(finding) not in rag_ids:
                    finding.metadata["enrichment"]["rag_skipped"] = "budget"
                else:
                    try:
                        _enrich_vector_hits(finding, store, config)
                    except Exception as exc:  # noqa: BLE001
                        vector_ok = False
                        logger.warning("向量检索整体降级（后续 Finding 跳过）：%s", exc)
                    if store._embed_failed:
                        vector_ok = False
        enriched.append(finding)

    out_path: Path = config.paths.default_enriched_path
    payload: dict[str, Any] = {
        "version": "1.1",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "source": str(findings_path),
        "total": len(enriched),
        "findings": [f.to_dict() for f in enriched],
    }
    out_path.write_text(
        __import__("json").dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("富化完成并写入：%s（%d 条）", out_path, len(enriched))
    return out_path


# ---------------------------------------------------------------------------
# 单条富化步骤
# ---------------------------------------------------------------------------

def _enrich_code_context(finding: Finding,
                         search_roots: Optional[list[Path]] = None) -> None:
    """代码切片：按工具粒度提取函数体上下文（含跨文件守卫/被调函数）。"""
    ctx = build_context_for_finding(finding, search_roots=search_roots)
    finding.metadata["code_context"] = ctx.to_dict()
    if ctx.steps == 0 and finding.location:
        logger.debug("Finding %s 未能切片（命中不在函数内或文件缺失）", finding.id)


def _enrich_routes(finding: Finding,
                   route_extractor: RouteExtractor,
                   cache: dict[str, list[RouteInfo]]) -> None:
    """路由信息：提取命中文件暴露的路由并写入 related_routes / route_summary。"""
    if not finding.file_path:
        return
    path = Path(finding.file_path)
    if path not in cache:
        try:
            cache[path] = route_extractor.extract_from_file(path) if path.is_file() else []
        except Exception as exc:  # noqa: BLE001
            logger.warning("路由提取失败 %s：%s", path, exc)
            cache[path] = []
    routes: list[RouteInfo] = cache[path]
    finding.related_routes = routes
    try:
        summary_max: int = int(os.environ.get("OPENSOFT_ROUTE_SUMMARY_MAX") or 30)
    except ValueError:
        summary_max = 30
    summary = [f"{'|'.join(r.http_methods)} {r.path} -> {r.handler_function}"
               for r in routes]
    if summary_max > 0 and len(summary) > summary_max:
        summary = summary[:summary_max]
    finding.metadata["route_summary"] = summary
    finding.metadata["route_total"] = len(routes)


def _enrich_taint_summary(finding: Finding) -> None:
    """把引擎给出的污点路径渲染为可读文本（写入 ``metadata.taint_summary``）。

    CodeQL ``codeFlows`` / Semgrep ``dataflow_trace`` 在解析层写入
    ``Finding.taint_flow``；这里转成
    ``[source] a.py:12 (request.args.get) → [propagator] b.py:8 → [sink] c.py:40``。
    无路径时保留一行 sink 位置，让 LLM 明确知道"引擎没有给出路径证据"。

    :param finding: 已富化的 Finding。
    """
    if finding.tool not in (ToolName.CODEQL, ToolName.SEMGREP):
        return
    steps = finding.taint_flow or []
    if steps:
        parts: list[str] = []
        for s in steps[:8]:
            loc = s.location
            name = Path(loc.file_path).name if loc and loc.file_path else "?"
            line = loc.start_line if loc else 0
            snip = " ".join((getattr(loc, "snippet", "") or "").split())[:120]
            desc = " ".join((s.description or s.variable or "").split())[:80]
            txt = f"[{s.node_type}] {name}:{line}"
            if snip:
                txt += f" `{snip}`"
            if desc:
                txt += f" ({desc})"
            parts.append(txt)
        text = " → ".join(parts)
        if len(steps) > 8:
            text += f" …(共 {len(steps)} 步)"
        finding.metadata["taint_summary"] = text
        return
    if finding.location:
        name = Path(finding.file_path).name if finding.file_path else "?"
        finding.metadata["taint_summary"] = (
            f"(引擎未给出污点路径) sink {name}:{finding.location.start_line}")


def _enrich_guards(finding: Finding) -> None:
    """把切片中命中的守卫/消毒函数名写入 ``metadata.guards``（供 prompt 显式展示）。"""
    ctx_text: str = (finding.metadata.get("code_context") or {}).get("text") or ""
    if not ctx_text:
        return
    try:
        from modules.llm_analysis.fp_judge import detect_guard_in_context
        guards = detect_guard_in_context(ctx_text)
    except Exception:  # noqa: BLE001 - 守卫识别失败不影响富化
        return
    if guards:
        finding.metadata["guards"] = guards


def _enrich_same_file(finding: Finding, by_file: dict[str, list[Finding]]) -> None:
    """记录同文件其它告警（让 LLM 知道这不是孤立一条，避免重复切片/误判上下文）。"""
    peers = [p for p in by_file.get(finding.file_path, []) if p.id != finding.id]
    if not peers:
        return
    finding.metadata["same_file_findings"] = [
        {"tool": p.tool.value, "rule_id": p.rule_id,
         "line": p.location.start_line if p.location else 0,
         "category": p.category}
        for p in peers[:10]
    ]
    if len(peers) > 10:
        finding.metadata["same_file_total"] = len(peers)


def _build_import_index(root: Path, limit_files: int = 2000) -> dict[str, list[dict[str, Any]]]:
    """扫描目标工程，建立"顶层模块名 -> [{file, line}]"的 import 索引。

    :param root: 被测工程根目录。
    :param limit_files: 最多扫描的 .py 文件数（防止大工程拖慢准备阶段）。
    :return: 索引字典（每个模块最多保留 50 条使用点）。
    """
    index: dict[str, list[dict[str, Any]]] = {}
    if not root or not Path(root).is_dir():
        return index
    skip = {"venv", ".venv", "node_modules", "__pycache__", ".git", "site-packages"}
    scanned = 0
    try:
        files = list(Path(root).rglob("*.py"))
    except OSError:
        return index
    for p in files:
        if any(seg in skip for seg in p.parts):
            continue
        scanned += 1
        if scanned > limit_files:
            break
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            mods: list[str] = []
            m_from = _IMPORT_FROM_RE.match(line)
            if m_from:
                mods.append(m_from.group("mod").split(".")[0])
            else:
                m_imp = _IMPORT_RE.match(line)
                if m_imp:
                    for part in m_imp.group("mods").split(","):
                        mod = part.strip().split(" ")[0].split(".")[0]
                        if mod:
                            mods.append(mod)
            for mod in mods:
                if mod and len(index.get(mod, [])) < 50:
                    index.setdefault(mod, []).append({"file": str(p), "line": i})
    return index


def _enrich_dependency_usage(finding: Finding,
                             index: dict[str, list[dict[str, Any]]]) -> None:
    """pip-audit 依赖漏洞：定位该依赖在项目中的实际使用点（可达性线索）。"""
    name = str(finding.metadata.get("package") or "")
    if not name:
        return
    low = name.lower()
    keys = {low, low.replace("-", "_"), low.replace("-", "_").replace(".", "_")}
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for k in keys:
        for h in index.get(k, []):
            key = (h["file"], h["line"])
            if key not in seen:
                seen.add(key)
                hits.append(h)
    finding.metadata["usage_sites"] = hits[:10]
    finding.metadata["usage_site_total"] = len(hits)


def _enrich_cwe(finding: Finding, cwe_map: dict[str, str]) -> None:
    """把命中 CWE 的描述文本补进 metadata（供 LLM prompt 使用）。"""
    descs: dict[str, str] = {}
    for cid in finding.cwe_ids:
        if cid in cwe_map:
            descs[cid] = cwe_map[cid]
    if descs:
        finding.metadata["cwe_descriptions"] = descs


def _enrich_vector_hits(finding: Finding, store: QdrantVectorStore, config: Config) -> None:
    """把切片/描述向量化后在知识库检索相似条目写入 metadata.vector_hits。"""
    code_text: str = (finding.metadata.get("code_context") or {}).get("text") or ""
    query: str = code_text[:800] or finding.message
    if not query.strip():
        finding.metadata["vector_hits"] = []
        return
    try:
        hits = store.search_text(query, top_k=config.qdrant.top_k)
        # 精简 payload，避免冗余塞爆 JSON
        slim = [{"score": round(h["score"], 4),
                 "source": h["payload"].get("source"),
                 "id": (h["payload"].get("source_id")
                        or h["payload"].get("cwe_id")
                        or h["payload"].get("attack_id")
                        or h["payload"].get("cve_id")),
                 "name": (h["payload"].get("name") or "")[:120]}
                for h in hits]
        finding.metadata["vector_hits"] = slim
    except Exception as exc:  # noqa: BLE001 - 单项检索失败降级为空
        logger.debug("Finding %s 向量检索失败：%s", finding.id, exc)
        finding.metadata["vector_hits"] = []
        finding.metadata.setdefault("qdrant_error", str(exc))


# ---------------------------------------------------------------------------
# 读取辅助
# ---------------------------------------------------------------------------

def _load_findings(path: Path) -> list[Finding]:
    """宽容读取任一阶段的发现文件（支持我们的 wrapper 结构或裸列表）。

    :param path: JSON 文件路径。
    :return: Finding 列表。
    """
    import json
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("findings") if isinstance(raw, dict) else raw
    items = items or []
    return [Finding.from_dict(x) for x in items if isinstance(x, dict)]
