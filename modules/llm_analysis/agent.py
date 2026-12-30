"""Investigator Agent（2.0 第二阶段）—— 按需探索 + 记忆 + CodeQL 当线索。

借鉴 RepoAudit（ICML 2025）的按需探索/记忆思想：
- 不再把仓库硬塞进 prompt，而是让模型通过**工具**（读文件、搜符号、查调用关系、看路由、
  取 CodeQL 污点路径）自己决定下一步看哪里；
- 每个工具结果可被 :class:`memory.AgentMemory` 缓存复用；
- **CodeQL/Semgrep 的告警只是线索**，最终判定必须由 agent 读代码/追调用关系来核实。

协议（供应商无关的文本 JSON，兼容任意 chat 模型）::

    调用工具：{"action":"tool","tool":"read_file","args":{"path":"a.py","start":1,"end":60}}
    给结论：  {"action":"final","verdict":"true_positive|false_positive|uncertain",
              "confidence":"high|medium|low","reason":"...","cwe_ids":["CWE-78"],
              "evidence":["..."],"codeql_verified":"confirmed|refuted|partial"}
"""

from __future__ import annotations

import ast
import hashlib
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Optional

from models import Finding
from modules.llm_analysis.memory import AgentMemory

logger = logging.getLogger("opensoft_detect.llm_analysis.agent")

AGENT_PROMPT_VERSION: str = "agent.1"
VERIFY_PROMPT_VERSION: str = "verify.1"

#: 工具返回给模型的观测文本上限（字符）
TOOL_OBS_MAX_CHARS: int = 1500


def _truncate(text: str, n: int = TOOL_OBS_MAX_CHARS) -> str:
    return text if len(text) <= n else text[:n] + f"\n…(truncated, total {len(text)} chars)"


def _enclosing_function(root: Path, finding: Finding) -> Optional[tuple[str, str]]:
    """定位 Finding 所在函数，返回 (源码哈希键, 简报)；找不到返回 None。"""
    fp = Path(str(finding.file_path or ""))
    if not fp.is_absolute():
        fp = root / fp
    try:
        src = fp.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src)
    except (OSError, SyntaxError):
        return None
    line = finding.location.start_line if finding.location else 1
    best: Optional[ast.AST] = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", None) or node.lineno
            if node.lineno <= line <= end and (best is None or node.lineno >= best.lineno):
                best = node
    if best is None:
        return None
    end = getattr(best, "end_lineno", None) or best.lineno
    seg = "\n".join(src.splitlines()[best.lineno - 1: end])
    key = hashlib.sha1(seg.encode("utf-8", errors="ignore")).hexdigest()[:20]
    return key, f"{best.name}（{fp.name}:{best.lineno}-{end}）"


def _remember_function_summary(memory: Optional[AgentMemory],
                               fn: Optional[tuple[str, str]],
                               res: dict[str, Any]) -> None:
    """agent final 时顺带把所在函数的研判摘要写入 functions 记忆。"""
    if memory is None or fn is None:
        return
    try:
        evidence = "; ".join(str(e) for e in (res.get("evidence") or [])[:3])
        summary = (f"{fn[1]} | verdict={res.get('verdict')} confidence={res.get('confidence')}"
                   f" | {str(res.get('reason') or '')[:300]}"
                   + (f" | evidence: {evidence[:300]}" if evidence else ""))
        memory.put_function_summary(fn[0], summary[:800])
    except Exception:  # noqa: BLE001
        pass


class InvestigationTools:
    """只读调查工具集（全部限制在 target 根内）。"""

    TOOL_NAMES: tuple[str, ...] = (
        "read_file", "search_symbol", "find_callers", "find_callees",
        "get_routes", "get_taint_path", "get_related_locations",
        "grep_regex", "get_call_chain",
    )

    def __init__(self, finding: Finding, root: Path) -> None:
        self.finding: Finding = finding
        self.root: Path = Path(root).resolve()
        self._py_files: Optional[list[Path]] = None
        self._cg: Optional[dict[str, set[str]]] = None

    # ---- 文件遍历（缓存） ----
    def py_files(self, limit: int = 800) -> list[Path]:
        if self._py_files is None:
            out: list[Path] = []
            try:
                for p in self.root.rglob("*.py"):
                    parts = set(p.parts)
                    if parts & {"venv", ".venv", "node_modules", "__pycache__", ".git",
                                "site-packages", "codeql", "rag_env", "output"}:
                        continue
                    out.append(p)
                    if len(out) >= limit:
                        break
            except OSError:
                pass
            self._py_files = out
        return self._py_files

    # ---- 工具实现 ----
    def t_read_file(self, path: Any = "", start: Any = None, end: Any = None) -> str:
        """读文件片段（行号 + 文本）。"""
        raw = str(path or "")
        if not raw:
            return "read_file 需要 path 参数"
        p = Path(raw)
        if not p.is_absolute():
            p = self.root / p
        try:
            p = p.resolve()
            p.relative_to(self.root)
        except Exception:  # noqa: BLE001
            return f"拒绝：路径不在目标工程内（{raw}）"
        if not p.is_file():
            return f"文件不存在：{p}"
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            return f"读取失败：{exc}"
        try:
            s = max(1, int(start) if start is not None else 1)
            e = int(end) if end is not None else s + 80
        except (TypeError, ValueError):
            s, e = 1, 80
        e = min(len(lines), e, s + 120)
        if s > len(lines):
            return f"行号越界（文件共 {len(lines)} 行）"
        return _truncate("\n".join(f"{i}: {lines[i - 1]}" for i in range(s, e + 1)))

    def t_search_symbol(self, name: Any = "", **_kw: Any) -> str:
        """搜符号：优先 def/class 定义，其次出现位置。"""
        sym = str(name or "").strip()
        if not sym or len(sym) > 100:
            return "search_symbol 需要合法 name"
        esc = re.escape(sym)
        def_re = re.compile(rf"^\s*(def|class)\s+{esc}\b")
        defs: list[str] = []
        uses: list[str] = []
        for p in self.py_files():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(p.relative_to(self.root)).replace("\\", "/")
            for i, ln in enumerate(text.splitlines(), 1):
                if sym not in ln:
                    continue
                row = f"{rel}:{i}: {ln.strip()[:140]}"
                (defs if def_re.match(ln) else uses).append(row)
                if len(defs) >= 15 and len(uses) >= 30:
                    break
        rows = (defs[:15] + (["-- occurrences --"] + uses[:20] if uses else []))
        return _truncate("\n".join(rows) or f"未找到符号 {sym}")

    def t_find_callers(self, func: Any = "", **_kw: Any) -> str:
        """找调用某函数的代码位置。"""
        name = str(func or "").strip()
        if not name:
            return "find_callers 需要 func 参数"
        call_re = re.compile(rf"\b{re.escape(name)}\s*\(")
        def_re = re.compile(rf"^\s*def\s+{re.escape(name)}\b")
        hits: list[str] = []
        for p in self.py_files():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(p.relative_to(self.root)).replace("\\", "/")
            for i, ln in enumerate(text.splitlines(), 1):
                if call_re.search(ln) and not def_re.match(ln):
                    hits.append(f"{rel}:{i}: {ln.strip()[:140]}")
                    if len(hits) >= 20:
                        break
            if len(hits) >= 20:
                break
        return _truncate("\n".join(hits) or f"未找到 {name} 的调用者（可能经框架路由/动态调用）")

    def t_find_callees(self, func: Any = "", **_kw: Any) -> str:
        """找某函数体内调用的其它函数（AST 近似）。"""
        name = str(func or "").strip()
        if not name:
            return "find_callees 需要 func 参数"
        for p in self.py_files():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if f"def {name}" not in text:
                continue
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                    called: list[str] = []
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            if isinstance(sub.func, ast.Name):
                                called.append(sub.func.id)
                            elif isinstance(sub.func, ast.Attribute):
                                called.append(sub.func.attr)
                    uniq = sorted(set(called))
                    return _truncate("callees: " + ", ".join(uniq[:60]) if uniq else "该函数体内无直接函数调用")
        return f"未找到函数定义 {name}"

    def t_get_routes(self, file: Any = "", **_kw: Any) -> str:
        """列文件的 HTTP 路由（Flask/FastAPI/Django）。"""
        path = Path(str(file)) if file else Path(self.finding.file_path or "")
        if not path.is_absolute():
            path = self.root / path
        if not path.is_file():
            return f"文件不存在：{path}"
        try:
            from modules.context_enrichment.ast_extractor import RouteExtractor
            routes = RouteExtractor().extract_from_file(path)
        except Exception as exc:  # noqa: BLE001
            return f"路由提取失败：{exc}"
        if not routes:
            return "(该文件未识别到路由)"
        return _truncate("\n".join(
            f"{'|'.join(r.http_methods)} {r.path} -> {r.handler_function} ({r.framework})"
            for r in routes[:25]))

    def t_get_taint_path(self, **_kw: Any) -> str:
        """返回 CodeQL codeFlows 污点路径（含源码行）。"""
        steps = self.finding.taint_flow or []
        if not steps:
            return "(CodeQL 未给出污点路径；请自行读代码确认数据流)"
        rows: list[str] = []
        for s in steps[:12]:
            loc = s.location
            snip = (getattr(loc, "snippet", "") or "").strip()
            rows.append(f"[{s.node_type}] {Path(loc.file_path).name}:{loc.start_line}"
                        + (f" `{snip[:120]}`" if snip else "")
                        + (f" ({s.description[:80]})" if s.description else ""))
        return _truncate("\n".join(rows))

    def t_get_related_locations(self, **_kw: Any) -> str:
        """返回 CodeQL relatedLocations。"""
        rel = self.finding.metadata.get("related_locations") or []
        if not rel:
            return "(无 relatedLocations)"
        rows = [f"- {Path(str(r.get('file') or '')).name}:{r.get('line')}"
                + (f" `{str(r.get('snippet') or '')[:100]}`" if r.get("snippet") else "")
                + (f" — {str(r.get('message') or '')[:80]}" if r.get("message") else "")
                for r in rel[:10]]
        return _truncate("\n".join(rows))

    def _call_graph(self) -> dict[str, set[str]]:
        """AST 近似调用图：被调函数名 -> 调用者函数名集合（惰性构建）。"""
        if self._cg is not None:
            return self._cg
        cg: dict[str, set[str]] = {}
        for p in self.py_files():
            try:
                tree = ast.parse(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:  # noqa: BLE001 - 语法错跳过
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            cname = None
                            if isinstance(sub.func, ast.Name):
                                cname = sub.func.id
                            elif isinstance(sub.func, ast.Attribute):
                                cname = sub.func.attr
                            if cname and cname != node.name:
                                cg.setdefault(cname, set()).add(node.name)
        self._cg = cg
        return cg

    def t_grep_regex(self, pattern: Any = "", max_hits: Any = 20, **_kw: Any) -> str:
        """正则搜索目标工程（最多 max_hits 条）。"""
        pat = str(pattern or "")
        if not pat:
            return "grep_regex 需要 pattern 参数"
        try:
            rx = re.compile(pat)
        except re.error as exc:
            return f"正则无效：{exc}"
        try:
            limit = max(1, min(int(max_hits), 60))
        except (TypeError, ValueError):
            limit = 20
        hits: list[str] = []
        for p in self.py_files():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(p.relative_to(self.root)).replace("\\", "/")
            for i, ln in enumerate(text.splitlines(), 1):
                if rx.search(ln):
                    hits.append(f"{rel}:{i}: {ln.strip()[:140]}")
                    if len(hits) >= limit:
                        break
            if len(hits) >= limit:
                break
        return _truncate("\n".join(hits) or f"无匹配：{pat}")

    def t_get_call_chain(self, func: Any = "", depth: Any = 2, **_kw: Any) -> str:
        """向上追踪调用链：func <- 调用者 <- …（最多 depth 层）。"""
        name = str(func or "").strip()
        if not name:
            return "get_call_chain 需要 func 参数"
        try:
            d = max(1, min(int(depth), 3))
        except (TypeError, ValueError):
            d = 2
        cg = self._call_graph()
        rows: list[str] = []
        frontier = [name]
        seen = {name}
        for level in range(1, d + 1):
            nxt: list[str] = []
            for fn in frontier:
                callers = sorted(cg.get(fn, ()))
                if not callers:
                    continue
                rows.append(f"[L{level}] {fn} <- {', '.join(callers)}")
                for c in callers:
                    if c not in seen:
                        seen.add(c)
                        nxt.append(c)
            if not nxt:
                break
            frontier = nxt
        return _truncate("\n".join(rows) or f"未找到 {name} 的上游调用链（AST 近似）")

    def run(self, tool: str, args: dict[str, Any]) -> str:
        """按名字执行工具（未知工具返回可用列表）。"""
        table = {
            "read_file": self.t_read_file,
            "search_symbol": self.t_search_symbol,
            "find_callers": self.t_find_callers,
            "find_callees": self.t_find_callees,
            "get_routes": self.t_get_routes,
            "get_taint_path": self.t_get_taint_path,
            "get_related_locations": self.t_get_related_locations,
            "grep_regex": self.t_grep_regex,
            "get_call_chain": self.t_get_call_chain,
        }
        fn = table.get(tool)
        if fn is None:
            return f"未知工具 {tool}；可用：{', '.join(self.TOOL_NAMES)}"
        try:
            return str(fn(**args)) if isinstance(args, dict) else str(fn())
        except Exception as exc:  # noqa: BLE001
            return f"工具执行异常：{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Prompt 构建
# ---------------------------------------------------------------------------

def _evidence_text(finding: Finding) -> str:
    """构建证据摘要（agent 初始 prompt 与 verifier 共用）。"""
    meta = finding.metadata or {}
    loc = finding.location
    sink = f"{finding.file_path}:{loc.start_line}" if loc else finding.file_path
    ctx = (meta.get("code_context") or {}).get("text") or "(无切片)"
    lines = [
        "## 告警（静态分析线索，不是最终结论）",
        f"- 规则: {finding.rule_id} ({finding.rule_name or 'n/a'})",
        f"- 位置: {sink}",
        f"- 告警描述: {finding.message}",
        f"- 相关 CWE: {', '.join(finding.cwe_ids) or '(无)'}",
        f"- 严重程度: {finding.severity.value}",
    ]
    precision = meta.get("precision")
    sec = meta.get("security_severity")
    if precision or sec is not None:
        lines.append(f"- 规则精度: {precision or 'n/a'}"
                     + (f" | 安全评分: {sec}" if sec is not None else ""))
    corr = meta.get("corroborated_by") or []
    if len(corr) > 1:
        lines.append(f"- 多引擎印证: {', '.join(map(str, corr))}")
    taint = meta.get("taint_summary")
    if taint:
        lines.append(f"\n## CodeQL 污点路径（线索）\n{taint}")
    rel = meta.get("related_locations") or []
    if rel:
        rows = [f"- {Path(str(r.get('file') or '')).name}:{r.get('line')}"
                + (f" `{str(r.get('snippet') or '')[:100]}`" if r.get("snippet") else "")
                + (f" — {str(r.get('message') or '')[:80]}" if r.get("message") else "")
                for r in rel[:8]]
        lines.append("\n## CodeQL 相关位置\n" + "\n".join(rows))
    routes = meta.get("route_summary") or []
    if routes:
        lines.append("\n## 路由\n" + "\n".join(str(x) for x in routes[:12]))
    same = meta.get("same_file_findings") or []
    if same:
        rows = [f"- {s.get('tool')} · {s.get('rule_id')} · line {s.get('line')}" for s in same[:8]]
        lines.append("\n## 同文件其它告警\n" + "\n".join(rows))
    lines.append(f"\n## 代码上下文（切片）\n```python\n{ctx}\n```")
    return "\n".join(lines)


def _agent_system_prompt(max_steps: int) -> str:
    return (
        f"# prompt_v={AGENT_PROMPT_VERSION}\n"
        "你是资深应用安全审计专家，负责核实一条静态分析告警。\n"
        "**重要原则**：CodeQL / Semgrep 的输出只是**线索**（候选位置 + 污点路径），不是最终结论。"
        "你必须自己读代码、追调用关系来核实：\n"
        "1) sink 的参数是否真的来自**外部可控输入**（request / 文件名 / 网络…）；\n"
        "2) 是否存在有效的消毒/校验（请读 sanitizer 函数体确认语义，不要只看函数名）；\n"
        "3) 路由是否可达、是否有鉴权/白名单；\n"
        "4) 可达的输入到 sink 之间的每一步是否成立。\n"
        "你可以调用工具按需查看代码（每次一轮，只输出一个 JSON）：\n"
        '· 调工具：{"action":"tool","tool":"read_file","args":{"path":"a.py","start":1,"end":60}}\n'
        '· 给结论：{"action":"final","verdict":"true_positive|false_positive|uncertain",'
        '"confidence":"high|medium|low","reason":"中文推理","cwe_ids":["CWE-xx"],'
        '"evidence":["关键证据"],"codeql_verified":"confirmed|refuted|partial"}\n'
        f"可用工具：{', '.join(InvestigationTools.TOOL_NAMES)}。\n"
        "读工具参数：read_file(path,start,end)；search_symbol(name)；find_callers(func)；"
        "find_callees(func)；get_routes(file)；get_taint_path()；get_related_locations()；"
        "grep_regex(pattern)；get_call_chain(func,depth)。\n"
        f"最多 {max_steps} 步；证据足够就尽快给 final。证据不足时 verdict 用 uncertain（不要猜）。\n"
        "只输出 JSON 对象，不要其它文字。"
    )


def _verify_system_prompt() -> str:
    return (
        f"# prompt_v={VERIFY_PROMPT_VERSION}\n"
        "你是一名独立的漏洞复核人。给你一条静态分析告警与代码上下文，"
        "请**独立**判断它是真实可利用漏洞(true_positive)、误报(false_positive)还是证据不足(uncertain)。\n"
        "只输出一个 JSON 对象："
        '{"verdict":"true_positive|false_positive|uncertain","confidence":"high|medium|low",'
        '"reason":"中文理由","cwe_ids":["CWE-xx"]}'
    )


_VERDICT_STATES = {
    "true_positive": "TRUE_POSITIVE", "false_positive": "FALSE_POSITIVE", "uncertain": "UNVERIFIED",
}


def _normalize_final(resp: dict[str, Any]) -> Optional[dict[str, Any]]:
    """把模型返回的 final JSON 规范化；无效返回 None。"""
    verdict = str(resp.get("verdict") or "").strip().lower()
    if verdict not in _VERDICT_STATES:
        return None
    return {
        "verdict": verdict,
        "confidence": str(resp.get("confidence") or "medium").strip().lower(),
        "reason": str(resp.get("reason") or "")[:1200],
        "cwe_ids": [str(c) for c in (resp.get("cwe_ids") or []) if isinstance(c, (str, int))][:10],
        "evidence": [str(e)[:300] for e in (resp.get("evidence") or [])][:10],
        "codeql_verified": str(resp.get("codeql_verified") or "").strip().lower()[:20],
    }


# ---------------------------------------------------------------------------
# Investigator
# ---------------------------------------------------------------------------

class FindingInvestigator:
    """按需探索 Agent：工具循环 → final 判定。"""

    def __init__(self, client: Any, root: Path,
                 memory: Optional[AgentMemory] = None,
                 max_steps: Optional[int] = None,
                 char_budget: Optional[int] = None) -> None:
        self.client = client
        self.root = Path(root)
        self.memory = memory
        try:
            self.max_steps = int(max_steps or os.environ.get("OPENSOFT_AGENT_MAX_STEPS") or 4)
        except ValueError:
            self.max_steps = 4
        try:
            self.char_budget = int(char_budget or os.environ.get("OPENSOFT_AGENT_CHAR_BUDGET") or 12000)
        except ValueError:
            self.char_budget = 12000
        self.stats: dict[str, int] = {"investigated": 0, "steps": 0, "tool_calls": 0,
                                      "memory_hits": 0, "failures": 0}

    # ------------------------------------------------------------------
    def _run_tool_cached(self, tools: InvestigationTools, tool: str,
                         args: dict[str, Any]) -> str:
        """带记忆缓存的工具执行。"""
        if self.memory is not None:
            cached = self.memory.get_tool_result(tool, args)
            if cached is not None:
                self.stats["memory_hits"] += 1
                return cached
        obs = tools.run(tool, args)
        if self.memory is not None:
            self.memory.put_tool_result(tool, args, obs)
        return obs

    def investigate(self, finding: Finding) -> Optional[dict[str, Any]]:
        """对单条 Finding 做按需探索，返回规范化结论；失败返回 None。"""
        sig: Optional[str] = None
        if self.memory is not None:
            sig = AgentMemory.finding_signature(finding)
            cached = self.memory.get_investigation(sig)
            if cached is not None:
                self.stats["memory_hits"] += 1
                self.stats["investigated"] += 1
                out = dict(cached)
                out["memory_hit"] = True
                return out

        tools = InvestigationTools(finding, self.root)
        system = _agent_system_prompt(self.max_steps)
        transcript: list[str] = [_evidence_text(finding)]
        fn = _enclosing_function(self.root, finding)
        if self.memory is not None and fn is not None:
            prior_summary = self.memory.get_function_summary(fn[0])
            if prior_summary:
                self.stats["memory_hits"] += 1
                transcript.append(f"## 函数历史分析摘要（记忆，函数 {fn[1]}）\n{prior_summary[:800]}")
        tool_calls: list[dict[str, Any]] = []
        seen: set[str] = set()

        for step in range(1, self.max_steps + 1):
            if sum(len(x) for x in transcript) > self.char_budget:
                transcript.append("（上下文预算已满：必须现在给出 final JSON，不要再调用工具）")
            try:
                from modules.llm_analysis.budget import get_budget
                if get_budget().exceeded():
                    self.stats["failures"] += 1
                    logger.warning("token 预算已用尽，结束 agent 探索（保留 triage 结论）：%s",
                                   finding.id)
                    return None
            except Exception:  # noqa: BLE001
                pass
            try:
                resp = self.client.chat_json(system, "\n\n".join(transcript))
            except Exception as exc:  # noqa: BLE001 - LLM 失败 → 保留 triage 结论
                self.stats["failures"] += 1
                logger.warning("investigator LLM 调用失败（%s），保留 triage 结论：%s",
                               finding.id, exc)
                return None

            action = str(resp.get("action") or "").strip().lower()
            if action == "final" or (action != "tool" and "verdict" in resp):
                res = _normalize_final(resp)
                if res is None:
                    transcript.append("[step %d] 无效 final（缺 verdict）。请按 schema 重新输出 final。")
                    continue
                res.update({"steps": step, "tool_calls": tool_calls})
                self.stats["investigated"] += 1
                self.stats["steps"] += step
                self.stats["tool_calls"] += len(tool_calls)
                if self.memory is not None and sig:
                    self.memory.put_investigation(sig, dict(res))
                    _remember_function_summary(self.memory, fn, res)
                return res

            if action == "tool":
                tool = str(resp.get("tool") or "").strip()
                args = resp.get("args") if isinstance(resp.get("args"), dict) else {}
                key = tool + "|" + json.dumps(args, ensure_ascii=False, sort_keys=True)
                if tool not in InvestigationTools.TOOL_NAMES:
                    obs = f"未知工具 {tool}；可用：{', '.join(InvestigationTools.TOOL_NAMES)}"
                elif key in seen:
                    obs = "重复调用（结果已在上面）；请使用已有结果或现在给 final"
                else:
                    seen.add(key)
                    obs = self._run_tool_cached(tools, tool, args)
                    tool_calls.append({"tool": tool, "args": args})
                transcript.append(
                    f"[step {step}] tool={tool} args={json.dumps(args, ensure_ascii=False)[:200]}\n{obs}")
                continue

            transcript.append(
                f"[step {step}] 无效响应（需 action=final 或 action=tool）："
                + json.dumps(resp, ensure_ascii=False)[:300])

        # 步数耗尽 → 强制 final
        transcript.append("步数已用尽：请立即输出 final JSON（不要再调用工具）。")
        try:
            resp = self.client.chat_json(system, "\n\n".join(transcript))
            res = _normalize_final(resp if isinstance(resp, dict) else {})
        except Exception as exc:  # noqa: BLE001
            self.stats["failures"] += 1
            logger.warning("investigator 强制 final 失败：%s", exc)
            res = None
        if res is None:
            return None
        res.update({"steps": self.max_steps, "tool_calls": tool_calls})
        self.stats["investigated"] += 1
        self.stats["steps"] += self.max_steps
        self.stats["tool_calls"] += len(tool_calls)
        if self.memory is not None and sig:
            self.memory.put_investigation(sig, dict(res))
            _remember_function_summary(self.memory, fn, res)
        return res


# ---------------------------------------------------------------------------
# 独立复核（verifier 角色）
# ---------------------------------------------------------------------------

def independent_verify(client: Any, finding: Finding) -> Optional[dict[str, Any]]:
    """独立复核：只给证据、不给前结论，返回规范化结果或 None。"""
    try:
        resp = client.chat_json(_verify_system_prompt(), _evidence_text(finding))
    except Exception as exc:  # noqa: BLE001
        logger.warning("verifier 调用失败（忽略）：%s", exc)
        return None
    if not isinstance(resp, dict):
        return None
    return _normalize_final(resp)


# ---------------------------------------------------------------------------
# Debate 复核（P2：uncertain/冲突条目 → TP 辩护 vs FP 质疑 → 裁判）
# ---------------------------------------------------------------------------

DEBATE_PROMPT_VERSION: str = "debate.1"


def _advocate_prompt() -> str:
    return (f"# prompt_v={DEBATE_PROMPT_VERSION}\n"
            "你是「真漏洞」辩护人：请从告警与上下文中找出支持它为真实可利用漏洞的证据"
            "（外部输入可控、路由可达、无有效消毒、sink 危险等）；证据不足就如实说 weak。\n"
            '只输出 JSON：{"arguments":["..."],"strength":"strong|weak"}')


def _skeptic_prompt() -> str:
    return (f"# prompt_v={DEBATE_PROMPT_VERSION}\n"
            "你是「误报」质疑人：请从告警与上下文中找出它是误报的证据"
            "（存在有效消毒/校验、不可达、常量或配置、测试/示例代码、被守卫拦截等）；找不到就如实说 weak。\n"
            '只输出 JSON：{"arguments":["..."],"strength":"strong|weak"}')


def _debate_judge_prompt() -> str:
    return (f"# prompt_v={DEBATE_PROMPT_VERSION}\n"
            "你是裁决者：根据证据以及正反两方的论点给出独立判断。\n"
            '只输出 JSON：{"verdict":"true_positive|false_positive|uncertain",'
            '"confidence":"high|medium|low","reason":"中文理由","cwe_ids":["CWE-xx"]}')


def debate_verdict(client: Any, finding: Finding) -> Optional[dict[str, Any]]:
    """多智能体 debate 复核（3 次小调用）；失败返回 None。"""
    try:
        evidence = _evidence_text(finding)
        adv = client.chat_json(_advocate_prompt(), evidence)
        skeptic = client.chat_json(_skeptic_prompt(), evidence)
    except Exception as exc:  # noqa: BLE001
        logger.warning("debate 前两轮失败（忽略）：%s", exc)
        return None
    combined = (evidence + "\n\n## 真漏洞方论点\n"
                + json.dumps(adv, ensure_ascii=False)[:1500]
                + "\n\n## 误报方论点\n"
                + json.dumps(skeptic, ensure_ascii=False)[:1500])
    try:
        jr = client.chat_json(_debate_judge_prompt(), combined)
    except Exception as exc:  # noqa: BLE001
        logger.warning("debate 裁决失败（忽略）：%s", exc)
        return None
    return _normalize_final(jr if isinstance(jr, dict) else {})
