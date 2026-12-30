"""Agent 记忆（2.0 第二阶段：控制成本的核心，RepoAudit 记忆思想的简化版）。

持久化到 ``output/.cache/agent_memory.json``（可删可重建；按内容哈希失效）：

1. **investigations**：finding 签名 → agent 最终结论（重跑/重复 finding 直接复用）；
2. **tools**：工具名 + 参数哈希 → 结果（同一函数被多个 finding 反复读时不再重复读盘/AST）；
3. **functions**：函数源码哈希 → 摘要（agent 结论回写，供后续 finding 复用）；
4. **triage**：规则 + 代码模式签名 → triage 结论（跨 run 复用，省 LLM 调用）；
5. **dynamic**：rule|category → 动态反馈成功参数（下次同类别候选预填）。

线程安全（锁保护 + 原子替换写文件）；读写失败不影响主流程。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Optional

from models import Finding

logger = logging.getLogger("opensoft_detect.llm_analysis.memory")

#: 工具结果缓存条目上限（超限时丢弃最旧回写，防止文件无限膨胀）
_MAX_TOOL_ENTRIES: int = 4000


def _sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", errors="ignore")).hexdigest()[:20]


class AgentMemory:
    """Agent 记忆存储（JSON 文件）。"""

    def __init__(self, path: Optional[Path] = None, enabled: bool = True) -> None:
        self.enabled: bool = enabled
        self.path: Path = path or (
            Path(__file__).resolve().parents[2] / "output" / ".cache" / "agent_memory.json")
        self._lock = threading.Lock()
        self.hits: int = 0
        self.misses: int = 0
        self._data: dict[str, dict[str, Any]] = {"investigations": {}, "tools": {},
                                                   "functions": {}, "triage": {},
                                                   "dynamic": {}}
        if self.enabled:
            self._load()

    # ------------------------------------------------------------------
    def _load(self) -> None:
        try:
            if self.path.is_file():
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                for k in ("investigations", "tools", "functions", "triage", "dynamic"):
                    if isinstance(raw.get(k), dict):
                        self._data[k] = raw[k]
        except Exception as exc:  # noqa: BLE001 - 坏文件直接忽略（重建）
            logger.warning("agent 记忆读取失败（忽略并重建）：%s", exc)

    def _save(self) -> None:
        if not self.enabled:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            logger.debug("agent 记忆写入失败：%s", exc)

    # ------------------------------------------------------------------
    @staticmethod
    def finding_signature(finding: Finding) -> str:
        """finding 记忆键：rule + 文件 + 行 + 代码上下文/污点路径的哈希。"""
        loc = finding.location
        parts = [
            finding.rule_id or "",
            finding.file_path or "",
            str(loc.start_line if loc else 0),
            (loc.snippet if loc else "") or "",
            (finding.metadata.get("code_context") or {}).get("text", "")[:2000],
            str(finding.metadata.get("taint_summary") or ""),
        ]
        return _sha1("|".join(str(x) for x in parts))

    def get_investigation(self, signature: str) -> Optional[dict[str, Any]]:
        """查 finding 研判记忆（命中返回 dict，未命中返回 None）。"""
        with self._lock:
            hit = self._data["investigations"].get(signature)
            if isinstance(hit, dict):
                self.hits += 1
                return dict(hit)
            self.misses += 1
        return None

    def put_investigation(self, signature: str, result: dict[str, Any]) -> None:
        """写 finding 研判记忆。"""
        with self._lock:
            entry = dict(result)
            entry["ts"] = time.time()
            self._data["investigations"][signature] = entry
            self._save()

    # ------------------------------------------------------------------
    @staticmethod
    def _tool_key(tool: str, args: Any) -> str:
        return _sha1(f"{tool}|{json.dumps(args, ensure_ascii=False, sort_keys=True)}")

    def get_tool_result(self, tool: str, args: Any) -> Optional[str]:
        """查工具结果缓存。"""
        key = self._tool_key(tool, args)
        with self._lock:
            hit = self._data["tools"].get(key)
            if isinstance(hit, dict) and isinstance(hit.get("result"), str):
                self.hits += 1
                return hit["result"]
            self.misses += 1
        return None

    def put_tool_result(self, tool: str, args: Any, result: str) -> None:
        """写工具结果缓存（超过上限时丢弃最旧条目）。"""
        key = self._tool_key(tool, args)
        with self._lock:
            tools = self._data["tools"]
            tools[key] = {"result": result, "ts": time.time()}
            if len(tools) > _MAX_TOOL_ENTRIES:
                oldest = sorted(tools.items(), key=lambda kv: kv[1].get("ts", 0))
                for k, _ in oldest[: len(tools) - _MAX_TOOL_ENTRIES]:
                    tools.pop(k, None)
            self._save()

    # ------------------------------------------------------------------
    def get_function_summary(self, function_key: str) -> Optional[str]:
        """查函数摘要记忆。"""
        with self._lock:
            hit = self._data["functions"].get(function_key)
            if isinstance(hit, dict) and hit.get("summary"):
                self.hits += 1
                return str(hit["summary"])
            self.misses += 1
        return None

    def put_function_summary(self, function_key: str, summary: str) -> None:
        """写函数摘要记忆。"""
        with self._lock:
            self._data["functions"][function_key] = {"summary": summary, "ts": time.time()}
            self._save()

    # ---- triage 结论缓存（规则 + 代码模式） ----
    @staticmethod
    def triage_signature(finding: Finding) -> str:
        """triage 记忆键：规则 + CWE + 代码切片/污点摘要（不含绝对路径，跨目标可复用）。"""
        loc = finding.location
        parts = [
            finding.rule_id or "",
            finding.category or "",
            ",".join(sorted(str(c) for c in (finding.cwe_ids or []))),
            (loc.snippet if loc else "") or "",
            (finding.metadata.get("code_context") or {}).get("text", "")[:1500],
            str(finding.metadata.get("taint_summary") or ""),
        ]
        return _sha1("|".join(parts))

    def get_triage(self, signature: str) -> Optional[dict[str, Any]]:
        """查 triage 结论记忆。"""
        with self._lock:
            hit = self._data["triage"].get(signature)
            if isinstance(hit, dict):
                self.hits += 1
                return dict(hit)
            self.misses += 1
        return None

    def put_triage(self, signature: str, result: dict[str, Any]) -> None:
        """写 triage 结论记忆（仅缓存 TP/FP 等确定性结论）。"""
        with self._lock:
            entry = dict(result)
            entry["ts"] = time.time()
            self._data["triage"][signature] = entry
            self._save()

    # ---- 动态反馈成功参数模式 ----
    def get_dynamic_hint(self, key: str) -> Optional[dict[str, Any]]:
        """查动态反馈成功参数提示（命中返回 dict）。"""
        with self._lock:
            hit = self._data.setdefault("dynamic", {}).get(key)
            if isinstance(hit, dict):
                self.hits += 1
                return dict(hit)
            self.misses += 1
        return None

    def put_dynamic_hint(self, key: str, hint: dict[str, Any]) -> None:
        """写动态反馈成功参数提示（供相似 finding 直接预填）。"""
        with self._lock:
            self._data.setdefault("dynamic", {})[key] = {**hint, "ts": time.time()}
            self._save()

    # ------------------------------------------------------------------
    def stats(self) -> dict[str, int]:
        """命中统计（写入 running 报告/日志）。"""
        return {"hits": self.hits, "misses": self.misses,
                "investigations": len(self._data["investigations"]),
                "tools": len(self._data["tools"]),
                "functions": len(self._data["functions"]),
                "triage": len(self._data.get("triage", {})),
                "dynamic": len(self._data.get("dynamic", {}))}
