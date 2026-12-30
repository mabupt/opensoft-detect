"""Run 级 token 预算（估算）—— 防止 agent / 反馈闭环等可选阶段把额度花光。

LLM 客户端目前拿不到服务端 usage，按字符粗估（约 2 字符 ≈ 1 token；中英混合偏保守）。
:class:`LLMClient.chat_json` 在真实调用（非缓存命中）时记账；可选阶段
（agent / 动态反馈）在每次调用前检查 ``exceeded()``，超预算即停并保留已有结论。

环境变量：``OPENSOFT_TOKEN_BUDGET``（默认 200000，0 表示不限制）。
"""

from __future__ import annotations

import os
import threading
from typing import Optional


def est_tokens(text: str) -> int:
    """粗估一段文本的 token 数（2 字符 ≈ 1 token）。

    :param text: 文本。
    :return: 估算 token 数（至少 0）。
    """
    return max(0, (len(text or "") + 1) // 2)


class TokenBudget:
    """进程内 token 预算（线程安全）。"""

    def __init__(self, limit: Optional[int] = None) -> None:
        if limit is None:
            try:
                limit = int(os.environ.get("OPENSOFT_TOKEN_BUDGET") or 200000)
            except ValueError:
                limit = 200000
        self.limit: int = max(0, int(limit))
        self._used: int = 0
        self._calls: int = 0
        self._lock = threading.Lock()

    def charge_prompt(self, *texts: str) -> None:
        """按 prompt 文本记账（一次真实 LLM 调用）。"""
        n = sum(est_tokens(t) for t in texts if t)
        with self._lock:
            self._used += n
            self._calls += 1

    def charge_output(self, text: str) -> None:
        """按模型回复文本补记输出 token。"""
        with self._lock:
            self._used += est_tokens(text)

    def exceeded(self) -> bool:
        """预算是否已用尽（limit==0 视为不限制）。"""
        return self.limit > 0 and self._used >= self.limit

    def stats(self) -> dict:
        """预算统计（写入产物 / 日志）。"""
        return {"limit": self.limit, "used_est_tokens": self._used,
                "calls": self._calls, "exceeded": self.exceeded()}


_BUDGET: Optional[TokenBudget] = None
_BUDGET_LOCK = threading.Lock()


def get_budget() -> TokenBudget:
    """获取进程级共享预算实例（首次按 env 初始化）。"""
    global _BUDGET
    with _BUDGET_LOCK:
        if _BUDGET is None:
            _BUDGET = TokenBudget()
        return _BUDGET


def reset_budget(limit: Optional[int] = None) -> TokenBudget:
    """重置预算（测试/每次新运行用）。"""
    global _BUDGET
    with _BUDGET_LOCK:
        _BUDGET = TokenBudget(limit)
        return _BUDGET
