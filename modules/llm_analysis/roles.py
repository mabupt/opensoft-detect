"""LLM 角色路由（2.0 第二阶段：LLM 职能拆分）。

不同任务对模型能力要求不同：
- ``triage``（初筛研判）量大且相对简单 → 用免费多网关池；
- ``investigator`` / ``verifier`` / ``poc_writer``（多步探索/复核/动态反馈）→ 强模型；
- ``fixer``（修复 diff）→ 免费池。

每个角色可用环境变量 ``OPENSOFT_LLM_ROLE_<ROLE>`` 指定：

- ``pool``（或空）→ 走多网关池 :func:`modules.llm_analysis.pool.make_llm_client`
- 预设名（如 ``tokenhub-glm-5.4``）→ 用 ``config.LLM_PRESETS`` 里的预设（需对应 ``OPENSOFT_KEY_*``）
- ``base`` → 直接用基础配置的单模型 ``LLMClient``

未配置 / 预设缺 key 时自动回退到 :func:`make_llm_client`（即现有池/单模型行为）。
"""

from __future__ import annotations

import logging
import os
from dataclasses import replace
from typing import Any, Optional

from config import LLM_PRESETS, LLMConfig
from modules.llm_analysis.client import LLMClient
from modules.llm_analysis.pool import make_llm_client

logger = logging.getLogger("opensoft_detect.llm_analysis.roles")

#: 角色表
ROLES: tuple[str, ...] = ("triage", "investigator", "verifier", "poc_writer", "fixer")

#: 角色默认目标（可用 OPENSOFT_LLM_ROLE_<ROLE> 覆盖）
DEFAULT_ROLE_TARGET: dict[str, str] = {
    "triage": "pool",
    "investigator": "tokenhub-glm-5.3-flash",
    "verifier": "tokenhub-glm-5.3-flash",
    "poc_writer": "tokenhub-glm-5.3-flash",
    "fixer": "pool",
}

#: 进程内按角色缓存的客户端（避免重复构造；池为共享单例）
_ROLE_CLIENTS: dict[str, Any] = {}


def role_target(role: str) -> str:
    """返回角色当前配置的目标（预设名 / ``pool`` / ``base``）。

    :param role: 角色名（见 ROLES）。
    :return: 目标字符串。
    """
    env = os.environ.get(f"OPENSOFT_LLM_ROLE_{role.upper()}", "").strip()
    if env:
        return env
    return DEFAULT_ROLE_TARGET.get(role, "pool")


def build_preset_client(name: str, base_cfg: LLMConfig) -> Optional[LLMClient]:
    """按预设名构造 LLMClient（复用 config.LLM_PRESETS + OPENSOFT_KEY_*）。

    :param name: 预设名。
    :param base_cfg: 基础 LLM 配置（沿用其 timeout / retries / max_tokens 等）。
    :return: LLMClient；预设不存在或缺 key 返回 None。
    """
    spec = LLM_PRESETS.get(name)
    if not spec:
        logger.warning("LLM 角色预设未知：%s（可用：%s）", name, ", ".join(LLM_PRESETS))
        return None
    key = os.environ.get(spec.get("key_env", ""), "").strip()
    if not key:
        logger.warning("LLM 角色预设 %s 缺密钥（%s），回退默认客户端",
                       name, spec.get("key_env"))
        return None
    # 角色（agent/verifier/poc_writer）单次失败代价高：限制重试与超时，避免"5 次 × 90s"卡死
    # 推理模型会把 max_tokens 大量花在 reasoning 上：给角色客户端至少 16384，避免
    # content 为空（finish_reason=length）——实测 tokenhub glm-5.4 长 prompt reasoning≈16k。
    cfg = replace(base_cfg, provider=spec["provider"], api_base=spec["api_base"],
                  model=spec["model"], api_key=key,
                  max_tokens=max(int(base_cfg.max_tokens), 16384),
                  max_retries=min(int(base_cfg.max_retries), 2),
                  request_timeout=max(float(base_cfg.request_timeout), 120.0))
    return LLMClient(cfg)


class _RoleWithFallback:
    """角色客户端包装：主模型（强模型）失败时回退到默认池（免费网关轮转）。"""

    def __init__(self, primary: Any, fallback: Any, role: str) -> None:
        self.primary = primary
        self.fallback = fallback
        self.role = role
        self.fallbacks: int = 0

    def is_available(self) -> bool:
        """主/备任一可用即可。"""
        return bool(self.primary.is_available() or self.fallback.is_available())

    def chat_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """先主模型，失败则回退池。"""
        try:
            return self.primary.chat_json(system_prompt, user_prompt)
        except Exception as exc:  # noqa: BLE001 - 主模型超时/空响应等 → 回退
            self.fallbacks += 1
            logger.warning("角色 %s 主模型失败，回退默认池：%s", self.role, str(exc)[:160])
            return self.fallback.chat_json(system_prompt, user_prompt)


def get_role_client(role: str, base_cfg: LLMConfig) -> Any:
    """按角色返回 LLM 客户端（失败/未配置回退默认池）。

    :param role: 角色名。
    :param base_cfg: 基础 LLM 配置。
    :return: 具备 ``is_available()/chat_json()`` 接口的客户端。
    """
    target = role_target(role)
    cache_key = f"{role}:{target}:{base_cfg.model}:{base_cfg.api_base}"
    cached = _ROLE_CLIENTS.get(cache_key)
    if cached is not None:
        return cached

    client: Any
    if target and target not in ("pool", "default", "base"):
        preset = build_preset_client(target, base_cfg)
        if preset is not None:
            logger.info("LLM 角色 %s -> 预设 %s（model=%s），失败回退池",
                        role, target, LLM_PRESETS[target]["model"])
            client = _RoleWithFallback(preset, make_llm_client(base_cfg), role)
        else:
            client = make_llm_client(base_cfg)
    elif target == "base":
        client = LLMClient(base_cfg)
    else:
        client = make_llm_client(base_cfg)
    _ROLE_CLIENTS[cache_key] = client
    return client


def reset_role_cache() -> None:
    """清空角色客户端缓存（测试用）。"""
    _ROLE_CLIENTS.clear()
