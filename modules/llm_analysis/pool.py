"""多网关 LLM 池（LLMPoolClient）—— 轮转 + 故障切换，缓解免费模型限流。

背景：单个免费模型（如智谱 glm-4.7-flash）并发调用会触发 429 速率限制 / 529 过载，
导致整轮研判被熔断。把多个免费网关组成池：

1. **轮转**：每次调用从上次位置的下一个网关开始挑（分散请求，避免单模型限流）；
2. **故障切换**：某网关报错即冷却一段时间（``OPENSOFT_LLM_POOL_COOLDOWN``，默认 20s），
   本次调用立刻换下一个；全部失败才抛错；
3. **池级缓存**：成功的 JSON 结果按 prompt 哈希落盘（不区分具体网关），重跑直接命中。

启用方式（环境变量 / .env）::

    OPENSOFT_LLM_POOL=glm-4.7-flash,spark,qianfan,tokenhub-minimax-m3

未设置时 :func:`make_llm_client` 退回单模型 :class:`LLMClient`（行为不变）。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

from config import LLM_PRESETS, LLMConfig
from modules.llm_analysis.client import LLMClient

logger = logging.getLogger("opensoft_detect.llm_analysis.pool")


#: 每个网关单次调用允许的最大尝试次数（快速失败→切换下一个）
_PER_PROVIDER_RETRIES: int = 1


def _cache_dir() -> Path:
    """池级缓存目录（output/.cache）。"""
    d = Path(__file__).resolve().parents[2] / "output" / ".cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _cache_path(system_prompt: str, user_prompt: str) -> Path:
    """按 prompt 内容生成池级缓存文件路径（与具体网关无关）。"""
    raw = f"pool|{system_prompt}|{user_prompt}".encode()
    return _cache_dir() / f"llmpool_{hashlib.sha256(raw).hexdigest()[:20]}.json"


def _cache_load(path: Path, ttl_days: int) -> Optional[dict[str, Any]]:
    """读取未过期的池级缓存；无/过期/损坏返回 None。"""
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if time.time() - float(data.get("ts", 0)) > ttl_days * 86400:
            return None
        payload = data.get("payload")
        return payload if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _cache_save(path: Path, payload: dict[str, Any]) -> None:
    """写入池级缓存（失败忽略）。"""
    try:
        path.write_text(json.dumps({"ts": time.time(), "payload": payload},
                                   ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


class LLMPoolClient:
    """多网关轮转客户端（与 :class:`LLMClient` 同接口：is_available / chat_json）。"""

    def __init__(self, clients: list[tuple[str, LLMClient]],
                 cooldown: float = 20.0, rounds: int = 3,
                 cache_enabled: bool = True, cache_ttl_days: int = 30) -> None:
        """构造池。

        :param clients: [(网关名, LLMClient)]。
        :param cooldown: 网关失败后的冷却秒数（冷却期内不再选它）。
        :param rounds: 一轮所有网关都失败后，最多再轮几轮。
        :param cache_enabled: 是否启用池级缓存。
        :param cache_ttl_days: 缓存有效期（天）。
        """
        self._clients: list[tuple[str, LLMClient]] = clients
        self._cooldown: float = max(0.0, cooldown)
        self._rounds: int = max(1, rounds)
        self._cache_enabled: bool = cache_enabled
        self._cache_ttl_days: int = cache_ttl_days
        self._lock: threading.Lock = threading.Lock()
        self._cursor: int = 0
        self._down_until: dict[str, float] = {}

    @property
    def names(self) -> list[str]:
        """池内网关名列表。"""
        return [n for n, _ in self._clients]

    def is_available(self) -> bool:
        """是否有可用的网关配置。"""
        return bool(self._clients)

    def _ordered(self) -> list[tuple[str, LLMClient]]:
        """按轮转游标返回本轮尝试顺序。"""
        with self._lock:
            n = len(self._clients)
            start = self._cursor % n
            self._cursor += 1
        return self._clients[start:] + self._clients[:start]

    def _is_ready(self, name: str) -> bool:
        """网关当前是否不在冷却期。"""
        return time.time() >= self._down_until.get(name, 0.0)

    def _mark_down(self, name: str) -> None:
        """标记网关进入冷却期。"""
        with self._lock:
            self._down_until[name] = time.time() + self._cooldown

    def _clear_down(self, name: str) -> None:
        """清除网关冷却标记（调用成功）。"""
        with self._lock:
            self._down_until.pop(name, None)

    def chat_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """轮转调用各网关，返回解析后的 JSON dict。

        :param system_prompt: 系统提示词。
        :param user_prompt: 用户提示词。
        :return: JSON dict。
        :raises RuntimeError: 所有网关均失败。
        """
        if self._cache_enabled:
            cached = _cache_load(_cache_path(system_prompt, user_prompt), self._cache_ttl_days)
            if cached is not None:
                logger.info("LLM 池命中池级缓存")
                return cached

        errors: list[str] = []
        for round_no in range(self._rounds):
            for name, client in self._ordered():
                if not self._is_ready(name):
                    continue
                try:
                    result = client.chat_json(system_prompt, user_prompt)
                except Exception as exc:  # noqa: BLE001 - 单网关失败切换下一个
                    self._mark_down(name)
                    errors.append(f"{name}: {str(exc)[:120]}")
                    logger.warning("LLM 池：%s 调用失败，切换下一个网关（冷却 %.0fs）：%s",
                                   name, self._cooldown, str(exc)[:160])
                    continue
                self._clear_down(name)
                if self._cache_enabled:
                    _cache_save(_cache_path(system_prompt, user_prompt), result)
                logger.info("LLM 池：由 %s 完成本次调用", name)
                return result
            # 一轮都失败/冷却中：等一会儿再试
            if round_no < self._rounds - 1:
                time.sleep(min(2.0 + round_no * 2.0, 6.0))

        raise RuntimeError("LLM 池全部网关失败：" + " | ".join(errors[:5] or ["(全部在冷却期)"]))


def _build_pool(base_cfg: LLMConfig) -> Optional[LLMPoolClient]:
    """按环境变量 ``OPENSOFT_LLM_POOL`` 构造池（未配置/无可用网关返回 None）。"""
    raw = os.environ.get("OPENSOFT_LLM_POOL", "").strip()
    if not raw:
        return None
    names = [n.strip() for n in raw.split(",") if n.strip()]
    clients: list[tuple[str, LLMClient]] = []
    for name in names:
        spec = LLM_PRESETS.get(name)
        if not spec:
            logger.warning("LLM 池：未知预设 %s（可用：%s），跳过", name, ", ".join(LLM_PRESETS))
            continue
        key = os.environ.get(spec.get("key_env", ""), "").strip()
        if not key:
            logger.warning("LLM 池：预设 %s 缺少密钥（%s），跳过", name, spec.get("key_env"))
            continue
        cfg = replace(base_cfg, provider=spec["provider"], api_base=spec["api_base"],
                      model=spec["model"], api_key=key, max_retries=_PER_PROVIDER_RETRIES)
        clients.append((name, LLMClient(cfg)))
    if not clients:
        return None
    try:
        cooldown = float(os.environ.get("OPENSOFT_LLM_POOL_COOLDOWN") or 20.0)
    except ValueError:
        cooldown = 20.0
    try:
        rounds = int(os.environ.get("OPENSOFT_LLM_POOL_ROUNDS") or 3)
    except ValueError:
        rounds = 3
    return LLMPoolClient(clients, cooldown=cooldown, rounds=rounds,
                         cache_enabled=base_cfg.cache_enabled,
                         cache_ttl_days=base_cfg.cache_ttl_days)


#: 进程内共享的池实例（轮转游标与冷却状态跨调用共享；动态阶段每个候选都会构造客户端，
#: 若每次新建池，则每次都从第一个网关重试、冷却也不生效——2026-12-30 实测浪费 23 次调用）
_SHARED_POOL: Optional[LLMPoolClient] = None
_SHARED_KEY: Optional[tuple] = None


def make_llm_client(cfg: LLMConfig) -> Any:
    """工厂：配置了 ``OPENSOFT_LLM_POOL`` 返回（进程内共享的）池，否则返回单模型 LLMClient。

    :param cfg: LLM 配置。
    :return: LLMPoolClient 或 LLMClient（接口一致）。
    """
    global _SHARED_POOL, _SHARED_KEY
    raw = os.environ.get("OPENSOFT_LLM_POOL", "").strip()
    if not raw:
        return LLMClient(cfg)
    key = (raw, cfg.cache_enabled, cfg.cache_ttl_days, cfg.request_timeout)
    if _SHARED_POOL is not None and _SHARED_KEY == key:
        return _SHARED_POOL
    pool = _build_pool(cfg)
    if pool is not None:
        logger.info("LLM 多网关池已启用：%s", ", ".join(pool.names))
        _SHARED_POOL, _SHARED_KEY = pool, key
        return pool
    return LLMClient(cfg)
