"""Bandit 集成（PyCQA Bandit，Python 专用成熟开源规则库）。

以子进程方式调用 ``bandit -f json -q``。设计对齐 :mod:`semgrep_runner`：

1. 扫描范围严格对齐模块0 的 ``file_manifest.json`` 中 ``scan_scope`` 的 ``.py`` 文件；
2. 按字符预算分批执行，避免 Windows 命令行超长；
3. 单个批次失败只记录 ``last_error`` 并继续其余批次；
4. Bandit 返回码 1 表示"发现告警"（非错误），0 表示无告警，其余按失败降级。
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from pathlib import Path
from typing import Optional

from config import ToolConfig
from models import Finding, ToolName
from modules.preprocess.manifest import iter_scan_scope, load_manifest
from modules.static_analysis.base import AnalyzerBase
from modules.static_analysis.parsers import parse_bandit_json, run_subprocess

logger = logging.getLogger("opensoft_detect.static_analysis.bandit")

#: 单批次 argv 估算字符预算
_ARG_BUDGET: int = 20_000


class BanditRunner(AnalyzerBase):
    """基于 Bandit 的静态分析器（Python 专用规则）。"""

    tool: ToolName = ToolName.BANDIT

    def __init__(self, tool_cfg: ToolConfig) -> None:
        super().__init__(tool_cfg)
        self._cmd_prefix: Optional[list[str]] = None

    def is_available(self) -> bool:
        """检测 Bandit 是否可运行（可执行文件或当前解释器可导入）。"""
        prefix = self._prefix()
        if prefix:
            self._cmd_prefix = prefix
            return True
        logger.warning("Bandit 未安装（找不到可执行文件 %s 且当前环境不可 import bandit），跳过。",
                       self.tool_cfg.bandit_bin)
        return False

    def _prefix(self) -> Optional[list[str]]:
        """返回调用 bandit 的命令前缀。"""
        from modules.static_analysis.base import resolve_tool_bin
        exe = resolve_tool_bin(self.tool_cfg.bandit_bin)
        if exe:
            return [exe]
        if importlib.util.find_spec("bandit") is not None:
            return [sys.executable, "-m", "bandit"]
        return None

    def run(self, manifest_path: Path) -> list[Finding]:
        """按 scan_scope 分批运行 Bandit 并合并解析结果。"""
        try:
            manifest = load_manifest(manifest_path)
        except OSError as exc:
            logger.error("读取清单失败，Bandit 跳过：%s", exc)
            return []

        targets: list[str] = [
            entry["path"] for entry in iter_scan_scope(manifest)
            if str(entry.get("path", "")).endswith(".py")
            and Path(entry.get("path", "")).is_file()
        ]
        if not targets:
            logger.warning("scan_scope 中无 .py 文件，Bandit 无需扫描。")
            return []

        prefix = self._cmd_prefix or self._prefix() or [self.tool_cfg.bandit_bin]
        batches: list[list[str]] = self._split_batches(targets)
        logger.info("Bandit 开始扫描：%d 个文件，切分为 %d 个批次。", len(targets), len(batches))

        findings: list[Finding] = []
        for i, batch in enumerate(batches, start=1):
            try:
                cmd: list[str] = [*prefix, "-f", "json", "-q", *batch]
                code, out, err = run_subprocess(cmd, timeout=self.tool_cfg.bandit_timeout)
                if code not in (0, 1):
                    self.last_error = f"批次 {i} 返回码 {code}: {err[:300]}"
                    logger.error("Bandit 批次 %d 返回码 %d，stderr：%s", i, code, err[:800])
                if out.strip():
                    batch_findings = parse_bandit_json(out)
                    findings.extend(batch_findings)
                    logger.info("Bandit 批次 %d 解析出 %d 条发现。", i, len(batch_findings))
                try:
                    errs = json.loads(out).get("errors") or [] if out.strip() else []
                except json.JSONDecodeError:
                    errs = []
                if errs:
                    self.last_error = f"批次 {i} 有 {len(errs)} 个文件解析失败: {str(errs[0])[:200]}"
            except Exception as exc:  # noqa: BLE001 - 单批次失败降级
                self.last_error = f"批次 {i} 失败: {exc}"
                logger.error("Bandit 批次 %d 执行失败，已跳过该批次：%s", i, exc)
        return self.post_process(findings)

    def _split_batches(self, targets: list[str]) -> list[list[str]]:
        """按字符预算把文件列表切分为多个批次。"""
        batches: list[list[str]] = []
        current: list[str] = []
        size: int = 0
        for t in targets:
            if current and size + len(t) > _ARG_BUDGET:
                batches.append(current)
                current, size = [], 0
            current.append(t)
            size += len(t) + 1
        if current:
            batches.append(current)
        return batches
