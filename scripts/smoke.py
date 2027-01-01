"""冒烟自检：不依赖外部引擎/服务即可运行（供 CI 与本地快速回归）。

检查项：
1. 全部子模块可导入（本项目第三方依赖均为延迟导入，故无需安装即可通过）；
2. 关键纯函数行为正确（预过滤强消毒识别、守卫检测、置信度分级与误报率口径）。

用法：``python scripts/smoke.py``（失败返回非 0）。
"""

from __future__ import annotations

import importlib
import json
import pkgutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def check_imports() -> list[str]:
    """导入 modules 包下全部子模块。

    :return: 失败信息列表（空表示全部通过）。
    """
    import modules
    failures: list[str] = []
    names = [m.name for m in pkgutil.walk_packages(modules.__path__, "modules.")]
    for name in names:
        try:
            importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001 - 冒烟需汇总全部失败
            failures.append(f"{name}: {type(exc).__name__}: {exc}")
    print(f"[smoke] 模块导入：{len(names)} 个，失败 {len(failures)}")
    return failures


def check_key_functions() -> list[str]:
    """校验不依赖外部服务的核心纯函数行为。

    :return: 失败信息列表（空表示全部通过）。
    """
    failures: list[str] = []
    total = 0

    def expect(cond: bool, msg: str) -> None:
        nonlocal total
        total += 1
        if not cond:
            failures.append(msg)

    # 1) 预过滤：命中行使用强消毒函数时应确定性判为已防护
    from config import Config
    from models import (Finding, Location, Severity, ToolName,
                        VulnerabilityStatus)
    from modules.llm_analysis.prefilter import Prefilter
    pre = Prefilter(Config())
    sanitized = Finding(id="smoke-1", tool=ToolName.CODEQL, rule_id="r", message="m",
                        file_path="a.py", severity=Severity.HIGH,
                        location=Location(file_path="a.py", start_line=1, end_line=1,
                                          snippet="p = secure_filename(name)"))
    expect(pre._has_strong_sanitizer(sanitized) is True,
           "预过滤未识别 secure_filename")

    # 2) 守卫检测：切片含包含性校验时应命中
    from modules.llm_analysis.fp_judge import detect_guard_in_context
    expect(bool(detect_guard_in_context("if is_path_inside(f, base): ...")) is True,
           "守卫检测未命中 is_path_inside")

    # 3) 误报率口径：FP/(TP+FP)，且含分引擎统计
    from modules.reporting.stats import compute_fp_rate

    def mk(status: VulnerabilityStatus, tool: ToolName) -> Finding:
        """构造带指定状态的 Finding（四级置信度由 status 推导）。"""
        loc = Location(file_path="a.py", start_line=1, end_line=1)
        f = Finding(id=f"{tool.value}-{status.value}", tool=tool, rule_id="r", message="m",
                    file_path="a.py", location=loc, severity=Severity.HIGH)
        f.status = status
        return f

    rated = [mk(VulnerabilityStatus.DYNAMIC_CONFIRMED, ToolName.CODEQL),   # -> confirmed
             mk(VulnerabilityStatus.FALSE_POSITIVE, ToolName.CODEQL),      # -> excluded
             mk(VulnerabilityStatus.TRUE_POSITIVE, ToolName.PIP_AUDIT)]    # -> high_suspicious
    fp = compute_fp_rate(rated)
    expect(fp["true_positives"] == 2 and fp["false_positives"] == 1,
           f"误报率口径异常：TP={fp['true_positives']} FP={fp['false_positives']}")
    expect(fp["false_positive_rate"] == round(1 / 3, 4),   # 统计口径保留 4 位小数
           f"误报率数值异常：{fp['false_positive_rate']}")
    expect(fp["by_engine"]["codeql"]["false_positive_rate"] == 0.5,
           "分引擎误报率异常")

    # 4) 配置快照必须脱敏（不得回写明文密钥）
    from config import ConfigLoader
    expect("api_key" in ConfigLoader._SECRET_KEYS, "密钥脱敏字段集缺失 api_key")
    redacted = {"llm": {"api_key": "sk-secret"}}
    ConfigLoader._redact(redacted)
    expect("sk-secret" not in str(redacted), "配置快照未脱敏")

    # 5) 2.0 解析器：CodeQL codeFlows -> taint_flow（首步 source / 末步 sink）
    from modules.static_analysis.parsers import parse_codeql_sarif, parse_semgrep_json

    sarif = {"runs": [{
        "tool": {"driver": {"rules": [{
            "id": "py/test", "name": "t",
            "properties": {"tags": ["external/cwe/cwe-078"],
                           "security-severity": "8.8", "precision": "high"},
            "defaultConfiguration": {"level": "error"}}]}},
        "results": [{
            "ruleId": "py/test", "ruleIndex": 0, "level": "error",
            "message": {"text": "cmd"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                "region": {"startLine": 10, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": "abc123"},
            "relatedLocations": [{"physicalLocation": {"artifactLocation": {"uri": "b.py"},
                                                       "region": {"startLine": 3}},
                                  "message": {"text": "source"}}],
            "codeFlows": [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                   "region": {"startLine": 2}},
                              "message": {"text": "ControlFlowNode for request"}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                   "region": {"startLine": 10}},
                              "message": {"text": "ControlFlowNode for cmd"}}},
            ]}]}],
        }]}]}
    fs = parse_codeql_sarif(sarif, target_root=None)
    expect(len(fs) == 1 and len(fs[0].taint_flow) == 2, "CodeQL codeFlows 未解析为 taint_flow")
    expect(bool(fs) and fs[0].taint_flow[0].node_type == "source"
           and fs[0].taint_flow[-1].node_type == "sink", "taint_flow 首末步类型错误")
    expect(bool(fs) and fs[0].metadata.get("fingerprint") == "abc123", "CodeQL 指纹未解析")
    expect(bool(fs) and fs[0].metadata.get("security_severity") == 8.8,
           "CodeQL security-severity 未解析")

    # 6) Semgrep dataflow_trace 解析
    sg = {"results": [{
        "check_id": "python.taint.x", "path": "a.py",
        "start": {"line": 10, "col": 1}, "end": {"line": 10, "col": 5},
        "extra": {"message": "m", "severity": "WARNING", "lines": "eval(x)",
                  "fingerprint": "fp1",
                  "metadata": {"cwe": ["CWE-78"], "confidence": "LOW"},
                  "dataflow_trace": {
                      "taint_source": ["CliLoc", [{"path": "a.py", "start": {"line": 2},
                                                    "end": {"line": 2}}, "request.args.get"]],
                      "intermediate_vars": [{"location": {"path": "a.py",
                                                          "start": {"line": 5},
                                                          "end": {"line": 5}}, "content": "x"}],
                      "taint_sink": ["CliLoc", [{"path": "a.py", "start": {"line": 10},
                                                  "end": {"line": 10}}, "eval(x)"]]}}}]}
    sgf = parse_semgrep_json(json.dumps(sg))
    expect(bool(sgf) and len(sgf[0].taint_flow) == 3
           and sgf[0].taint_flow[-1].node_type == "sink", "Semgrep dataflow_trace 未解析")
    expect(bool(sgf) and sgf[0].metadata.get("fingerprint") == "fp1", "Semgrep 指纹未解析")

    # 7) 归一化 + 合并式去重（多引擎印证 / pip_audit 不被折叠）
    from modules.static_analysis.normalize import normalize_category
    from modules.static_analysis.orchestrator import dedupe_findings

    expect(normalize_category("py/command-line-injection", ["CWE-078"]) == "cmd_injection",
           "归一化：command-line-injection 应为 cmd_injection")
    expect(normalize_category("python.lang.security.audit.eval-usage", ["CWE-95"])
           == normalize_category("py/code-injection", ["CWE-094"]) == "code_injection",
           "归一化：eval-usage 与 code-injection 应同类")
    expect(normalize_category("python.taint.request-to-dangerous",
                              ["CWE-20", "CWE-78", "CWE-95", "CWE-502"]) == "",
           "归一化：多类别通用规则应返回空串")
    expect(normalize_category("py/log-injection", ["CWE-117"]) == "log_injection",
           "归一化：log-injection 应为 log_injection")
    expect(normalize_category("llm.cwe-330.insecure-random",
                              ["CWE-330", "CWE-338"]) == "insecure_random",
           "归一化：insecure-random 应为 insecure_random")

    def _mk(tool: ToolName, rule: str, line: int, cwe: list[str]) -> Finding:
        loc = Location(file_path="x.py", start_line=line, end_line=line)
        f = Finding(id=f"{tool.value}-{rule}-{line}", tool=tool, rule_id=rule, message="m",
                    file_path="x.py", location=loc, severity=Severity.HIGH)
        f.cwe_ids = list(cwe)
        return f

    merged = dedupe_findings([_mk(ToolName.CODEQL, "py/code-injection", 10, ["CWE-94"]),
                              _mk(ToolName.SEMGREP, "python.lang.security.audit.eval-usage",
                                  10, ["CWE-95"])])
    expect(len(merged) == 1 and merged[0].metadata.get("multi_engine") is True
           and len(merged[0].metadata.get("corroboration") or []) == 2,
           "去重：同位置两引擎命中应合并并保留 corroboration")
    p1 = _mk(ToolName.PIP_AUDIT, "CVE-1", 1, [])
    p2 = _mk(ToolName.PIP_AUDIT, "CVE-2", 1, [])
    p1.file_path = p2.file_path = "req.txt"
    expect(len(dedupe_findings([p1, p2])) == 2, "去重：pip_audit 被错误折叠")

    # 8) 弱点分级：finding_kind=weakness 不计入漏洞误报率，单独统计
    weak_fp = mk(VulnerabilityStatus.FALSE_POSITIVE, ToolName.SEMGREP)
    weak_fp.metadata["finding_kind"] = "weakness"
    fpw = compute_fp_rate([weak_fp])
    expect(fpw["total_findings"] == 0 and fpw["weakness"]["total"] == 1
           and fpw["weakness"]["excluded"] == 1, "弱点分级未从漏洞误报率口径剔除")

    # 9) 角色路由：默认 triage=pool / investigator=tokenhub-glm-5.4
    from modules.llm_analysis.roles import ROLES, role_target
    expect("investigator" in ROLES and role_target("triage") == "pool",
           "角色路由默认值异常")

    # 10) Agent Memory：写入后可命中（临时目录，不污染真实缓存）
    import tempfile
    from modules.llm_analysis.memory import AgentMemory
    with tempfile.TemporaryDirectory() as td:
        mem = AgentMemory(path=Path(td) / "mem.json")
        sig = AgentMemory.finding_signature(sanitized)
        mem.put_investigation(sig, {"verdict": "true_positive", "confidence": "high"})
        mem.put_tool_result("read_file", {"path": "a.py"}, "1: x=1")
        expect(mem.get_investigation(sig) is not None, "agent 记忆：investigation 未命中")
        expect(mem.get_tool_result("read_file", {"path": "a.py"}) == "1: x=1",
               "agent 记忆：工具缓存未命中")
        # triage 记忆：同规则+同代码模式签名一致（与绝对路径无关）
        tsig = AgentMemory.triage_signature(sanitized)
        mem.put_triage(tsig, {"status": "true_positive", "confidence": "high",
                              "reason": "eval", "cwe_ids": ["CWE-95"]})
        expect(mem.get_triage(tsig) is not None and mem.stats().get("triage") == 1,
               "agent 记忆：triage 未命中")
        other = Finding(id="smoke-2", tool=ToolName.CODEQL, rule_id="r", message="m",
                        file_path="b.py", severity=Severity.HIGH,
                        location=Location(file_path="b.py", start_line=1, end_line=1,
                                          snippet="p = secure_filename(name)"))
        expect(AgentMemory.triage_signature(other) == tsig,
               "triage 记忆签名不应依赖路径")

    # 11) Agent 工具 + 循环（fake client：先调工具再给 final）
    from modules.llm_analysis.agent import FindingInvestigator, InvestigationTools
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "a.py").write_text(
            "def helper(x):\n    return eval(x)\n\ndef view(request):\n"
            "    v = request.args.get('q')\n    return helper(v)\n", encoding="utf-8")
        tools = InvestigationTools(sanitized, root)
        expect("eval" in tools.t_search_symbol("helper") or "def helper" in tools.t_search_symbol("helper"),
               "agent 工具 search_symbol 异常")
        expect("return helper(v)" in tools.t_find_callers("helper"), "agent 工具 find_callers 异常")
        expect("eval" in tools.t_find_callees("helper"), "agent 工具 find_callees 异常")

        class _FakeAgentClient:
            def __init__(self) -> None:
                self.calls = 0
            def chat_json(self, system: str, user: str) -> dict:
                self.calls += 1
                if self.calls == 1:
                    return {"action": "tool", "tool": "read_file",
                            "args": {"path": "a.py", "start": 1, "end": 10}}
                return {"action": "final", "verdict": "true_positive", "confidence": "high",
                        "reason": "eval(x) 直接执行", "cwe_ids": ["CWE-95"],
                        "evidence": ["helper 调 eval"], "codeql_verified": "confirmed"}

        inv = FindingInvestigator(_FakeAgentClient(), root, memory=None, max_steps=3)
        res = inv.investigate(sanitized)
        expect(res is not None and res.get("verdict") == "true_positive"
               and res.get("steps") == 2 and len(res.get("tool_calls") or []) == 1,
               "agent 循环（工具→final）异常")

        # 函数摘要记忆：final 时写 functions，同函数另一 finding 可复用摘要
        fmem = AgentMemory(path=Path(td) / "agent_mem.json")
        inv_m = FindingInvestigator(_FakeAgentClient(), root, memory=fmem, max_steps=3)
        res_m = inv_m.investigate(sanitized)
        expect(res_m is not None and fmem.stats().get("functions") == 1,
               "函数摘要记忆未写入")

        class _CaptureFinalClient:
            def __init__(self) -> None:
                self.prompts: list[str] = []
            def chat_json(self, system: str, user: str) -> dict:
                self.prompts.append(user)
                return {"action": "final", "verdict": "true_positive", "confidence": "high",
                        "reason": "复用摘要", "cwe_ids": ["CWE-95"]}

        cap = _CaptureFinalClient()
        other_f = Finding(id="smoke-fn-2", tool=ToolName.CODEQL, rule_id="r2", message="m",
                          file_path="a.py", severity=Severity.HIGH,
                          location=Location(file_path="a.py", start_line=1, end_line=1,
                                            snippet="p = secure_filename(name)"))
        inv2 = FindingInvestigator(cap, root, memory=fmem, max_steps=2)
        res2 = inv2.investigate(other_f)
        expect(res2 is not None and cap.prompts
               and "函数历史分析摘要" in cap.prompts[0],
               "函数摘要记忆未注入 investigator prompt")

    # 11.5) verifier 独立复核
    from modules.llm_analysis.agent import independent_verify

    class _FakeVerifier:
        def chat_json(self, system: str, user: str) -> dict:
            return {"verdict": "false_positive", "confidence": "medium",
                    "reason": "已有校验", "cwe_ids": []}

    vr = independent_verify(_FakeVerifier(), sanitized)
    expect(bool(vr) and vr.get("verdict") == "false_positive", "verifier 独立复核异常")

    # 13) token 预算估算与耗尽
    from modules.llm_analysis.budget import TokenBudget, est_tokens
    b = TokenBudget(limit=10)
    expect((not b.exceeded()) and est_tokens("a" * 20) == 10, "token 估算异常")
    b.charge_prompt("x" * 100)
    expect(b.exceeded(), "token 预算未触发")
    # 预算口径：triage 消耗不占可选阶段（agent/反馈）预算
    b2 = TokenBudget(limit=10)
    b2.charge_prompt("x" * 100)
    b2.mark_optional_start()
    expect(not b2.exceeded() and b2.optional_used() == 0, "可选阶段预算口径异常")
    b2.charge_prompt("y" * 100)
    expect(b2.exceeded(), "可选阶段预算未触发")

    # 13.5) Flask Blueprint 入口识别（路由文件本身无 Flask 实例，应定位到上级 app.py）
    from modules.dynamic_verification.entry_driver import EntryDriver
    with tempfile.TemporaryDirectory() as td:
        bp_root = Path(td) / "bp"
        (bp_root / "routes").mkdir(parents=True)
        (bp_root / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n",
                                        encoding="utf-8")
        route_file = bp_root / "routes" / "x.py"
        route_file.write_text("from flask import Blueprint\nbp = Blueprint('x', __name__)\n",
                              encoding="utf-8")
        f_bp = Finding(id="bp-1", tool=ToolName.CODEQL,
                       rule_id="r", message="m", file_path=str(route_file),
                       severity=Severity.MEDIUM,
                       location=Location(file_path=str(route_file), start_line=2, end_line=2))
        ent = EntryDriver().detect(f_bp)
        expect(ent.get("kind") == "flask"
               and str(ent.get("app_file", "")).endswith("app.py"),
               "Flask Blueprint 入口识别异常")
        flask_script = EntryDriver().build_probe_script(
            f_bp, Path("."), None, app_file=ent.get("app_file"),
            params={"q": "__OSD_CANARY_7f3a__"})
        expect("PARAMS = " in flask_script and "__OSD_CANARY_7f3a__" in flask_script
               and "_qs.update(PARAMS or {})" in flask_script,
               "Flask 探针参数注入异常")

    # 14) P4：动态反馈成功参数写入 memory（dynamic hints）
    with tempfile.TemporaryDirectory() as td:
        m2 = AgentMemory(path=Path(td) / "m.json")
        m2.put_dynamic_hint("k1", {"params": {"q": "__CAN__"}, "rounds": 1})
        h = m2.get_dynamic_hint("k1")
        expect(bool(h) and h.get("params", {}).get("q") == "__CAN__", "dynamic hint 记忆异常")

    # 12) 动态反馈 prompt 构建
    from modules.dynamic_verification.feedback import build_feedback_prompt
    sys_p, usr_p = build_feedback_prompt(
        sanitized, {"verdict": "retry_poc", "track_a": 3, "track_b": 0, "policy": 0},
        {"q": "__CAN__"}, prev_analysis="")
    expect("track_a" in usr_p and "next_params" in sys_p, "反馈闭环 prompt 构建异常")

    # 12.5) __CAN__ 占位符替换（反馈闭环/参数规划的值里嵌入占位也应替换为 canary）
    from modules.dynamic_verification.runner import _CANARY, _with_canary
    expect(_with_canary("__CAN__") == _CANARY
           and _with_canary("__CAN__' OR '1'='1") == _CANARY + "' OR '1'='1",
           "canary 占位符替换异常")

    # 15) Bandit JSON 解析（CWE / 严重度 / 弱点分级 / 去重键）
    from modules.static_analysis.parsers import parse_bandit_json
    bandit_raw = {"results": [{
        "filename": "a.py", "line_number": 7, "code": "eval(x)\n",
        "test_id": "B307", "test_name": "eval",
        "issue_severity": "MEDIUM", "issue_confidence": "HIGH",
        "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
        "issue_text": "Use of eval detected.", "more_info": "https://bandit.readthedocs.io/",
    }, {
        "filename": "a.py", "line_number": 9, "code": "password = 'x'\n",
        "test_id": "B105", "test_name": "hardcoded_password_string",
        "issue_severity": "LOW", "issue_confidence": "MEDIUM",
        "issue_cwe": {"id": 259, "link": ""}, "issue_text": "Possible hardcoded password.",
        "more_info": "",
    }]}
    bf = parse_bandit_json(bandit_raw)
    expect(len(bf) == 2 and bf[0].tool == ToolName.BANDIT
           and bf[0].cwe_ids == ["CWE-078"] and bf[0].severity == Severity.MEDIUM
           and bf[0].confidence.value == "high"
           and bf[0].rule_id == "B307:eval" and "eval(x)" in (bf[0].location.snippet or ""),
           "Bandit 解析异常")
    expect(bf[1].metadata.get("finding_kind") == "weakness", "Bandit 弱点分级未标记 B105")

    # 15.5) 外部工具解析：显式路径优先（同环境/项目 venv 回退见 resolve_tool_bin）
    from modules.static_analysis.base import resolve_tool_bin
    expect(resolve_tool_bin(sys.executable) == str(Path(sys.executable).resolve()),
           "resolve_tool_bin 显式路径解析异常")

    # 15.8) 动态证据归因：只有归属到该 Finding 的 track_b 才算确认（防止全局计数误归因）
    from modules.dynamic_verification.evidence import attribute_finding, collect_evidence
    from modules.dynamic_verification.track_a import SinkCallTracker
    from modules.dynamic_verification.track_b import TaintChecker
    from modules.dynamic_verification.policy import PolicyChecker
    ta, tb, pc = SinkCallTracker(), TaintChecker(), PolicyChecker()
    ta.record_sink("execute", ("q",), module="/workspace/app.py", line=10,
                   stack=[("/workspace/app.py", 10)])
    tb.add_canary("CANARY_X")
    tb.check_at_sink("execute", ("SELECT 'CANARY_X'",), module="/workspace/app.py", line=10,
                     stack=[("/workspace/app.py", 10)])
    ev = collect_evidence(ta, tb, pc)
    f_ev = Finding(id="ev-1", tool=ToolName.CODEQL, rule_id="py/sql-injection", message="m",
                   cwe_ids=["CWE-89"], category="sql_injection", file_path="D:/ws/app.py",
                   location=Location(file_path="D:/ws/app.py", start_line=11, end_line=11),
                   severity=Severity.HIGH)
    attr_ok = attribute_finding(f_ev, {"evidence": ev, "track_a": 1, "track_b": 1, "policy": 0})
    expect(attr_ok["matched"] and attr_ok["track_b"] == 1
           and attr_ok["attribution"] == "evidence", "动态证据归因异常")
    f_weak_ev = Finding(id="ev-2", tool=ToolName.BANDIT, rule_id="B105:hardcoded_password_string",
                        message="hardcoded", file_path="D:/ws/other.py",
                        location=Location(file_path="D:/ws/other.py", start_line=1, end_line=1),
                        severity=Severity.LOW)
    f_weak_ev.metadata["finding_kind"] = "weakness"
    attr_bad = attribute_finding(f_weak_ev, {"evidence": ev, "track_a": 1, "track_b": 1, "policy": 0})
    expect(not attr_bad["matched"], "弱点类 Finding 不应被跨类别动态证据确认")
    # 证据归因收紧：未知/不同类别不能用同文件相邻 sink 顺带确认
    f_log = Finding(id="ev-3", tool=ToolName.CODEQL, rule_id="py/log-injection",
                    message="log", cwe_ids=["CWE-117"], file_path="D:/ws/app.py",
                    location=Location(file_path="D:/ws/app.py", start_line=11, end_line=11),
                    severity=Severity.MEDIUM)
    expect(not attribute_finding(f_log, {"evidence": ev})["matched"],
           "log-injection 不应被同文件 SQL execute 证据确认")
    f_rnd = Finding(id="ev-4", tool=ToolName.SEMGREP, rule_id="llm.cwe-330.insecure-random",
                    message="random", cwe_ids=["CWE-330", "CWE-338"],
                    file_path="D:/ws/app.py",
                    location=Location(file_path="D:/ws/app.py", start_line=10, end_line=10),
                    severity=Severity.MEDIUM)
    expect(not attribute_finding(f_rnd, {"evidence": ev})["matched"],
           "insecure-random 不应被同文件 SQL execute 证据确认")
    f_multi = Finding(id="ev-6", tool=ToolName.CODEQL, rule_id="py/code-injection",
                      message="eval", cwe_ids=["CWE-94", "CWE-89"],
                      category="code_injection", file_path="D:/ws/app.py",
                      location=Location(file_path="D:/ws/app.py", start_line=11, end_line=11),
                      severity=Severity.HIGH)
    expect(not attribute_finding(f_multi, {"evidence": ev})["matched"],
           "多 CWE code-injection 不应被相邻 SQL execute 证据确认")
    # 库内 weak_hash policy 不得经路由回退归因到目标工程；目标工程同类证据仍可确认
    import tempfile
    with tempfile.TemporaryDirectory() as _td:
        _src = Path(_td) / "app.py"
        _src.write_text(
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.route('/reset-password', methods=['POST'])\n"
            "def reset():\n"
            "    import hashlib\n"
            "    return hashlib.md5(b'x').hexdigest()\n",
            encoding="utf-8")
        f_hash = Finding(id="ev-5", tool=ToolName.BANDIT, rule_id="B324:hashlib",
                         message="hashlib md5", cwe_ids=["CWE-327", "CWE-328"],
                         category="weak_crypto", file_path=str(_src),
                         location=Location(file_path=str(_src), start_line=6, end_line=6),
                         severity=Severity.MEDIUM)
        lib_ev = {"file": "/usr/local/lib/python3.11/site-packages/flask/sessions.py",
                  "line": 281, "sink": "sha1", "hits": 8, "tainted": 0, "policy": 8,
                  "policies": ["weak_hash"], "route": "/reset-password",
                  "method": "POST",
                  "frames": [[
                      "/usr/local/lib/python3.11/site-packages/flask/sessions.py", 281]]}
        expect(not attribute_finding(f_hash, {"evidence": [lib_ev]})["matched"],
               "库内 weak_hash policy 不应归因到目标工程 Finding")
        tgt_ev = {"file": "/workspace/app.py", "line": 6, "sink": "md5", "hits": 1,
                  "tainted": 1, "policy": 1, "policies": ["weak_hash"],
                  "route": "/reset-password", "method": "POST",
                  "frames": [["/workspace/app.py", 6]]}
        _a = attribute_finding(f_hash, {"evidence": [tgt_ev]})
        expect(_a["matched"] and _a["policy"] == 1 and _a["attribution"] == "evidence",
               "目标工程内 weak_hash 证据应可归因")
    # 跨线程/库内 sink（aiosqlite）：强污点证据按路由映射到处理函数，并可归因到同路由静态 Finding
    from types import SimpleNamespace
    from modules.dynamic_verification.evidence import dynamic_findings_from_evidence
    with tempfile.TemporaryDirectory() as _td2:
        _app = Path(_td2) / "app.py"
        _app.write_text(
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.route('/items/<int:item_id>', methods=['GET'])\n"
            "def item(item_id):\n"
            "    conn.execute(\"SELECT * FROM t WHERE id = ?\", (item_id,))\n"
            "    return 'ok'\n",
            encoding="utf-8")
        _acfg = SimpleNamespace(target=Path(_td2),
                                paths=SimpleNamespace(workspace_root=Path(_td2)))
        _lib_ev = {"file": "/usr/local/lib/python3.11/site-packages/aiosqlite/core.py",
                   "line": 120, "sink": "execute", "hits": 3, "tainted": 3,
                   "policy": 0, "route": "/items/1", "method": "GET",
                   "frames": [[
                       "/usr/local/lib/python3.11/site-packages/aiosqlite/core.py", 120]]}
        _async_new = dynamic_findings_from_evidence([_lib_ev], [], _acfg)
        expect(len(_async_new) == 1
               and _async_new[0].file_path == str(_app)
               and _async_new[0].location.start_line == 4
               and _async_new[0].metadata["dynamic"].get("location_kind") == "route_handler"
               and "aiosqlite" in _async_new[0].metadata["dynamic"].get("sink_file", ""),
               "库内/跨线程 sink 未按路由处理函数生成动态 Finding")
        _f_sql_route = Finding(id="lib-sql", tool=ToolName.CODEQL,
                               rule_id="py/sql-injection", message="sql",
                               cwe_ids=["CWE-89"], category="sql_injection",
                               file_path=str(_app),
                               location=Location(file_path=str(_app), start_line=5,
                                                 end_line=5),
                               severity=Severity.HIGH)
        _lib_attr = attribute_finding(_f_sql_route, {"evidence": [_lib_ev]})
        expect(_lib_attr["matched"] and _lib_attr["track_b"] == 3
               and _lib_attr["attribution"] == "library_taint_fallback",
               "库内强污点证据未归因到同路由 SQL 注入 Finding")
        expect(not dynamic_findings_from_evidence([_lib_ev], [_f_sql_route], _acfg),
               "库内证据应对同路由已有 SQL Finding 去重")
    # LLM 排除策略：低置信 FP / 凭据类 FP 降为待复核，不静默排除
    from models import ConfidenceLevel
    from modules.llm_analysis.runner import _apply_fp_review_policy
    f_cred_fp = Finding(id="fp-policy-1", tool=ToolName.BANDIT,
                        rule_id="B105:hardcoded_password_string",
                        category="hardcoded_secret", message="secret",
                        file_path="x.py", severity=Severity.MEDIUM)
    f_cred_fp.status = VulnerabilityStatus.FALSE_POSITIVE
    f_cred_fp.confidence = ConfidenceLevel.LOW
    expect(_apply_fp_review_policy(f_cred_fp)
           and f_cred_fp.status == VulnerabilityStatus.UNVERIFIED
           and f_cred_fp.metadata["llm"]["fp_policy_review"]["reason"] == "credential_category",
           "凭据类 LLM 排除应降为待复核")
    f_sql_fp = Finding(id="fp-policy-2", tool=ToolName.CODEx if False else ToolName.CODEQL,
                       rule_id="py/sql-injection", category="sql_injection",
                       message="sql", file_path="x.py", severity=Severity.HIGH)
    f_sql_fp.status = VulnerabilityStatus.FALSE_POSITIVE
    f_sql_fp.confidence = ConfidenceLevel.HIGH
    expect(not _apply_fp_review_policy(f_sql_fp)
           and f_sql_fp.status == VulnerabilityStatus.FALSE_POSITIVE,
           "高置信非凭据 FP 应保持排除")
    f_sql_med = Finding(id="fp-policy-3", tool=ToolName.CODEQL,
                        rule_id="py/sql-injection", category="sql_injection",
                        message="sql", file_path="x.py", severity=Severity.MEDIUM)
    f_sql_med.status = VulnerabilityStatus.FALSE_POSITIVE
    f_sql_med.confidence = ConfidenceLevel.MEDIUM
    expect(_apply_fp_review_policy(f_sql_med)
           and f_sql_med.status == VulnerabilityStatus.UNVERIFIED,
           "中置信 FP 应降为待复核")
    # 反序列化动态验证：从源码 cookie 读取键生成带 canary 的 pickle/yaml cookie 载荷
    import base64 as _b64
    with tempfile.TemporaryDirectory() as _td3:
        _dapp = Path(_td3) / "app.py"
        _dapp.write_text(
            "from pickle import loads\nfrom base64 import b64decode\n"
            "from flask import request\n"
            "def before_request():\n"
            "    v = request.cookies.get('preferences')\n"
            "    return loads(b64decode(v))\n",
            encoding="utf-8")
        _df = Finding(id="deser-1", tool=ToolName.CODEQL,
                      rule_id="py/unsafe-deserialization", category="deserialization",
                      cwe_ids=["CWE-502"], message="pickle", file_path=str(_dapp),
                      location=Location(file_path=str(_dapp), start_line=6, end_line=6),
                      severity=Severity.HIGH)
        _cookies = EntryDriver._deser_cookie_payloads(_df)
        _raw = _b64.b64decode(_cookies.get("preferences", "")) if _cookies else b""
        expect("preferences" in _cookies and b"__OSD_CANARY_7f3a__" in _raw,
               "反序列化 cookie 载荷未携带 canary")
        _japp = Path(_td3) / "japp.py"
        _japp.write_text(
            "from flask import request\nimport yaml\n"
            "def import_profile():\n"
            "    raw = request.get_json().get('profile_yaml', '')\n"
            "    return yaml.load(raw, Loader=yaml.Loader)\n",
            encoding="utf-8")
        _jf = Finding(id="deser-2", tool=ToolName.CODEQL,
                      rule_id="py/unsafe-deserialization", category="deserialization",
                      cwe_ids=["CWE-502"], message="yaml", file_path=str(_japp),
                      location=Location(file_path=str(_japp), start_line=5, end_line=5),
                      severity=Severity.HIGH)
        _jbody = EntryDriver._deser_json_payloads(_jf)
        expect(_jbody.get("profile_yaml") == "__OSD_CANARY_7f3a__",
               "反序列化 JSON body 载荷未按 get_json 键生成")
    from modules.dynamic_verification.import_hook import DEFAULT_ENABLED_SINKS
    expect("unsafe_load" in DEFAULT_ENABLED_SINKS,
           "yaml.unsafe_load 应默认启用动态打点")
    from modules.dynamic_verification.entry_driver import _is_flask_app_source
    expect(_is_flask_app_source(
        "import connexion\nfrom flask import jsonify\nvuln_app = connexion.App(__name__)\n"),
        "connexion.OpenAPI 包装的 Flask 应用应被识别")

    # 15.9) 动态独立发现（P1）：强证据 + 未与已有 Finding 重合 → 新增 DYNAMIC Finding
    from types import SimpleNamespace
    from modules.dynamic_verification.evidence import dynamic_findings_from_evidence
    fake_cfg = SimpleNamespace(target=Path("D:/tgt"),
                               paths=SimpleNamespace(workspace_root=Path("D:/ws")))
    ev_item = {"file": "/workspace/app.py", "line": 20, "sink": "execute", "hits": 3,
               "tainted": 1, "policy": 0, "route": "/q", "method": "GET",
               "frames": [["/workspace/app.py", 20]]}
    new_dyn = dynamic_findings_from_evidence([ev_item], [], fake_cfg)
    expect(len(new_dyn) == 1 and new_dyn[0].rule_id == "dynamic/sql_injection"
           and new_dyn[0].cwe_ids == ["CWE-89"]
           and new_dyn[0].status == VulnerabilityStatus.DYNAMIC_CONFIRMED,
           "动态独立发现未生成正确 Finding")
    exist_ev = Finding(id="ex-1", tool=ToolName.CODEQL, rule_id="py/sql-injection",
                       category="sql_injection", cwe_ids=["CWE-89"], message="m",
                       file_path=str(Path("D:/ws") / "app.py"),
                       location=Location(file_path=str(Path("D:/ws") / "app.py"),
                                         start_line=20, end_line=20),
                       severity=Severity.HIGH)
    expect(not dynamic_findings_from_evidence([ev_item], [exist_ev], fake_cfg),
           "动态独立发现未与已有 Finding 去重")
    _ev_ssrf1 = dict(ev_item, sink="get")
    _ev_ssrf2 = dict(ev_item, sink="request")
    _dup_ev = dynamic_findings_from_evidence([_ev_ssrf1, _ev_ssrf2], [], fake_cfg)
    expect(len(_dup_ev) == 1,
           "同位置同类别不同 sink 的动态独立发现应去重")
    # PoC 记录缺包桩列表；DAST XSS Finding 带 framework/entry/request 供 PoC 复用
    from modules.dynamic_verification.evidence import build_poc
    poc_d = build_poc(f_ev, {"verdict": "confirmed", "route": "/q", "method": "GET",
                             "stubbed": ["missing_pkg"]}, fake_cfg, "output/pocs/x.json")
    expect(poc_d.get("stubbed") == ["missing_pkg"] and poc_d.get("poc_kind") == "finding",
           "PoC 未记录 stubbed 模块")
    from modules.dynamic_verification.runner import _dast_xss_findings
    dast_fs = _dast_xss_findings([{"route": "/x", "method": "GET", "marker": "<m>"}],
                                 Path("D:/tgt"), "Flask", {"kind": "flask", "app_file": "a.py"})
    expect(bool(dast_fs) and dast_fs[0].metadata["dynamic"].get("framework") == "flask"
           and dast_fs[0].metadata["dynamic"]["request"]["params"]["q"] == "<m>",
           "DAST XSS Finding 缺少 PoC 所需字段")
    from modules.dynamic_verification.entry_driver import EntryDriver
    _dast_data = EntryDriver.parse_dast_full(
        '{"dast_xss":[{"route":"/x"}],"routes_tried":1}')
    _replay = {"route": "/x", "method": "GET", "params": {"q": "<m>"},
               "rule": "dast/reflected-xss", "marker": "<m>"}
    _s_dast = EntryDriver().build_dast_probe(
        {"root": "D:/tmp", "settings": "s.settings"}, ROOT, replay=_replay)
    expect(_dast_data.get("routes_tried") == 1
           and _dast_data["xss"][0]["route"] == "/x"
           and "@@REPLAY@@" not in _s_dast and "'/x'" in _s_dast,
           "DAST 单请求复验模板/输出解析异常")
    # LLM 参数清洗：拒绝伪键、自动补 canary、邮箱保留合法格式
    from modules.dynamic_verification.runner import _CANARY, _sanitize_llm_params
    sp = _sanitize_llm_params({"search": "' OR 1=1", "__path__": "x", "cookie:a": "y",
                               "email": "user@example.com", "q": "__CANARY__"})
    expect("search" in sp and sp["search"].endswith(_CANARY)
           and "__path__" not in sp and "cookie:a" not in sp
           and sp["email"] == _CANARY + "@example.com"
           and sp["q"] == _CANARY, "LLM 参数清洗异常")

    # 16) sqlite3 代理打点（C 类型不可赋值 → 包装 connect + 代理 execute）
    from modules.dynamic_verification.import_hook import SinkPatcherFinder
    from modules.dynamic_verification.track_a import SinkCallTracker
    from modules.dynamic_verification.track_b import TaintChecker
    import sqlite3
    ta, tb = SinkCallTracker(), TaintChecker()
    tb.add_canary("__OSD_SMOKE_CANARY__")
    pf = SinkPatcherFinder(ta, tb)
    pf.install()
    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (x TEXT)")
        cur = conn.cursor()
        cur.execute("SELECT * FROM t WHERE x = '__OSD_SMOKE_CANARY__'")
        expect(ta.call_count() >= 2 and tb.hit_count() >= 1, "sqlite3 SQL sink 代理打点异常")
    finally:
        pf.uninstall()

    # 17) 大工程成本控制 + 探针通用能力（FastAPI 表单/HTTP Client 打点/动态候选过滤）
    from modules.dynamic_verification.import_hook import (CARRIER_SINKS,
                                                           _is_foreign_client_call)
    expect(all(k in CARRIER_SINKS for k in (
        "httpx.AsyncClient", "httpx.Client", "requests.Session", "aiohttp.ClientSession")),
        "缺少 HTTP Client/Session 实例方法 SSRF 打点")
    _tc_cls = type("TestClient", (), {}); _tc_cls.__module__ = "starlette.testclient"
    _hc_cls = type("AsyncClient", (), {}); _hc_cls.__module__ = "httpx"
    expect(_is_foreign_client_call("request", (_tc_cls(), "/x")) is True
           and _is_foreign_client_call("request", (_hc_cls(), "/x")) is False
           and _is_foreign_client_call("request", ("https://x",)) is False,
           "TestClient 等外部 HTTP 客户端过滤异常")

    from modules.dynamic_verification.entry_driver import EntryDriver
    _loc = Location(file_path=str(ROOT / "main.py"), start_line=1, end_line=1)
    _dummy = Finding(id="smoke-probe", tool=ToolName.CODEQL, rule_id="r", message="m",
                     file_path=str(ROOT / "main.py"), severity=Severity.HIGH,
                     location=_loc, metadata={})
    _fast = EntryDriver().build_fastapi_probe(
        _dummy, ROOT, {"kind": "fastapi", "root": str(ROOT),
                       "app_file": str(ROOT / "main.py")})
    try:
        compile(_fast, "smoke_fastapi_probe.py", "exec")
        _fast_ok = True
    except SyntaxError:
        _fast_ok = False
    expect(_fast_ok and 'base_url="http://localhost"' in _fast
           and '_rq_kind = "form"' in _fast and "http://127.0.0.1:1/" in _fast
           and '_client.__enter__()' in _fast, "FastAPI 探针表单/URL/lifespan 模板异常")
    _flask = EntryDriver().build_probe_script(
        _dummy, ROOT, ROOT, app_file=str(ROOT / "main.py"))
    try:
        compile(_flask, "smoke_flask_probe.py", "exec")
        _flask_ok = True
    except SyntaxError:
        _flask_ok = False
    expect(_flask_ok and "_JSON_DEFAULT" in _flask and "_form_hit" in _flask
           and '_do_call(_m, _path, "json", _jbd, _hdrs)' in _flask,
           "Flask 探针 JSON 回退模板异常")

    from modules.dynamic_verification.runner import select_candidates
    _mkf = lambda _id, _cat, _kw=None: Finding(  # noqa: E731
        id=_id, tool=ToolName.CODEQL, rule_id="r", message="m", file_path="a.py",
        location=Location(file_path="a.py", start_line=1, end_line=1),
        severity=Severity.HIGH, category=_cat, metadata=_kw or {})
    _cand = select_candidates([
        _mkf("cmd", "cmd_injection"), _mkf("log", "log_injection"),
        _mkf("weak", "cmd_injection", {"finding_kind": "weakness"}),
        _mkf("ssrf", "ssrf")])
    _cand_ids = {f.id for f in _cand}
    expect(_cand_ids == {"cmd", "ssrf"}, f"动态候选过滤异常：{sorted(_cand_ids)}")

    from modules.dynamic_verification.evidence import (_DYNAMIC_SINK_CWE,
                                                       dynamic_findings_from_evidence)
    expect("weak_hash" not in _DYNAMIC_SINK_CWE, "动态独立发现不应产出 weak_hash")
    _ev = {"file": "/workspace/test_smoke_dynamic.py", "line": 10, "sink": "Popen",
           "route": "/a", "method": "POST", "hits": 1, "tainted": 1,
           "policy": 0, "frames": []}
    _cfg = Config(target=ROOT)
    _newdyn = dynamic_findings_from_evidence([_ev, {**_ev, "route": "/b"}], [], _cfg)
    expect(len(_newdyn) == 1 and _newdyn[0].rule_id == "dynamic/cmd_injection",
           f"动态独立发现按 (file,line,cat) 去重异常：{len(_newdyn)}")

    import argparse
    import os
    _old_env = os.environ.get("OPENSOFT_PROVISION_TIMEOUT")
    os.environ["OPENSOFT_PROVISION_TIMEOUT"] = "77"
    try:
        from config import ConfigLoader
        _args = argparse.Namespace(
            target=str(ROOT), fix_suggest=False, skip_dynamic=False, skip_llm=False,
            attempt_dynamic=True, no_dast=False, include_excluded=False,
            scan_dirs=None, log_level="INFO")
        _cfg_env = ConfigLoader.load_from_args(_args)
    finally:
        if _old_env is None:
            os.environ.pop("OPENSOFT_PROVISION_TIMEOUT", None)
        else:
            os.environ["OPENSOFT_PROVISION_TIMEOUT"] = _old_env
    expect(_cfg_env.dynamic_provision_timeout == 77
           and Config().dynamic_provision_timeout == 120,
           "供给超时环境变量/默认值异常")

    from types import SimpleNamespace as _NS
    from modules.context_enrichment.runner import _enrich_routes
    _rf = Finding(id="smoke-route", tool=ToolName.CODEQL, rule_id="r", message="m",
                  file_path="a.py", severity=Severity.HIGH,
                  location=Location(file_path="a.py", start_line=1, end_line=1),
                  metadata={})
    _routes = [_NS(http_methods=["GET"], path=f"/p{i}", handler_function=f"h{i}")
               for i in range(50)]
    _enrich_routes(_rf, None, {Path("a.py"): _routes})
    expect(len(_rf.metadata.get("route_summary") or []) == 30
           and _rf.metadata.get("route_total") == 50,
           "路由摘要上限/总数统计异常")

    print(f"[smoke] 关键函数断言：{total - len(failures)}/{total} 通过")
    return failures


def main() -> int:
    """入口：跑完全部检查并汇总。

    :return: 进程退出码（0=通过）。
    """
    failures = check_imports() + check_key_functions()
    if failures:
        print("\n[smoke] 失败项：")
        for item in failures:
            print("  -", item)
        return 1
    print("[smoke] 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
