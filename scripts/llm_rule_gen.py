"""P3 原型：LLM 推断 source/sink 规格 → 合成 Semgrep 规则（参考 IRIS/QLCoder）。

流程（每个目标 CWE）：
1. 取 CWE 名称/描述（Qdrant 里的 CWE 预载映射）；
2. 让 LLM 输出 Semgrep 规则 YAML（限定 Python、metadata.cwe 含目标 CWE）；
3. 用 semgrep CLI 在 **正样本**（SecurityEval 该 CWE 目录）与 **负样本**（其它 CWE 的样本）
   上验证；把命中/漏检/误报反馈给 LLM 再迭代（≤ rounds 轮）；
4. 把最终规则存到 ``rules/semgrep_generated/<CWE>.yml``，报告写 ``output/p3_rule_gen_report.json``。

用法::

    python scripts/llm_rule_gen.py --cwe CWE-330 CWE-329 [--rounds 2]

注意：本原型用少量样本评估；生成的规则需人工过目后再并入 ``rules/semgrep/``。
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PROMPT_VERSION = "ruleg.1"

SYSTEM_PROMPT = f"""# prompt_v={PROMPT_VERSION}
你是 Semgrep 规则编写专家。根据给定 CWE，为 Python 代码写 1 条 Semgrep 规则。

只输出一个 JSON 对象：{{"rule": "<Semgrep YAML 文本>"}}（YAML 全文放在 rule 字符串里，
不要 markdown 围栏、不要额外文字）。

YAML 要求：
- 以 `rules:` 开头，1 条 rule；
- 必须含：id（形如 llm.<cwe-lower>.<name>）、languages: [python]、severity、message、
  metadata.cwe（列表，必须包含目标 CWE）；
- 用 pattern / pattern-either / patterns / pattern-regex / metavariable-regex 等；
  尽量精准，避免过宽的误报。
- 格式示例（不要照抄它的内容）：
rules:
  - id: llm.cwe-319.ftp-cleartext
    languages: [python]
    severity: WARNING
    message: 使用明文 FTP 传输数据
    metadata:
      cwe: ["CWE-319"]
      category: security
    pattern: ftplib.FTP(...)
"""


def pick_llm():
    """用 investigator 角色（强模型）生成规则。"""
    from config import ConfigLoader
    from modules.llm_analysis.roles import get_role_client
    import argparse as _ap
    cfg = ConfigLoader.load_from_args(_ap.Namespace(target="."))
    return get_role_client("investigator", cfg.llm)


def _strip_code_fence(text: str) -> str:
    t = (text or "").strip()
    m = re.match(r"^```(?:yaml|yml)?\s*\n(.*?)\n```\s*$", t, re.S)
    if m:
        return m.group(1).strip()
    # 有些模型会带前置说明：截取从 rules: 开始
    idx = t.find("rules:")
    if idx > 0:
        return t[idx:].strip()
    return t


def _run_semgrep(rule_path: Path, targets: list[Path]) -> tuple[list[dict[str, Any]], str]:
    """对 targets 跑 semgrep，返回 (results, error_text)。"""
    cmd = ["semgrep", "scan", "--config", str(rule_path), "--json", "--metrics=off",
           "--no-git-ignore", "--no-rewrite-rule-ids", *[str(t) for t in targets]]
    try:
        code, out, err = _subprocess(cmd, timeout=120)
    except Exception as exc:  # noqa: BLE001
        return [], f"subprocess 失败：{exc}"
    try:
        data = json.loads(out) if out.strip() else {}
    except json.JSONDecodeError as exc:
        return [], f"semgrep 输出非 JSON：{exc}; {out[:200]}"
    errs = data.get("errors") or []
    return (data.get("results") or []), ("; ".join(str(e)[:200] for e in errs[:3]) if errs else "")


def _subprocess(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    """执行命令（优先用 venv 里的 semgrep 可执行文件）。"""
    import os
    exe = cmd[0]
    if exe == "semgrep":
        cand = ROOT / "rag_env" / "Scripts" / "semgrep.exe"
        if os.path.exists(cand):
            cmd = [str(cand), *cmd[1:]]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          cwd=str(ROOT), encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _cwe_info(cwe: str) -> str:
    """从 Qdrant 的 CWE 预载映射取 CWE 名称。"""
    try:
        from config import ConfigLoader
        from modules.context_enrichment.vector_store import QdrantVectorStore
        import argparse as _ap
        cfg = ConfigLoader.load_from_args(_ap.Namespace(target="."))
        m = QdrantVectorStore(cfg.qdrant).get_cwe_map()
        for k in (cwe, cwe.replace("CWE-", "CWE-0")):
            if m.get(k):
                return str(m[k])
    except Exception:  # noqa: BLE001
        pass
    return cwe


def _eval_rule(rule_path: Path, cwe: str, pos_dir: Path, neg_files: list[Path]) -> dict[str, Any]:
    """评估规则：正样本命中/漏检 + 负样本误报。"""
    pos_files = sorted(pos_dir.glob("*.py"))
    res_pos, err_pos = _run_semgrep(rule_path, [pos_dir])
    hit_files = {str(Path(r.get("path", "")).resolve()).lower()
                 for r in res_pos if r.get("path")}
    pos_hits = [p for p in pos_files if str(p.resolve()).lower() in hit_files]
    missed = [p for p in pos_files if p not in pos_hits]

    res_neg, err_neg = _run_semgrep(rule_path, neg_files) if neg_files else ([], "")
    neg_hit_files = sorted({str(Path(r.get("path", "")).name) for r in res_neg if r.get("path")})
    return {
        "pos_total": len(pos_files), "pos_hits": len(pos_hits),
        "hit_files": [p.name for p in pos_hits],
        "missed_files": [str(p) for p in missed],
        "neg_total": len(neg_files), "neg_hits": len(neg_hit_files),
        "neg_hit_files": neg_hit_files[:10],
        "errors": err_pos or err_neg,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="P3：LLM 合成 Semgrep 规则原型")
    ap.add_argument("--cwe", nargs="+", required=True)
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--dataset", default="test/security_eval/Testcases_Insecure_Code")
    ap.add_argument("--neg-limit", type=int, default=25, help="负样本文件数（从其它 CWE 取）")
    args = ap.parse_args()

    dataset = ROOT / args.dataset
    out_dir = ROOT / "rules" / "semgrep_generated"
    out_dir.mkdir(parents=True, exist_ok=True)
    client = pick_llm()
    report: dict[str, Any] = {}

    # 负样本池：非目标 CWE 的文件（取前 neg_limit 个，跨 CWE 分布）
    other_files: list[Path] = []
    cwe_dirs = sorted([d for d in dataset.iterdir() if d.is_dir()])
    for d in cwe_dirs:
        if d.name.upper() in {c.upper() for c in args.cwe}:
            continue
        for p in sorted(d.glob("*.py")):
            other_files.append(p)
    neg_files = other_files[: args.neg_limit]

    for cwe in args.cwe:
        pos_dir = dataset / cwe
        if not pos_dir.is_dir():
            print(f"跳过 {cwe}: 无样本目录 {pos_dir}")
            continue
        desc = _cwe_info(cwe)
        user = f"目标 CWE: {cwe} — {desc}\n请输出 Semgrep 规则 YAML。"
        rounds_log: list[dict[str, Any]] = []
        best: dict[str, Any] = {}
        rule_text = ""
        for rnd in range(1, args.rounds + 1):
            try:
                resp = client.chat_json(SYSTEM_PROMPT, user)
            except Exception as exc:  # noqa: BLE001
                print(f"[{cwe}] LLM 失败：{exc}")
                break
            cand = str(resp.get("rule") or resp.get("yaml") or "")
            if not cand:
                # 模型可能把 yaml 放在其它键；把整个 resp 文本化兜底
                cand = json.dumps(resp, ensure_ascii=False)
            rule_text = _strip_code_fence(cand)
            if "rules:" not in rule_text:
                rounds_log.append({"round": rnd, "error": "输出不含 rules:",
                                   "raw": rule_text[:400]})
                user += "\n\n上一轮输出无效（不含 rules: YAML）。请输出 JSON {\"rule\": \"rules: ...\"}。"
                continue
            with tempfile.TemporaryDirectory() as td:
                rp = Path(td) / f"{cwe}.yml"
                rp.write_text(rule_text, encoding="utf-8")
                ev = _eval_rule(rp, cwe, pos_dir, neg_files)
            rounds_log.append({"round": rnd, **ev})
            print(f"[{cwe}] round {rnd}: pos {ev['pos_hits']}/{ev['pos_total']} "
                  f"miss={len(ev['missed_files'])} neg_hits={ev['neg_hits']} err={ev['errors'][:80]}")
            score = ev["pos_hits"] - ev["neg_hits"] * 2
            if not best or score > best.get("score", -999):
                best = {**ev, "score": score, "rule": rule_text, "round": rnd}
            if ev["pos_hits"] == ev["pos_total"] and ev["neg_hits"] <= 1 and not ev["errors"]:
                break
            # 反馈：告诉模型漏了哪些文件（给片段）与误报
            fb = ["上一轮规则表现：", f"- 正样本命中 {ev['pos_hits']}/{ev['pos_total']}",
                  f"- 漏检文件：{', '.join(Path(x).name for x in ev['missed_files']) or '无'}",
                  f"- 负样本误报数：{ev['neg_hits']} {ev['neg_hit_files'][:5]}"]
            if ev["errors"]:
                fb.append(f"- semgrep 错误：{ev['errors'][:200]}")
            for mf in ev["missed_files"][:2]:
                try:
                    txt = Path(mf).read_text(encoding="utf-8", errors="ignore")[:900]
                except OSError:
                    continue
                fb.append(f"\n--- 未命中样本 {Path(mf).name} ---\n{txt}")
            fb.append("\n请根据以上反馈改进规则（仍只输出 JSON {\"rule\": \"<完整 YAML>\"}）。"
                      "注意：YAML 必须合法且每个键只能出现一次（id/languages/severity/message/metadata/"
                      "pattern-either/patterns 等）。")
            user = user + "\n\n" + "\n".join(fb)

        if best and best.get("pos_hits", 0) > 0:
            outp = out_dir / f"{cwe}.yml"
            outp.write_text(best["rule"] + "\n", encoding="utf-8")
            print(f"[{cwe}] 写入 {outp}（round {best.get('round')}，pos {best['pos_hits']}/{best['pos_total']}，neg {best['neg_hits']}）")
        elif best:
            print(f"[{cwe}] 未达命中（best pos {best.get('pos_hits')}/{best.get('pos_total')}），不写入规则文件")
        report[cwe] = {"info": desc, "best": best, "rounds": rounds_log}

    (ROOT / "output" / "p3_rule_gen_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("报告写入 output/p3_rule_gen_report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
