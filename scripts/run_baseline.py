"""RealVuln 标准基线：按选定项目顺序跑全链路，保存产物 + 双口径/core 评测 + PoC 复验。

用法::

    python scripts/run_baseline.py [--work-dir output/vuln_bench/std3]

产物：<work-dir>/<repo>.*（log/findings/verified/dynamic/report）、<work-dir>/pocs/<repo>/、
<work-dir>/baseline.json（raw/final/core + 动态确认 + PoC 复验结果）、<work-dir>/baseline.md。
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.eval_realvuln import CORE_CLASSES, evaluate  # noqa: E402
from scripts.verify_poc import verify_one  # noqa: E402

REPOS: list[str] = [
    "realvuln-dvblab",
    "realvuln-threatbyte",
    "realvuln-pythonssti",
    "realvuln-python-insecure-app",
    "realvuln-extremely-vulnerable-flask-app",
    "realvuln-damn-vulnerable-flask-application",
    "realvuln-intentionally-vulnerable-python-application",
    "realvuln-vampi",
    "realvuln-dsvpwa",
    "realvuln-vulpy",
]


def _eval_block(gt: dict[str, Any], root: Path, raw: dict[str, Any],
                classes: list[str] | None,
                include_excluded: bool = False) -> dict[str, Any]:
    r = evaluate(gt, root, raw, classes=classes, include_excluded=include_excluded)
    return {k: r[k] for k in (
        "findings_total", "tp", "fn", "fp", "fp_trap", "precision", "recall",
        "f3_score", "matched_gt_ids", "missed_by_class", "trap_hits_by_class")}


def main() -> int:
    ap = argparse.ArgumentParser(description="运行 RealVuln 标准基线")
    ap.add_argument("--work-dir", default="output/vuln_bench/std3")
    ap.add_argument("--repos", nargs="*", default=None)
    ap.add_argument("--no-verify-poc", action="store_true")
    args = ap.parse_args()
    out = ROOT / args.work_dir
    out.mkdir(parents=True, exist_ok=True)
    repos = args.repos or REPOS
    baseline: dict[str, Any] = {}
    if (out / "baseline.json").is_file():
        try:
            baseline.update(json.loads((out / "baseline.json").read_text(encoding="utf-8")))
        except Exception:  # noqa: BLE001
            pass
    for name in repos:
        tgt = ROOT / "test" / "real_vuln_bench" / name
        gt_path = ROOT / "output" / "vuln_bench" / "gt" / f"{name}.json"
        print(f"=== {name}", flush=True)
        if not tgt.is_dir() or not gt_path.is_file():
            print("  SKIP missing source/gt", flush=True)
            continue
        logp = out / f"{name}.log"
        t = time.time()
        with open(logp, "w", encoding="utf-8") as lf:
            rc = subprocess.call(
                [sys.executable, "main.py", "--target", str(tgt), "--attempt-dynamic"],
                stdout=lf, stderr=subprocess.STDOUT, cwd=str(ROOT))
        elapsed = round(time.time() - t, 1)
        print(f"  rc={rc} sec={elapsed}", flush=True)
        for src, dst in [("findings.json", "findings.json"),
                         ("enriched_findings.json", "enriched.json"),
                         ("verified_findings.json", "verified.json"),
                         ("dynamic_findings.json", "dynamic.json"),
                         ("final_report.json", "report.json")]:
            sp = ROOT / "output" / src
            if sp.exists():
                shutil.copy(sp, out / f"{name}.{dst}")
        pocs_dir = ROOT / "output" / "pocs"
        if pocs_dir.is_dir():
            dst_p = out / "pocs" / name
            if dst_p.exists():
                shutil.rmtree(dst_p)
            shutil.copytree(pocs_dir, dst_p)
        rec: dict[str, Any] = {"rc": rc, "elapsed_s": elapsed}
        report_path = out / f"{name}.report.json"
        if rc == 0 and report_path.exists():
            gt = json.loads(gt_path.read_text(encoding="utf-8"))
            raw = json.loads(report_path.read_text(encoding="utf-8"))
            rec["raw"] = _eval_block(gt, tgt, raw, None, include_excluded=True)
            rec["final"] = _eval_block(gt, tgt, raw, None)
            rec["core"] = _eval_block(gt, tgt, raw, sorted(CORE_CLASSES))
            dyn_path = out / f"{name}.dynamic.json"
            if dyn_path.exists():
                dyn = json.loads(dyn_path.read_text(encoding="utf-8"))
                rec["dynamic_summary"] = dyn.get("dynamic_summary")
                rec["dynamic_feedback"] = dyn.get("dynamic_feedback")
                confs = [f for f in dyn.get("findings", [])
                         if f.get("status") == "dynamic_confirmed"]
                rec["dynamic_confirmed_rules"] = [
                    {"rule_id": f.get("rule_id"), "category": f.get("category"),
                     "file": f.get("file_path"),
                     "line": (f.get("location") or {}).get("start_line")}
                    for f in confs]
                # PoC 批量复验（独立沙箱单请求重放）
                if not args.no_verify_poc:
                    vres = []
                    for f in confs:
                        dy = (f.get("metadata") or {}).get("dynamic") or {}
                        poc_rel = str(dy.get("poc_file") or "")
                        poc_path = ROOT / poc_rel if poc_rel else None
                        if poc_path is None or not poc_path.is_file():
                            # 动态独立发现的 poc_file 可能相对于 repo root；兜底查目录
                            pid = str(f.get("id") or "")
                            cands = list((out / "pocs" / name).glob("*.json"))
                            poc_path = None
                            for c in cands:
                                if c.name == "index.json":
                                    continue
                                try:
                                    if json.loads(c.read_text(encoding="utf-8")).get("finding_id") == pid:
                                        poc_path = c
                                        break
                                except Exception:
                                    continue
                        if poc_path is None or not poc_path.is_file():
                            vres.append({"finding_id": f.get("id"), "passed": False,
                                         "reason": "PoC 文件缺失"})
                            continue
                        try:
                            vr = verify_one(poc_path)
                        except Exception as exc:  # noqa: BLE001
                            vr = {"passed": False, "reason": f"verify 异常: {exc}"}
                        vres.append({"finding_id": f.get("id"),
                                     "rule_id": f.get("rule_id"),
                                     "category": f.get("category"),
                                     "poc": str(poc_path.relative_to(ROOT)),
                                     "passed": vr.get("passed"),
                                     "reason": str(vr.get("reason") or "")[:200]})
                    rec["poc_verify"] = vres
                    rec["poc_verify_passed"] = sum(1 for v in vres if v.get("passed") is True)
                    rec["poc_verify_total"] = len(vres)
                    print(f"  POC_VERIFY {rec['poc_verify_passed']}/{rec['poc_verify_total']}", flush=True)
            print("  EVAL final", {k: rec["final"][k] for k in (
                "tp", "fn", "fp", "fp_trap", "precision", "recall", "f3_score")}, flush=True)
            print("  EVAL core", {k: rec["core"][k] for k in (
                "tp", "fn", "fp", "precision", "recall", "f3_score")}, flush=True)
            print("  DYN", rec.get("dynamic_summary"), flush=True)
        baseline[name] = rec
        (out / "baseline.json").write_text(
            json.dumps(baseline, ensure_ascii=False, indent=2), encoding="utf-8")
    # Markdown 汇总
    lines = ["# RealVuln 标准基线", "",
             "| 项目 | final TP/FN/FP | final F3 | core TP/FN/FP | core F3 | 动态 confirmed | PoC 复验 |",
             "|---|---:|---:|---|---:|---|---:|"]
    for name, rec in baseline.items():
        fin = rec.get("final") or {}
        core = rec.get("core") or {}
        dyn = rec.get("dynamic_summary") or {}
        pv = f"{rec.get('poc_verify_passed', 0)}/{rec.get('poc_verify_total', 0)}" \
            if rec.get("poc_verify_total") is not None else "-"
        lines.append(
            f"| {name} | {fin.get('tp')}/{fin.get('fn')}/{fin.get('fp')} | {fin.get('f3_score')} | "
            f"{core.get('tp')}/{core.get('fn')}/{core.get('fp')} | {core.get('f3_score')} | "
            f"{dyn.get('confirmed', 0)} | {pv} |")
    (out / "baseline.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("ALL_DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
