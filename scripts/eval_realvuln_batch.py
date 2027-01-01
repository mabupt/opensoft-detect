"""Real-Vuln-Benchmark 批量评测：一条命令输出各项目 static / verified / dynamic 对比表。

约定目录（均可通过参数覆盖）::

    <gt-dir>/<repo>.json                  ground-truth（repo 名以文件 stem 为准）
    <repo-dir>/<repo>/                    被测项目源码根
    <work-dir>/static/<repo>.findings.json        模块1 产物（静态）
    <work-dir>/full/<repo>.verified.json          模块3 产物（LLM/Agent 研判后）
    <work-dir>/full/<repo>.dynamic.json           模块4 产物（动态验证后，可选）

各阶段复用 :func:`scripts.eval_realvuln.evaluate` 的匹配口径（文件+CWE+行号±10、
FP traps、F3 9:1）；缺失的产物自动跳过该阶段。可选 ``--json`` 输出机器可读结果。

用法::

    python scripts/eval_realvuln_batch.py \
        --gt-dir output/vuln_bench/gt --repo-dir test/real_vuln_bench \
        --work-dir output/vuln_bench
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.eval_realvuln import CORE_CLASSES, evaluate  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="RealVuln 批量评测（static/verified/dynamic 对比）")
    ap.add_argument("--gt-dir", default="output/vuln_bench/gt")
    ap.add_argument("--repo-dir", default="test/real_vuln_bench")
    ap.add_argument("--work-dir", default="output/vuln_bench")
    ap.add_argument("--json", default="", help="把结果写入该 JSON 文件")
    ap.add_argument("--scope", choices=["all", "core"], default="all",
                    help="core=只评闭环主攻类别（注入/反序列化/SSTI/弱加密/XSS）")
    args = ap.parse_args()

    gt_dir = ROOT / args.gt_dir
    repo_dir = ROOT / args.repo_dir
    work_dir = ROOT / args.work_dir
    reports: dict[str, dict] = {}
    _classes = sorted(CORE_CLASSES) if args.scope == "core" else None
    _suffix = "/core" if _classes else ""
    header = f"{'repo':<38} {'stage':<9} {'find':>4} {'TP':>3} {'FN':>3} {'FP':>3} {'trap':>4} {'P':>5} {'R':>5} {'F3':>5}"
    print(header)
    print("-" * len(header))
    for gt_path in sorted(gt_dir.glob("*.json")):
        repo = gt_path.stem
        root = repo_dir / repo
        if not root.is_dir():
            print(f"{repo:<38} (跳过：无源码目录 {root})")
            continue
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
        stages = {
            "static": work_dir / "static" / f"{repo}.findings.json",
            "verified": work_dir / "full" / f"{repo}.verified.json",
            "dynamic": work_dir / "full" / f"{repo}.dynamic.json",
        }
        reports[repo] = {}
        for stage, path in stages.items():
            if not path.is_file():
                continue
            raw = json.loads(path.read_text(encoding="utf-8"))
            res = evaluate(gt, root, raw, classes=_classes)
            items = raw.get("findings", raw) if isinstance(raw, dict) else raw
            if stage == "dynamic":
                dyn_only = [f for f in items
                            if str(f.get("rule_id", "")).startswith("dynamic/")]
                res["dynamic_confirmed"] = sum(
                    1 for f in items
                    if (f.get("metadata") or {}).get("dynamic", {}).get("verdict") == "confirmed"
                    or str(f.get("status")) == "dynamic_confirmed")
                res["dynamic_only_total"] = len(dyn_only)
                res["dynamic_only_tp"] = evaluate(gt, root, dyn_only, classes=_classes)["tp"] if dyn_only else 0
            reports[repo][stage] = res
            _slabel = (stage + _suffix)[:12]
            print(f"{repo:<38} {_slabel:<12} {res['findings_total']:>4} {res['tp']:>3} "
                  f"{res['fn']:>3} {res['fp']:>3} {res['fp_trap']:>4} "
                  f"{res['precision']:>5.3f} {res['recall']:>5.3f} {res['f3_score']:>5.1f}")
            if stage == "dynamic" and (res.get("dynamic_confirmed") or res.get("dynamic_only_total")):
                print(f"{'':<38} {'  ↳dyn':<9} confirmed={res['dynamic_confirmed']} "
                      f"dynamic_only={res['dynamic_only_total']} "
                      f"(TP={res['dynamic_only_tp']})")
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(reports, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n结果写入：{out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
