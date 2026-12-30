"""人工反馈回灌：把人工复核结论写回 TP/FP 知识库（研判闭环「越用越准」）。

用法::

    python scripts/apply_review.py --findings output/final_report.json \
        --reviews reviews.json [--out output/reviewed_findings.json] [--no-kb]

``reviews.json`` 格式（列表）::

    [
      {"finding_id": "CODEQL@...", "verdict": "fp", "reason": "已有白名单校验"},
      {"finding_id": "SEMGREP@...", "verdict": "tp", "reason": "确认可达"}
    ]

- ``verdict``: ``tp`` / ``true_positive`` / ``漏洞`` → 写 TP 集合（vuln_features）；
  ``fp`` / ``false_positive`` / ``误报`` → 写 FP 集合（fp_features）。
- 回写后，下次研判相似代码时会通过 ``search_prior`` 被检索到、作为先验提示。
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config import ConfigLoader  # noqa: E402
from models import Finding, VulnerabilityStatus  # noqa: E402


def _norm_verdict(v: Any) -> Optional[str]:
    s = str(v or "").strip().lower()
    if s in ("tp", "true_positive", "漏洞", "真"):
        return "tp"
    if s in ("fp", "false_positive", "误报", "假"):
        return "fp"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="把人工复核结论写回 TP/FP 知识库")
    ap.add_argument("--findings", default="output/final_report.json")
    ap.add_argument("--reviews", required=True, help="人工标注 JSON 文件")
    ap.add_argument("--out", default="", help="把更新后的 findings 写到该路径（可选）")
    ap.add_argument("--no-kb", action="store_true", help="不写 Qdrant 知识库（仅更新 findings）")
    args = ap.parse_args()

    findings_raw = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    items = findings_raw.get("findings") if isinstance(findings_raw, dict) else findings_raw
    findings: list[Finding] = [Finding.from_dict(x) for x in (items or []) if isinstance(x, dict)]
    by_id = {f.id: f for f in findings}

    reviews = json.loads(Path(args.reviews).read_text(encoding="utf-8"))
    if isinstance(reviews, dict):
        reviews = reviews.get("reviews") or []

    kb = None
    if not args.no_kb:
        try:
            from config import ConfigLoader as _CL
            cfg = _CL.load_from_args(argparse.Namespace(target=".", fix_suggest=False))
            from modules.llm_analysis.knowledge_base import VulnerabilityKB
            kb = VulnerabilityKB(cfg.qdrant)
            kb.ensure_collection()
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] Qdrant 知识库不可用，仅更新 findings：{exc}")
            kb = None

    updated = written = missed = 0
    for r in reviews:
        fid = str(r.get("finding_id") or "")
        verdict = _norm_verdict(r.get("verdict"))
        f = by_id.get(fid)
        if f is None or verdict is None:
            missed += 1
            continue
        now = datetime.now().isoformat(timespec="seconds")
        f.metadata["review"] = {"verdict": verdict, "reason": str(r.get("reason") or ""),
                                "reviewed_at": now}
        if verdict == "fp":
            f.status = VulnerabilityStatus.FALSE_POSITIVE
            f.metadata["test_status"] = "false_positive"
            if kb is not None:
                kb.store_fp(f)          # 写 fp_features
        else:
            f.status = VulnerabilityStatus.TRUE_POSITIVE
            f.metadata["test_status"] = "confirmed"
            f.metadata["confirmed_by"] = "manual_review"
            if kb is not None:
                kb.store_confirmed(f)   # 写 vuln_features（要求 test_status=confirmed）
        updated += 1
        if kb is not None:
            written += 1

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(findings_raw, dict):
            findings_raw["findings"] = [f.to_dict() for f in findings]
        else:
            findings_raw = [f.to_dict() for f in findings]
        out.write_text(json.dumps(findings_raw, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"已写出：{out}")
    print(f"人工反馈处理完成：updated={updated} kb_written={written} skipped={missed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
