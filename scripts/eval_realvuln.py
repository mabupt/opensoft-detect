"""Real-Vuln-Benchmark 口径评测（文件 + CWE + 行号容差 ±10，含 FP traps）。

参考 kolega-ai/Real-Vuln-Benchmark 的 scorer/matcher.py：
- 命中条件：相对路径一致、finding 的 CWE 与 GT ``acceptable_cwes`` 有交集、
  行号落在 GT 区间 [start_line-10, end_line+10]（或 ``acceptable_locations``）；
- 每条 GT 与每条 finding 最多一对一匹配（先匹配 is_vulnerable=true 的漏洞，再匹配陷阱）；
- TP = 命中漏洞 GT；FN = 未命中的漏洞 GT；FP = 命中陷阱的 finding + 未匹配任何 GT 的 finding；
  TN = 未被命中的陷阱；
- 排除 non_scoring GT（scoring == "non_scoring"）；默认排除 pip_audit 依赖类 finding；
- 指标：precision / recall / F3（β=3，召回加权 9:1）。

用法::

    python scripts/eval_realvuln.py --gt output/vuln_bench/gt/realvuln-vfapi.json \
        --root test/real_vuln_bench/realvuln-vfapi --findings output/findings.json \
        [--out output/vuln_bench/eval.json]
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional

LINE_TOL = 10

#: 项目“走深”主攻的可由静态+动态证据闭环的漏洞类别（用于 --scope core 子集评测）
CORE_CLASSES: frozenset[str] = frozenset({
    "sql_injection", "command_injection", "code_injection", "path_traversal",
    "ssrf", "xxe", "insecure_deserialization", "server_side_template_injection",
    "ssti", "weak_cryptography", "weak_hash", "weak_prng", "insecure_randomness",
    "xss", "reflected_xss", "stored_xss", "dom_xss",
})
CORE_CWES: frozenset[str] = frozenset({
    "CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-95", "CWE-22", "CWE-23", "CWE-36",
    "CWE-918", "CWE-611", "CWE-827", "CWE-502", "CWE-1336", "CWE-327", "CWE-328",
    "CWE-916", "CWE-759", "CWE-330", "CWE-338", "CWE-79", "CWE-80",
})


def canon_cwe(value: str) -> str:
    m = re.search(r"CWE[-_ ]?0*(\d+)", str(value or ""), re.I)
    return f"CWE-{int(m.group(1))}" if m else str(value or "").upper()


def _norm_rel(path: str, root: Path) -> str:
    p = Path(str(path or ""))
    try:
        if p.is_absolute():
            p = p.resolve().relative_to(root.resolve())
    except Exception:  # noqa: BLE001
        pass
    return p.as_posix().lstrip("./").replace("\\", "/")


def _within(line: int, start: Any, end: Any) -> bool:
    try:
        s = int(start)
    except (TypeError, ValueError):
        return True
    try:
        e = int(end) if end is not None else s
    except (TypeError, ValueError):
        e = s
    return s - LINE_TOL <= line <= e + LINE_TOL


def _matches(finding: dict[str, Any], rel: str, line: int, cwes: set[str],
             entry: dict[str, Any]) -> bool:
    if not (cwes & {canon_cwe(c) for c in entry.get("acceptable_cwes") or []}):
        return False
    loc = entry.get("location") or {}
    if rel == _norm_rel(entry.get("file", ""), Path(".")) and _within(
            line, loc.get("start_line"), loc.get("end_line")):
        return True
    for aloc in entry.get("acceptable_locations") or []:
        if rel == _norm_rel(aloc.get("file", ""), Path(".")) and _within(
                line, aloc.get("start_line"), aloc.get("end_line")):
            return True
    return False


def evaluate(gt: dict[str, Any], root: Path, findings_raw: Any,
             include_deps: bool = False,
             include_excluded: bool = False,
             classes: Optional[Iterable[str]] = None) -> dict[str, Any]:
    items: list[dict[str, Any]] = findings_raw.get("findings", findings_raw) \
        if isinstance(findings_raw, dict) else findings_raw
    scope: Optional[set[str]] = set(classes) if classes else None
    findings: list[dict[str, Any]] = []
    for f in items:
        if not include_deps and str(f.get("tool", "")).lower() == "pip_audit":
            continue
        # 最终报告中的 LLM/动态排除项（excluded / false_positive）不计入预测，除非显式要求
        if not include_excluded and (
                str(f.get("status", "")).lower() == "false_positive"
                or str(f.get("confidence", "")).lower() == "excluded"):
            continue
        rel = _norm_rel(f.get("file_path", ""), root)
        loc = f.get("location") or {}
        cwes = {canon_cwe(c) for c in f.get("cwe_ids") or []}
        if scope is not None:
            fcat = str(f.get("category") or "").strip()
            if fcat not in scope and not (cwes & CORE_CWES):
                continue
        findings.append({
            "rel": rel,
            "line": int(loc.get("start_line") or 0),
            "cwes": cwes,
            "tool": f.get("tool", ""),
            "rule": f.get("rule_id", ""),
            "raw": f,
        })

    entries = [e for e in gt.get("findings", []) if e.get("scoring") != "non_scoring"]
    if scope is not None:
        entries = [e for e in entries
                   if str(e.get("vulnerability_class") or "") in scope
                   or canon_cwe(str(e.get("primary_cwe") or "")) in CORE_CWES]
    vulns = [e for e in entries if e.get("is_vulnerable")]
    traps = [e for e in entries if not e.get("is_vulnerable")]

    def match_groups(gt_list: list[dict[str, Any]], pool: list[int]) -> list[tuple[int, dict]]:
        pairs: list[tuple[int, dict[str, Any]]] = []
        for entry in gt_list:
            best_idx = None
            best_dist = 10**9
            loc = entry.get("location") or {}
            try:
                gs, ge = int(loc.get("start_line") or 0), int(loc.get("end_line") or loc.get("start_line") or 0)
            except (TypeError, ValueError):
                gs, ge = 0, 0
            for idx in pool:
                fd = findings[idx]
                if _matches(fd, fd["rel"], fd["line"], fd["cwes"], entry):
                    dist = 0 if gs <= fd["line"] <= ge else min(abs(fd["line"] - gs), abs(fd["line"] - ge))
                    if dist < best_dist:
                        best_dist, best_idx = dist, idx
            if best_idx is not None:
                pairs.append((best_idx, entry))
                pool.remove(best_idx)
        return pairs

    pool = list(range(len(findings)))
    tp_pairs = match_groups(vulns, pool)
    trap_pairs = match_groups(traps, pool)
    tp = len(tp_pairs)
    fp_trap = len(trap_pairs)
    fp_unmatched = len(pool)
    fp = fp_trap + fp_unmatched
    fn = len(vulns) - tp
    tn = len(traps) - fp_trap
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f3 = (10 * precision * recall / (9 * precision + recall)) \
        if (9 * precision + recall) else 0.0
    return {
        "repo_id": gt.get("repo_id"),
        "framework": gt.get("framework"),
        "loc": gt.get("loc"),
        "findings_total": len(findings),
        "gt_vulns": len(vulns),
        "gt_traps": len(traps),
        "tp": tp, "fn": fn, "fp": fp, "fp_trap": fp_trap,
        "fp_unmatched": fp_unmatched, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f3": round(f3, 4),
        "f3_score": round(f3 * 100, 1),
        "matched_gt_ids": sorted(str(e.get("id")) for _, e in tp_pairs),
        "missed": [
            {"id": e.get("id"), "cwe": e.get("primary_cwe"), "file": e.get("file"),
             "line": (e.get("location") or {}).get("start_line"),
             "class": e.get("vulnerability_class")}
            for e in vulns if str(e.get("id")) not in {str(x.get("id")) for _, x in tp_pairs}
        ],
        "trap_hits": [
            {"id": e.get("id"), "file": e.get("file"),
             "line": (e.get("location") or {}).get("start_line"),
             "rule": findings[idx]["rule"], "tool": findings[idx]["tool"]}
            for idx, e in trap_pairs
        ],
        "tp_by_class": dict(Counter(
            str(e.get("vulnerability_class") or "unknown") for _, e in tp_pairs)),
        "missed_by_class": dict(Counter(
            str(e.get("vulnerability_class") or "unknown") for e in vulns
            if str(e.get("id")) not in {str(x.get("id")) for _, x in tp_pairs})),
        "trap_hits_by_class": dict(Counter(
            str(e.get("vulnerability_class") or "unknown") for _, e in trap_pairs)),
        "scope": sorted(scope) if scope is not None else "all",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Real-Vuln-Benchmark 口径评测")
    ap.add_argument("--gt", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--findings", required=True)
    ap.add_argument("--out", default="")
    ap.add_argument("--include-deps", action="store_true")
    ap.add_argument("--include-excluded", action="store_true",
                    help="把 LLM/动态排除的 false_positive 也计入预测（默认不计）")
    ap.add_argument("--scope", choices=["all", "core"], default="all",
                    help="core=只评闭环主攻类别（注入/反序列化/SSTI/弱加密/XSS）")
    ap.add_argument("--classes", default="", help="逗号分隔自定义漏洞类别子集")
    args = ap.parse_args()
    gt = json.loads(Path(args.gt).read_text(encoding="utf-8"))
    raw = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    _classes: Optional[list[str]] = None
    if args.classes:
        _classes = [c.strip() for c in args.classes.split(",") if c.strip()]
    elif args.scope == "core":
        _classes = sorted(CORE_CLASSES)
    res = evaluate(gt, Path(args.root), raw, include_deps=args.include_deps,
                   include_excluded=args.include_excluded, classes=_classes)
    line = (f"[{res['repo_id']}] findings={res['findings_total']} "
            f"TP={res['tp']} FN={res['fn']} FP={res['fp']} (trap {res['fp_trap']} + "
            f"unmatched {res['fp_unmatched']}) TN={res['tn']} | "
            f"P={res['precision']:.3f} R={res['recall']:.3f} F3={res['f3_score']}")
    print(line)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
