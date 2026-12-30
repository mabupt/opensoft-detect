"""SecurityEval 评测：按 CWE 目录标签统计检出率。

SecurityEval（https://github.com/s2e-lab/SecurityEval）的 ``Testcases_Insecure_Code``
按 ``CWE-xxx/`` 分目录存放 Python 漏洞片段，天然带 ground-truth 标签。

评测逻辑（保守、可解释）：
- **严格命中**：该文件有任一 Finding 的 ``cwe_ids`` 规范化后包含该目录的 CWE；
- **宽松命中**：该文件有任一 Finding（不要求 CWE 对得上）；
- 同时统计命中的告警来自哪个引擎（codeql / semgrep / llm / dynamic）。

用法::

    python scripts/eval_securityeval.py \
        --findings output/findings.json \
        --root test/security_eval/Testcases_Insecure_Code \
        --out output/securityeval_eval.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_CWE_RE = re.compile(r"CWE[-_ ]?0*(\d+)", re.IGNORECASE)


def canon_cwe(value: str) -> str:
    """规范化 CWE 编号（去前导零）：``CWE-022`` → ``CWE-22``。"""
    m = _CWE_RE.search(str(value or ""))
    return f"CWE-{int(m.group(1))}" if m else ""


def load_findings(path: Path) -> list[dict[str, Any]]:
    """读取 findings/enriched/verified/dynamic/report 任一文件里的 findings 列表。"""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("findings") if isinstance(raw, dict) else raw
    return [x for x in (items or []) if isinstance(x, dict)]


def eval_root(findings: list[dict[str, Any]], root: Path) -> dict[str, Any]:
    """对 root 下的 ``CWE-xxx/*.py`` 逐文件评测。"""
    files = sorted(p for p in root.rglob("*.py") if p.is_file())
    # 文件 -> 该文件的所有 findings
    by_file: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        fp = str(f.get("file_path") or "")
        key = str(Path(fp).resolve()).lower() if fp else ""
        by_file.setdefault(key, []).append(f)

    rows: list[dict[str, Any]] = []
    per_cwe: dict[str, dict[str, int]] = {}
    strict = loose = 0
    for p in files:
        gt = canon_cwe(p.parent.name)
        fnds = by_file.get(str(p.resolve()).lower(), [])
        got: set[str] = set()
        for f in fnds:
            for c in f.get("cwe_ids") or []:
                cc = canon_cwe(str(c))
                if cc:
                    got.add(cc)
        hit_strict = bool(gt) and gt in got
        hit_loose = bool(fnds)
        strict += int(hit_strict)
        loose += int(hit_loose)
        engines = sorted({str(f.get("tool") or "") for f in fnds})
        rows.append({
            "file": str(p.relative_to(root)).replace("\\", "/"),
            "gt_cwe": gt,
            "findings": len(fnds),
            "engines": engines,
            "cwes": sorted(got),
            "hit_strict": hit_strict,
            "hit_loose": hit_loose,
        })
        if gt:
            s = per_cwe.setdefault(gt, {"files": 0, "strict": 0, "loose": 0})
            s["files"] += 1
            s["strict"] += int(hit_strict)
            s["loose"] += int(hit_loose)

    n = len(files)
    return {
        "root": str(root),
        "files_total": n,
        "strict_hits": strict,
        "loose_hits": loose,
        "strict_rate": round(strict / n, 4) if n else 0.0,
        "loose_rate": round(loose / n, 4) if n else 0.0,
        "per_cwe": dict(sorted(per_cwe.items(),
                               key=lambda kv: (-kv[1]["files"], kv[0]))),
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="SecurityEval 评测")
    ap.add_argument("--findings", default="output/findings.json")
    ap.add_argument("--root", default="test/security_eval/Testcases_Insecure_Code")
    ap.add_argument("--out", default="output/securityeval_eval.json")
    args = ap.parse_args()

    root = Path(args.root)
    if not root.is_dir():
        print(f"root 不存在：{root}", file=sys.stderr)
        return 1
    findings = load_findings(Path(args.findings))
    result = eval_root(findings, root)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"files={result['files_total']}  strict={result['strict_hits']} "
          f"({result['strict_rate'] * 100:.1f}%)  loose={result['loose_hits']} "
          f"({result['loose_rate'] * 100:.1f}%)")
    hit_cwes = Counter(r["gt_cwe"] for r in result["rows"] if r["hit_strict"])
    print("strict 命中覆盖 CWE 数:", len(hit_cwes))
    missed = sorted({r["gt_cwe"] for r in result["rows"] if r["gt_cwe"] and not r["hit_strict"]})
    print(f"未命中 CWE（{len(missed)} 个）前 25：", ", ".join(missed[:25]))
    print(f"结果写入：{args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
