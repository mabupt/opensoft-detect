# OpenSoft Detect

[![CI](https://github.com/mabupt/opensoft-detect/actions/workflows/ci.yml/badge.svg)](https://github.com/mabupt/opensoft-detect/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[中文](README.md) | **English**

A Python vulnerability detection pipeline: **static analysis + RAG context enrichment +
LLM false-positive triage + in-container dynamic verification**.

End-to-end scanning of any Python project: file filtering → multi-engine static discovery →
slicing / routing / CWE enrichment → LLM triage (with a knowledge-base feedback loop) →
**in-container dynamic proof** (dual-track taint detection + route-level DAST) →
JSON/HTML reports (four confidence tiers, CWE→ATT&CK mapping, fix diffs).

## What's new in 2.0

- **Static + LLM + dynamic in one loop**: Semgrep / Bandit / CodeQL (`security-extended`) /
  pip-audit propose candidates, RAG enriches code context and routes, the LLM reasons and
  proposes parameters only — **conclusions require runtime evidence**.
- **Dynamic proof pipeline**: in-process import hooks instrument dangerous sinks, dual-track
  taint detection + evidence attribution (only evidence tied to the finding counts) + dynamic-only
  discovery + route-level DAST.
- **Independently replayable PoCs**: every dynamic confirmed finding ships a single-request
  `output/pocs/*.json`; `scripts/verify_poc.py` replays it in a clean sandbox and re-checks
  `track_b/policy` evidence.
- **9 runtime vulnerability classes confirmed**: SQLi, SSTI, deserialization (pickle/YAML), SSRF,
  path traversal, reflected XSS, code injection, XXE, command injection.
- **Validated on real 2026 open-source projects**: Veridrop SSRF (`httpx.AsyncClient`, 5/5 PoCs
  replayed); HexStrike AI (17.6k★) full pipeline automatically confirms
  `py/command-line-injection@6877` (`Popen(shell=True)`).
- **Runs large projects end-to-end**: budgets and stop-loss guards (RAG, LLM triage, dynamic
  candidates, pip-audit, dependency-image provisioning), slicer/prefilter/evidence caches and
  probe result reuse.
- **Reporting & engineering**: four confidence tiers, CWE→ATT&CK mapping, per-engine FP rates,
  fix diffs, HTML report, CI compile/smoke/degraded self-check.

## Measurements and baseline

> Measured on an intentionally vulnerable Django lab (pygoat, generic code with no per-project
> special-casing): 479 static findings · final report TP 437 / FP 11 (2.5% FP) ·
> **18 dynamically confirmed** (10 evidence-attributed findings + 5 dynamically discovered SQLi +
> 3 independently discovered by DAST) / 3 retry_poc / 34 not_reproduced. Dynamic conclusions
> require evidence attributed to the specific finding and ship with a single-request PoC that
> can be replayed independently.

### RealVuln 10-project baseline (`output/vuln_bench/std4/`)

Scope: **final** (excluded findings not counted) / **raw** (including excluded) / **core**
(only closed-loop classes, filtering both GT and predictions); PoC verify replays every
dynamically confirmed finding as a single request. Dynamic confirmation covers 9 classes:
SQLi, SSTI, deserialization (pickle/YAML), SSRF, path traversal, reflected XSS, code injection,
XXE, command injection. Business logic / authz / IDOR / CSRF / stored XSS / sensitive-data
exposure are explicit architectural boundaries — not chased with narrow rules.

| Project | final TP/FN/FP | final F3 | core F3 | confirmed | PoC verify |
|---|---:|---:|---:|---:|---:|
| dvblab | 8/14/7 | 37.6 | 98.6 | 6 | 6/6 |
| threatbyte | 7/19/4 | 28.6 | 84.5 | 2 | 2/2 |
| pythonssti | 2/0/0 | 100.0 | 100.0 | 1 | 1/1 |
| python-insecure-app | 2/6/0 | 27.0 | 27.0 | 1 | 1/1 |
| extremely-vulnerable-flask-app | 6/26/2 | 20.3 | 51.5 | 3 | 3/3 |
| damn-vulnerable-flask-application | 4/7/7 | 36.4 | 57.7 | 5 | 5/5 |
| intentionally-vulnerable-python-application | 6/1/4 | 82.2 | 90.9 | 2 | 2/2 |
| vampi | 4/11/6 | 27.6 | 83.3 | 2 | 2/2 |
| dsvpwa | 10/22/3 | 33.2 | 66.7 | 0 | 0/0 |
| vulpy | 19/38/34 | 33.6 | 73.3 | 2 | 2/2 |

Real-world 2026 open-source Web app checks (FastAPI, not ranges): RVG (4.4k★) produced a dynamic
confirmed `weak_hash` (`py/weak-sensitive-data-hashing`: POST `/api/subs` password reaches SHA-256
in `hash_password`, `track_b>0`) and passed single-request PoC replay via `verify_poc.py`;
Veridrop (870★) produced **5 dynamic confirmed** findings (4 SSRF: static `py/partial-ssrf`
attribute + 3 dynamic-only, user-controlled `base_url` reaches `httpx.AsyncClient` requests via
POST `/api/probe` and `/api/detect/*`, `track_b=1~6`; plus one strategy-level `weak_hash`),
with **5/5 single-request PoCs passing replay**; HexStrike AI (17.6k★, Flask) completed the full
`main.py --attempt-dynamic` pipeline automatically with a dynamic confirmed
`py/command-line-injection@6877` (POST `/api/tools/nmap` `target` reaches
`subprocess.Popen(shell=True)`, `track_b=39`) and a passing single-request PoC; CloakBrowser-Manager and pdfctx are classified
`env_incompatible` (KasmVNC startup check / stateful `create_app(lib)` factory) instead of
fabricating confirmation.

## Architecture (6 modules)

```
main.py  ── orchestration (CLI parsing + pipeline scheduling)
│
├─ modules/preprocess           M0  file traversal & filtering → file_manifest.json
├─ modules/static_analysis      M1  Semgrep / Bandit / CodeQL / pip-audit → findings.json
├─ modules/context_enrichment   M2  AST route & parameter extraction + code slicing + Qdrant → enriched_findings.json
├─ modules/llm_analysis         M3  LLM false-positive triage + vuln-feature feedback loop → verified_findings.json
├─ modules/dynamic_verification M4  import-hook patching + dual-track detection + evidence attribution + PoCs + Docker sandbox → dynamic_findings.json
└─ modules/reporting            M5  JSON/HTML reports (CWE-ATT&CK, confidence tiers, fix diffs, per-engine FP rate)
```

![Architecture](docs/assets/architecture.svg)

All artifacts land in `output/`: `file_manifest.json` → `findings.json` → `enriched_findings.json`
→ `verified_findings.json` → `dynamic_findings.json` → `final_report.json` / `final_report.html`.
The dynamic stage also writes `output/pocs/` (single-request PoCs and an index) and
`output/dynamic_context.json` (runtime routes, skip reasons, LLM-vs-dynamic conflicts and
per-finding dynamic evidence, also embedded in the final report).

## Requirements

| Item | Value |
|---|---|
| Python | 3.11+ (**any interpreter** — no hard-coded paths; missing dependencies degrade gracefully) |
| CodeQL | `codeql/codeql-bundle-win64/codeql/codeql.exe` (offline bundle, not vendored — download it to this path or set `OPENSOFT_SKIP_CODEQL=1`) |
| Qdrant | Container `opensoft_qdrant` (port 6333), collection `security_knowledge` (384-dim bge model, cached in `models/fastembed_cache`) |
| Docker | Required for dynamic verification (automatic fallback to static-only conclusions otherwise) |
| Dependencies | `pip install -r requirements.txt` plus `semgrep` and `pip-audit` |

### Environment variables (LLM — optional)

When unset, module 3 degrades and static conclusions still stand on their own.

```bash
export OPENSOFT_LLM_PROVIDER=openai                       # or anthropic
export OPENSOFT_LLM_API_BASE=https://api.example.com/v1    # OpenAI-compatible gateway
export OPENSOFT_LLM_MODEL=<model-name>
export OPENAI_API_KEY=<your-key>                           # never commit or write to artifacts
```

Cost controls for large projects (optional): `OPENSOFT_ENRICH_RAG_MAX` (vector retrieval budget,
default 120), `OPENSOFT_LLM_TRIAGE_MAX` (LLM triage cap, default 120; overflow stays unverified/low),
`OPENSOFT_DYNAMIC_MAX_CANDIDATES` (dynamic probe candidate cap, default 60),
`OPENSOFT_PIP_AUDIT_TIMEOUT` (fallback to OSV after timeout, default 90s),
`OPENSOFT_PROVISION_TIMEOUT` (dependency image build timeout, default 120s).
TokenHub presets also include `tokenhub-hy4-flash`, `tokenhub-deepseek-flash`, `tokenhub-kimi-k2.7-code`,
`tokenhub-kimi-k2.7-code-highspeed`, `tokenhub-kimi-k2.6` (Kimi needs temperature=1, auto-handled).

## Quick start

```bash
# Zero-dependency self-check (no Semgrep/CodeQL/Docker/LLM needed — verify your env right after cloning)
python scripts/smoke.py

# Default: static pipeline + report (no container probes)
python main.py --target <project-path>

# With dynamic verification (probes run against a COPY of the target — your sources stay untouched)
python main.py --target <project-path> --attempt-dynamic

# Independently replay one PoC (no static/LLM rerun; re-issues the request and checks dynamic evidence)
python scripts/verify_poc.py output/pocs/<hash>.json

# Evaluation (optional): SecurityEval / RealVuln scoring
python scripts/eval_securityeval.py --findings output/findings.json --root <SecurityEval dir>
python scripts/eval_realvuln.py --gt <ground-truth.json> --root <project-path> --findings output/findings.json
python scripts/eval_realvuln_batch.py   # multi-project static / verified / dynamic comparison
python scripts/run_baseline.py --work-dir output/vuln_bench/std4   # 10-project baseline + PoC replay
python scripts/eval_realvuln.py --gt <gt.json> --root <p> --findings <f.json> --scope core  # core scope

# Other useful flags
--fix-suggest              generate fix diffs for dynamically confirmed findings (LLM, fact-checked)
--no-dast                  skip route-level DAST scanning (independent of findings; time-consuming)
--include-excluded         also scan soft-excluded files (tests/docs)
--scan-dirs A B            scan only the given subdirectories
--skip-enrich/--skip-llm/--skip-dynamic
```

## Safety and isolation

- **Copy-mounted sandbox.** Dynamic probes run against a **copy** of the target, mounted at the same
  in-container path — because dynamic verification *really exploits* the code under test, and
  "write-a-file" vulnerabilities would otherwise overwrite your sources (see the incident write-up in
  [docs/HARDENING.md](docs/HARDENING.md)). The same applies to targets outside the repo (mount point `/target`).
- **No credentials in artifacts.** `output/config_used.json` redacts `api_key` and similar fields.
- Containers have hard timeouts and are always reclaimed; probe logs are streamed for visibility.
- See [SECURITY.md](SECURITY.md) for authorized-use requirements and limitations.

## Evaluation corpora

The `test/` directory (labs and real-world projects) is **not distributed** with this repository
(third-party licensing and size) and is excluded via `.gitignore`. To reproduce the evaluation:

- pygoat: `https://github.com/adeyosemanputra/pygoat` → place under `test/goat/pygoat-master/`
- Any small/medium Python project (Flask / Django / FastAPI are supported by the dynamic stage)

## Status flow

```
NEW → UNDER_REVIEW → TRUE_POSITIVE → DYNAMIC_CONFIRMED → FIX_SUGGESTED
                    ↘ FALSE_POSITIVE / UNVERIFIED
```

## Documentation

- [docs/HARDENING.md](docs/HARDENING.md) — portability, stability and reliability engineering notes
  (degradation matrix and incident post-mortems)
- [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)
