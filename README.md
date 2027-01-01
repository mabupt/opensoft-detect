# OpenSoft Detect

[![CI](https://github.com/mabupt/opensoft-detect/actions/workflows/ci.yml/badge.svg)](https://github.com/mabupt/opensoft-detect/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**中文** | [English](README.en.md)

基于 **静态分析 + RAG 上下文富化 + LLM 误报研判 + 动态验证** 的 Python 项目安全漏洞检测系统。

对任意 Python 工程做端到端检测：文件过滤 → 多引擎静态发现 → 切片/路由/CWE 富化 →
LLM 误报研判（含知识库闭环）→ **容器内动态实证**（双轨污点检测 + 路线级 DAST）→
JSON/HTML 报告（四级置信度、CWE-ATT&CK 关联、修复 Diff）。

## 2.0 亮点

- **静态 + LLM + 动态三位一体**：Semgrep / Bandit / CodeQL（`security-extended`）/ pip-audit 产出候选，
  RAG 富化代码上下文与路由，LLM 只做推理/提参，**结论必须由动态证据确认**。
- **动态实证闭环**：Import Hook 在进程内替换危险 sink（SQL/命令/反序列化/SSRF/路径/模板/XXE 等），
  双轨污点检测 + 证据归因（只认归属到该 Finding 的证据）+ 动态独立发现 + 路线级 DAST。
- **可独立复验的 PoC**：每条动态 confirmed 输出单请求 `output/pocs/*.json`，
  `scripts/verify_poc.py` 在干净沙箱只重放该请求并核对 `track_b/policy` 证据。
- **9 类运行时漏洞已实证**：SQLi、SSTI、反序列化（pickle/YAML）、SSRF、路径遍历、反射型 XSS、
  代码注入、XXE、命令注入；另有 Flask/FastAPI/Django 探针与会话/认证绕过。
- **真实 2026 开源项目验证**：Veridrop 动态确认 SSRF（`httpx.AsyncClient`）并 5/5 PoC 复验；
  HexStrike AI（17.6k★）全流程自动确认 `py/command-line-injection@6877`（`Popen(shell=True)`）。
- **大工程可自动跑完**：预算/超时闸（RAG、LLM triage、动态候选、pip-audit、依赖镜像供给）、
  切片/预过滤/证据路由缓存、探针结果复用，避免单文件数百告警拖死流水线。
- **报告与工程化**：四级置信度（confirmed / high_suspicious / possible / excluded）、
  CWE→ATT&CK、分引擎误报率、修复 Diff、HTML 报告、CI 编译+冒烟+降级自检。

## 实测与基线

> 实测（人工靶场 pygoat，通用代码无特判）：静态 479 条 · 最终报告 TP 437 / FP 11（误报率 2.5%）·
> **动态 confirmed 18**（10 条静态 Finding 证据归因 + 5 条动态独立 SQLi + 3 条 DAST 独立发现）/
> retry_poc 3 / not_reproduced 34。动态结论只认可归因到具体 Finding 的污点/策略证据，
> 并输出可独立复验的单请求 PoC。

### RealVuln 10 项目统一基线（`output/vuln_bench/std4/`）

评测口径：**final**（LLM/动态排除项不计预测）/ **raw**（含排除项）/ **core**（仅闭环主攻类别，
同时过滤 GT 与预测）；PoC 复验 = 对每条动态 confirmed 用 `verify_poc.py` 单请求重放。

| 项目 | final TP/FN/FP | final F3 | core TP/FN/FP | core F3 | 动态 confirmed | PoC 复验 |
|---|---:|---:|---|---:|---|---:|
| dvblab | 8/14/7 | 37.6 | 7/0/1 | 98.6 | 6 | 6/6 |
| threatbyte | 7/19/4 | 28.6 | 6/1/2 | 84.5 | 2 | 2/2 |
| pythonssti | 2/0/0 | 100.0 | 2/0/0 | 100.0 | 1 | 1/1 |
| python-insecure-app | 2/6/0 | 27.0 | 1/3/0 | 27.0 | 1 | 1/1 |
| extremely-vulnerable-flask-app | 6/26/2 | 20.3 | 5/5/2 | 51.5 | 3 | 3/3 |
| damn-vulnerable-flask-application | 4/7/7 | 36.4 | 3/2/4 | 57.7 | 5 | 5/5 |
| intentionally-vulnerable-python-application | 6/1/4 | 82.2 | 4/0/4 | 90.9 | 2 | 2/2 |
| vampi | 4/11/6 | 27.6 | 1/0/2 | 83.3 | 2 | 2/2 |
| dsvpwa | 10/22/3 | 33.2 | 8/4/4 | 66.7 | 0 | 0/0 |
| vulpy | 19/38/34 | 33.6 | 11/4/4 | 73.3 | 2 | 2/2 |

动态 confirmed 已覆盖 9 类：SQLi、SSTI、反序列化（pickle/YAML）、SSRF、路径遍历、反射型 XSS、
代码注入、XXE、命令注入；**强项是这类可运行时证据闭环的漏洞**；业务逻辑 / 授权 / IDOR /
CSRF / 存储型 XSS / 敏感信息等属于架构边界，不靠窄规则硬凑。

> 注：`std4` 基线采集于 2027-01-01（当前 2.0 代码口径：预算/候选过滤已启用，动态 confirmed
> 24 条且 **24/24 单请求 PoC 复验通过**）。复现命令：`python scripts/run_baseline.py --work-dir output/vuln_bench/std4`。

2026 真实开源 Web 项目实战（FastAPI，非靶场）：RVG（4.4k★）`py/weak-sensitive-data-hashing`
动态 confirmed（`weak_hash`：POST `/api/subs` 的 password 经 `hash_password` 直达 SHA-256，
`track_b>0`），`verify_poc.py` 单请求复验通过；Veridrop（870★，AI API 中转站真伪检测）
**动态 confirmed 5 条**（4 条 SSRF：静态 `py/partial-ssrf` 证据归因 + 3 条动态独立 SSRF，
POST `/api/probe` 与 `/api/detect/*` 的用户可控 `base_url` 到达 `httpx.AsyncClient` 请求，
`track_b=1~6`；另有 `py/weak-sensitive-data-hashing` weak_hash，属策略型辅助项），
**5/5 单请求 PoC 复验通过**；HexStrike AI（17.6k★，Flask）全流程 `main.py --attempt-dynamic` 自动跑通：
`py/command-line-injection@6877` **动态 confirmed**（POST `/api/tools/nmap` 的 `target`
进入 `subprocess.Popen(shell=True)`，`track_b=39`），单请求 PoC 复验 passed；
CloakBrowser-Manager、pdfctx 的探针因运行时强依赖（KasmVNC 启动校验 / 需要状态对象的
`create_app(lib)` 工厂）归类 `env_incompatible`，不伪造 confirmed。

## 系统架构（6 大模块）

```
main.py  ── 主控流程（CLI 解析 + 流水线调度）
│
├─ modules/preprocess          模块0  文件遍历与过滤 → file_manifest.json
├─ modules/static_analysis     模块1  Semgrep / Bandit / CodeQL / pip-audit → findings.json
├─ modules/context_enrichment  模块2  AST 路由/参数提取 + 代码切片 + Qdrant 检索 → enriched_findings.json
├─ modules/llm_analysis        模块3  大模型误报研判 + 漏洞特征闭环(存取 Qdrant) → verified_findings.json
├─ modules/dynamic_verification 模块4  Import Hook 三层补丁 + 双轨检测 + 证据归因 + PoC + Docker 沙箱 → dynamic_findings.json
└─ modules/reporting           模块5  JSON/HTML 报告（CWE-ATT&CK、置信度分级、修复 Diff、分引擎误报率）
```

![系统架构](docs/assets/architecture.svg)

产物统一写入 `output/`：`file_manifest.json` → `findings.json` → `enriched_findings.json`
→ `verified_findings.json` → `dynamic_findings.json` → `final_report.json` / `final_report.html`。
动态阶段另产出 `output/pocs/`（每条结论的单请求 PoC 与索引）和 `output/dynamic_context.json`
（运行期路由、未测原因、LLM-动态冲突与逐条 Finding 的动态证据摘要，同时写入最终报告）。

## 环境

| 项 | 值 |
|---|---|
| Python | 3.11+（**任意解释器**：代码无写死路径，缺依赖时逐级降级；开发环境见 `rag_env/`） |
| CodeQL | `codeql/codeql-bundle-win64/codeql/codeql.exe`（离线套件，仓库不含，需自行下载到该路径） |
| Qdrant | 容器 `opensoft_qdrant`（6333），集合 `security_knowledge`（384 维 bge 模型，缓存于 `models/fastembed_cache`） |
| Docker | 动态验证必需（不可用时自动降级为纯静态结论） |
| 依赖 | `pip install -r requirements.txt` + `semgrep` / `bandit` / `pip-audit` |

### 环境变量（LLM，可选；未配置时模块3 自动降级，静态结论独立成立）

最简单的方式：复制 `.env.example` 为 `.env`（已在 `.gitignore` 中，**不会入库**），填入密钥，
然后用 `OPENSOFT_LLM_PRESET` 一键切换供应商与模型：

| 预设名 | 网关 | 模型 | 说明 |
|---|---|---|---|
| `glm-4.7-flash` | 智谱 BigModel · Anthropic 兼容 `https://open.bigmodel.cn/api/anthropic` | `glm-4.7-flash` | 免费；高并发时会返回过载错误（客户端自动退避重试） |
| `qianfan` | 百度千帆 `https://qianfan.baidubce.com/v2` | `ernie-light-dt-1.0` | 免费；可用模型以 `/v2/models` 返回为准（如 `ernie-5.5-flash-preview`） |
| `spark` | 讯飞星火 MaaS `https://maas-api.cn-huabei-1.xf-yun.com/v2` | `spark-x2.6-1.7b` | 免费；推理型模型（reasoning 占 token，建议 max_tokens ≥ 4096） |
| `tokenhub-glm-5.4` | 腾讯云 TokenHub `https://tokenhub.tencentmaas.com/v1` | `glm-5.4` | 付费，效果最好（推理模型，建议 timeout≥120） |
| `tokenhub-minimax-m3` | 腾讯云 TokenHub `https://tokenhub.tencentmaas.com/v1` | `minimax-m3` | 需在 TokenHub 控制台开通对应服务 |
| `tokenhub-hy4-flash` / `tokenhub-deepseek-flash` | 腾讯云 TokenHub `https://tokenhub.tencentmaas.com/v1` | `hy4-flash` / `deepseek/deepseek-flash` | 快速；`deepseek-flash` 适合大项目 triage/参数规划 |
| `tokenhub-kimi-k2.7-code` / `-highspeed` / `tokenhub-kimi-k2.6` | 腾讯云 TokenHub `https://tokenhub.tencentmaas.com/v1` | `kimi-k2.7-code` 等 | Kimi 需 `temperature=1`（客户端自动兼容）；长 prompt 慎用 highspeed |

```bash
# .env 示例（密钥只放在本机 .env，不要写进代码或提交）
OPENSOFT_LLM_PRESET=glm-4.7-flash
OPENSOFT_KEY_ZHIPU=<智谱 API Key>          # glm-4.7-flash 预设使用
OPENSOFT_KEY_QIANFAN=<千帆 API Key>         # qianfan 预设使用
OPENSOFT_KEY_SPARK=<讯飞 APIPassword>       # spark 预设使用
OPENSOFT_KEY_TOKENHUB=<TokenHub API Key>    # tokenhub-* 预设使用
OPENSOFT_LLM_TIMEOUT=90                     # 单次请求超时秒数（默认 30）
OPENSOFT_LLM_RETRIES=5                      # 重试次数（默认 3）

# 也可不用预设，直接显式指定（显式变量优先级最高）：
export OPENSOFT_LLM_PROVIDER=openai
export OPENSOFT_LLM_API_BASE=https://api.example.com/v1
export OPENSOFT_LLM_MODEL=<model-name>
export OPENSOFT_LLM_API_KEY=<your-key>      # 也兼容 ANTHROPIC_API_KEY / OPENAI_API_KEY
```

**大工程成本控制（可选环境变量）**：`OPENSOFT_ENRICH_RAG_MAX`（向量检索预算，默认 120）、
`OPENSOFT_LLM_TRIAGE_MAX`（LLM 研判上限，默认 120；超出保持 unverified 低置信）、
`OPENSOFT_DYNAMIC_MAX_CANDIDATES`（动态候选上限，默认 60）、`OPENSOFT_PIP_AUDIT_TIMEOUT`
（pip-audit 超时回退 OSV，默认 90s）、`OPENSOFT_PROVISION_TIMEOUT`（依赖镜像构建超时，默认 120s）。
大工程全流程实测可自动跑完（见下方 2026 真实项目实战），耗时与 LLM 配额取决于 triage 上限。

## 安装

```bash
git clone https://github.com/mabupt/opensoft-detect.git
cd opensoft-detect
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install semgrep bandit pip-audit              # 外部静态引擎（可选，缺失时自动降级）
```

> 本项目按**工具**（而非可安装库）组织，请从源码目录运行 `main.py`；以库形式分发（PyPI）需要
> 打包改造，尚未提供。

## 快速开始

```bash
# 零依赖自检（不需要 Semgrep/CodeQL/Docker/LLM，clone 后可直接验证环境）
python scripts/smoke.py

# 缺省：0→4 静态链路 + 报告（不跑容器探针）
python main.py --target <项目路径>

# 含动态验证（容器探针；被测工程以副本挂载，不会改动宿主源码）
python main.py --target <项目路径> --attempt-dynamic

# 独立复验单条 PoC（不重跑静态/LLM，只重放该请求并核对动态证据）
python scripts/verify_poc.py output/pocs/<hash>.json

# 评测（可选）：SecurityEval / RealVuln 口径
python scripts/eval_securityeval.py --findings output/findings.json --root <SecurityEval 目录>
python scripts/eval_realvuln.py --gt <ground-truth.json> --root <项目路径> --findings output/findings.json
python scripts/eval_realvuln_batch.py   # RealVuln 多项目 static / verified / dynamic 对比
python scripts/run_baseline.py --work-dir output/vuln_bench/std4   # 统一基线（10 项目 + PoC 复验）
python scripts/eval_realvuln.py --gt <gt.json> --root <p> --findings <f.json> --scope core  # core 子集口径

# 其它常用开关
--fix-suggest              为动态确认的漏洞生成修复 Diff（LLM，带事实校验）
--no-dast                  跳过路线级 DAST 扫描（与 Finding 无关、较耗时）
--include-excluded         软排除文件（tests/docs）也纳入扫描
--scan-dirs A B            只扫描指定子目录
--skip-enrich/--skip-llm/--skip-dynamic
```

## 安全与隔离（重要）

- **沙箱副本挂载**：动态探针跑在**被测工程副本**上并以相同容器内路径挂载。原因是动态验证会
  **真实触发**被测代码的漏洞，其中"写文件"类漏洞会覆盖源码（实测事故见
  [docs/HARDENING.md](docs/HARDENING.md) §五）。仓库外目标同理（挂载点 `/target`）。
- **密钥不回写产物**：`output/config_used.json` 对 `api_key` 等字段脱敏。
- 容器有硬超时与统一回收；探针日志流式输出，便于观察进度。

## 评测语料

`test/` 下的靶场（pygoat）与真实项目**不随仓库分发**（第三方版权 + 体积），
已在 `.gitignore` 中排除。复现评测请自行获取：

- pygoat：`https://github.com/adeyosemanputra/pygoat` → 放到 `test/goat/pygoat-master/`
- 真实项目：任意中小型 Python 工程（Flask/Django/FastAPI 有动态支持）

评测语料为第三方内容，未随仓库分发；本地复现时按上述方式获取即可。

## 状态流转

```
NEW → UNDER_REVIEW → TRUE_POSITIVE → DYNAMIC_CONFIRMED → FIX_SUGGESTED
                    ↘ FALSE_POSITIVE / UNVERIFIED
```

## 文档

- [docs/HARDENING.md](docs/HARDENING.md) — 通用性 / 稳定性 / 可靠性加固记录（含降级矩阵与事故复盘）
