# 更新日志

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 与语义化版本。

## [2.0.0] - 2027-01-01

以**动态验证与 PoC 实证**为重点，补齐证据归因、独立发现、可复验 PoC 与动态上下文，并借鉴
官方/成熟开源规则（Bandit、CodeQL `security-extended`）。

**2.0 亮点**：静态 + RAG + LLM 研判 + 动态实证闭环；9 类运行时漏洞动态确认；单请求 PoC 可独立复验；
2026 真实开源项目（Veridrop SSRF、HexStrike 命令注入自动全流程）验证；大工程预算/止损/缓存。

### 新增

- **多引擎静态分析**：接入 Bandit（B101/B105–B107/B110/B403/B404/B413/B603/B607 等审计提示
  归入 weakness，不计漏洞误报率）；CodeQL 建库三级回退（config → 全量 → 仅 `.py` 暂存）。
- **LLM 研判强化**：角色路由（triage/investigator/verifier/poc_writer/fixer）、多网关模型池
  （轮转/冷却/缓存）、Agent 工具循环与分角色记忆、`TokenBudget`、FP 自检清单、debate、
  triage/tool/function 记忆。
- **动态证据归因（P0）**：sink 包装器采集被测工程调用帧 `(file, line, stack)` 与 route/method；
  `evidence.py` 按文件 + 行号 ±10 + sink 类别把 track_b / policy 证据归属到具体 Finding，
  仅归属证据算 confirmed（防 LLM 乱编与跨类误判）；Flask 仅对携带 canary 的请求值打标。
- **动态独立发现（P1）**：强证据（`track_b > 0` + 已知 sink 家族 + route）且不与已有 Finding
  重合时生成 `DYNAMIC_CONFIRMED`；无候选时运行应用级路由扫描（Flask/FastAPI/Django）。
  跨线程/库内 sink（如 `aiosqlite`）支持按路由映射到处理函数，并可单请求 PoC 复验。
- **Flask 自定义认证装饰器绕过**：对 `@functools.wraps` 包装的视图解开到原函数，并为缺失的必需参数
  （如 `current_user`）注入占位对象，使受自定义 token/JWT 保护的路由可被动态验证；dvblab 的
  `/api/profile/import`（JSON YAML 反序列化）与 `/api/login`、`/api/transactions`（SQLi）均动态
  confirmed 且单请求 PoC 复验通过。
- **反序列化动态验证**：Flask 探针从源码 cookie 读取键（`cookies.get('name')` / `cookies['name']`）
  构造携带 canary 的 pickle / YAML cookie 载荷（base64 按源码需要），PoC 记录 `request.cookies`
  并支持单请求沙箱复验；extremely-vulnerable-flask-app 的 `pickle.loads(preferences cookie)`
  动态 confirmed（track_b>0）且 verify_poc 通过。另支持 JSON body 承载：解析 Finding 所在函数
  `request.get_json()` 读取键，发送 JSON canary/pickle/YAML 载荷，`kind=json` 写入 PoC 并可复验。
- **单请求 PoC 与独立复验**：`output/pocs/<sha1>.json` + `index.json` 记录精确 request、
  route/method、参数、证据、attempts 与 stubbed；`scripts/verify_poc.py` 在沙箱副本重放单请求
  并校验 `routes_tried == 1` 与归因证据；DAST PoC 同样支持单请求复验（缺鉴权 / 反射 XSS / 缺 CSRF）。
- **反馈闭环与参数规划**：占位符 `__CAN__` 约束、攻击载荷模板、`_sanitize_llm_params` 参数清洗；
  `env_incompatible`（依赖/环境不兼容）不再触发反馈重试。
- **动态上下文**：`output/dynamic_context.json`（运行期路由、skip_reasons、LLM-动态冲突、
  逐 Finding 摘要）写入最终报告，HTML 报告展示动态状态 / route / track_b / PoC / 证据 / stubbed。
- **新增 sink 覆盖**：`yaml.load/unsafe_load`、`aiohttp`、DB-API `_DbapiProxy`
  （sqlite3 / psycopg2 / pymysql / MySQLdb / mysql.connector）。
- **工具发现**：`resolve_tool_bin` 在未激活 venv 时依次查找显式路径 → PATH → 当前解释器
  Scripts → `VIRTUAL_ENV` → 项目 `rag_env/.venv/venv`。
- **评测脚本**：`scripts/eval_realvuln.py`、`scripts/eval_realvuln_batch.py`、
  `scripts/eval_securityeval.py`。
- **项目规则**：`CLAUDE.md` 写明“借鉴官方/成熟项目、不重复造轮子；框架检测优先引擎内置规则”。

### 变更

- 探针增加路由/请求上限 `OPENSOFT_DYNAMIC_MAX_ROUTES`（默认 80），避免大型工程无限扫描。
- 缺包桩增强（`_Any` 比较/数值 dunder、白名单属性回退、不伪造真实顶级模块子模块），并记录
  `stubbed` 列表对置信度降级。
- `.env.example` 同步角色/模型池/Agent/预算/反馈/路由上限等新变量。
- 项目瘦身：删除未使用的实验脚本、`poc.py`、`rules/semgrep_generated/` 与阶段性文档。

### 修复

- **FastAPI 探针包感知导入与 lifespan**：按导入根把 `pkg.mod` 以包方式导入（修复
  `attempted relative import with no known parent package`；覆盖 `src/pdfctx/api.py`、
  `backend/main.py` 等真实工程布局），支持零参应用工厂、TestClient 使用 `base_url=http://localhost`
  以通过 Host 白名单；进入 lifespan（startup 建表等），启动失败归类 `env_incompatible` 而非误判无漏洞。
- **FastAPI 探针表单/路径参数/依赖**：POST 等非 GET 端点先发 JSON，返回 422 时回退 `application/x-www-form-urlencoded`
  表单（修复 `Form(...)` 端点如登录/probe 无法驱动，PoC 记录 `kind=form` 并可单请求复验）；路径参数注入 canary
  （int/float/uuid 保持合法值）；通用参数补充 `base_url/api_key/model` 等并保证 URL 类参数带 `http://` 前缀；
  运行依赖补 `jinja2`（`verify_poc.py` 同步）；`_provision_install.py` 安装 pyproject 非 dev/test 的
  optional-dependencies。包导入失败时不再被 spec 回退错误掩盖。
- **SSRF 动态打点覆盖 Client/Session 实例方法**：`httpx.Client/AsyncClient`、`requests.Session`、
  `aiohttp.ClientSession` 的 get/post/request 等方法接入打点（同时在包装器里跳过 Starlette
  `TestClient` 等非目标 HTTP 客户端自身调用，避免把探针请求误判为 SSRF；库内证据的
  路由处理函数回退仅限 DB 执行类 sink）；URL 类参数值确保带 `http://` 前缀；
  表单回退后统一记录 `kind=form` 使 PoC 单请求复验一致。
- **大工程全流程成本控制（自动可跑完）**：模块2 向量检索预算 `OPENSOFT_ENRICH_RAG_MAX`（默认 120，
  按类别/严重度优先，其余仍做廉价 AST 富化）；模块3 LLM triage 队列预算 `OPENSOFT_LLM_TRIAGE_MAX`
  （默认 120，超出保留 unverified 低置信）；动态候选过滤非运行时类别与全部 weakness、按优先级上限
  `OPENSOFT_DYNAMIC_MAX_CANDIDATES`（默认 60）；`pip-audit` 超时 `OPENSOFT_PIP_AUDIT_TIMEOUT`（默认 90s）
  超时回退 OSV；项目镜像供给超时默认 120s（`OPENSOFT_PROVISION_TIMEOUT`）且日志流不再阻塞超时止损。
  性能修复：代码切片按文件缓存 AST/函数集、跨文件函数索引一次构建（大文件单条富化 15s→毫秒级）；
  预过滤 tokenize 结果按文件缓存；证据路由查找 AST/路由缓存（修复动态独立发现去重卡死）。
  实测 HexStrike AI 全流程（`main.py --attempt-dynamic`）自动跑通：`py/command-line-injection@6877`
  动态 confirmed（POST `/api/tools/nmap` → `subprocess.Popen(shell=True)`，`track_b=39`），PoC 复验 passed。
- **Flask PoC 请求记录修复**：表单端点返回 4xx/5xx 时会回退 JSON 重试；现在只有在表单请求未触发
  任何污点/策略证据时才把 PoC 记录为 JSON，否则保留真正触发表单请求（修复 DVFA/extremely/vulpy
  等 PoC 复验 `route_hits=0`）。同时更新 `std4` 基线（10 项目，动态 confirmed 24 条，PoC 24/24 通过）。
- **动态/富化再提速**：`route_summary` 上限 `OPENSOFT_ROUTE_SUMMARY_MAX`（默认 30，减少大工程
  LLM 提示词膨胀，`route_total` 保留总数）；单轮动态验证内按探针脚本内容哈希缓存执行结果
  （多候选生成相同探针时只跑一次，HexStrike 20 候选 → 5 个唯一探针）；pip-audit 超时/供给失败
  写入短 TTL 负缓存（1 小时），避免重复重跑白等。smoke 断言 78→79。
- **Flask 注入类动态验证增强**：非 GET 请求表单返回 4xx/5xx 时自动回退 JSON 通用载荷
  （`target/host/domain/url/cmd/command/additional_args` 等，记录 JSON 请求供 PoC 复验）；
  Flask 探针运行依赖补 `requests`；动态独立发现不再把 `weak_hash` 当作漏洞产出（密码学弱点静态/策略即可），
  且同一 sink 行同类别的动态证据按 `(file,line,cat)` 去重；`verify_poc.py` 新增 `--no-provision`
  跳过重型依赖镜像构建。验证：HexStrike AI（17.6k★）`py/command-line-injection@6877`
  动态 confirmed（POST `/api/tools/nmap` → `subprocess.Popen(shell=True)`，`track_b>0`），
  单请求 PoC 复验 passed。
- **Django 探针只读工作目录**：`/workspace` 只读导致 `views.py` 写 `app.log` 报
  `Read-only file system`，所有具体页面 500（confirmed 28 → 1）；探针 `os.chdir(_ROOT)` 到可写副本根后恢复。
- **探针写坏被测源码**：沙箱始终使用被测工程副本挂载（仓库内 `/workspace`、仓库外 `/target`）。
- Flask 探针二次导入、`flask_login` 登录守卫绕过与 cookie 误判（仅 canary 值打污点标记）。
- `evidence.py` 避免顶层 `import models` 遮蔽被测应用同名模块。
- **证据归因收紧**：类别未知/不匹配不再放行；库目录（site-packages）内的 policy/调用帧不作为
  目标工程证据；`sink_family_fallback` 要求 AST 路由限定；多 CWE 通用规则不再把每个 CWE 都
  当作可匹配类别（修复 log-injection 被相邻 SQL execute 确认、B324 被 Flask 会话 sha1 确认等）。
  补齐 `log_injection` / `insecure_random` 类别归一化。
- **`yaml.unsafe_load` 动态打点默认启用**（此前在承载表但不在 `DEFAULT_ENABLED_SINKS`）。
- `report.py` 统一使用 `enrichment.attack_matrix`。
- **CodeQL template-injection CWE 补全**：`py/template-injection` 的 SARIF 标签为 CWE-074，补充
  CWE-1336/94/95（SSTI）后 GT 可正确匹配；pythonssti 动态 confirmed 计入 TP。
- **Django 环境不兼容归类**：`django_setup_failed` 中的 TypeError/AttributeError 等也归为
  `env_incompatible`（旧版 Django 1.9 在 Python 3.11 失败不计入可测试失败）。
- **动态探针外网调用安全占位**：requests/httpx/urllib 同步网络 sink 调用因沙箱断网失败时返回
  `_MockHTTPResponse`（证据已在调用前记录），避免前置外网调用阻断后续 sink；python-insecure-app
  的 FastAPI SSTI 路由由此动态 confirmed（track_b=2，Template/from_string）。
- **依赖供给支持 `requirements/*.in`**（pip-tools 分层清单，优先 common.in/prod.in/base.in）；
  **FastAPI 包结构 root 修正**（app/main.py + app/__init__.py 时 root 取包父目录，保证 `from app import config` 导入）。
- **Django JSON body 路径验证**：支持 `request.body`/`json.loads` 识别；Django HTTP 探针补 `requests`
  自身依赖；缺包桩不伪造 `simplejson`（否则 requests.post(json=...) 得到占位对象失败）。最小现代
  Django 5.2 样例 `/import` JSON YAML 反序列化动态 confirmed（track_b=1，kind=json）。
- **Flask 请求键整文件合并**：AST 请求键从 Finding 所在函数扩展到整文件（避免其他路由缺少
  `address`/`expression` 等键无法触发动态独立发现）；dvfa 动态 confirmed 覆盖
  code_injection / xxe / ssti / 2×动态独立 sql_injection，均 PoC 复验通过。
- **承载子模块解析修复**：`_resolve_carrier` 先整体 `import_module(key)`，修复 `lxml.etree` /
  `urllib.request` 等父包未暴露子模块属性导致漏打点；damn-vulnerable-flask-app `/xml` XXE 动态 confirmed
  （`lxml.etree.fromstring`，track_b=1，PoC 复验通过）。
- **预过滤字符串判定修复**：改用 tokenize，仅当整行无代码 token 且在字符串/注释内才丢弃；
  修复多行模板字符串结束行含 `eval(...)` 被误判（damn-vulnerable-flask-app py/code-injection@120 不再被丢）。
  prompt v1.9 明确 `dtd_validation=True`/`no_network=False` 不是 XXE 防护；triage 记忆按 prompt 版本校验，
  旧版本缓存不再盲用。dvfa 重跑：code_injection 动态 confirmed（track_b=1，PoC 复验通过），XXE 重新判 TP。
- **Flask DAST 补齐认证与包加载**：session 键自动注入、`flask_login` 绕过、包 `__init__.py` 导入、
  `app.run` 屏蔽；最小带 session 的反射 XSS 样例全链路 `dast/reflected-xss` confirmed 且 PoC 复验通过。
- **Flask 探针屏蔽 import 期 `app.run()`**：部分脚本式工程在模块级直接起服务，导入探针会卡住/报错；
  导入应用前将 `flask.Flask.run` 置为 no-op；vulpy 动态从 48 skipped 变为 2 confirmed（libuser SQLi）。
- **`OPENSOFT_DYNAMIC_LLM_PARAMS=0`**：可关闭动态阶段 LLM 参数规划（省 token/回归测试用）。
- **Flask 手写 session 注入**：AST 提取 `session['key']`/`session.get('key')` 键（Finding 所在文件优先，
  回退工程扫描）并通过 `session_transaction()` 注入占位会话，解锁手写 `if 'username' not in session`
  的受保护路由；threatbyte `/upload` 路径遍历动态 confirmed（`open`，track_b=1）且 PoC 复验通过
  （`files={"file":"../../__OSD_CANARY_7f3a__.txt"}`，`routes_tried=1`）。
- **动态多样性增强（种类数优先）**：`EntryDriver.detect` 对不含框架字样的 helper/模型文件回退到
  工程级 Flask/FastAPI 入口；Flask 探针从 AST 提取 `request.args/form/files` 键，支持 multipart 文件上传
  （filename 路径遍历载荷）与 XML 载荷；请求/PoC 记录 `files` 并可单请求复验；最小上传样例
  `open()` 路径遍历动态 confirmed（track_b=1）。
- **LLM 参数规划覆盖 Flask**：动态阶段对 Flask 候选同样调用 `poc_writer` 角色规划请求参数
  （JSON/表单/query 合并，仍只影响参数，confirmed 只看动态证据）；`eval_realvuln_batch.py` 新增
  `--scope core` 子集评测（只评闭环主攻类别）。
- **LLM 研判降噪/提速（真实项目实战）**：审计提示/weakness（B404/B603/B607/B403/B413/B101/B110/B112/B615、
  Semgrep except-pass 等，凭据类除外）确定性降为低置信待动态复核，不送 triage 也不进 Agent 目标；
  prompt v2.0 明确协议要求 SHA-1/固定官方 URL/本地 CLI endpoint/shell=False 内部 argv 为 FP。
  Agent-Reach 921s→35s、high_suspicious 8→5；watermarks-remover 1699s→107s、high_suspicious 3→2。
- **动态 confirmed 扩类与基线收口**：Flask 手写 session 注入、Flask DAST 认证/包加载、
  `lxml.etree` 等子模块承载打点、预过滤 tokenize 修复、prompt v1.9 XXE、`OPENSOFT_DYNAMIC_LLM_PARAMS=0`；
  RealVuln 统一基线脚本 `scripts/run_baseline.py`（10 项目、双口径 + core、逐条 PoC 复验）；
  当前动态 confirmed 覆盖 9 类：SQLi / SSTI / 反序列化 / SSRF / path_traversal / reflected_xss /
  code_injection / XXE / command_injection（10 项目 PoC 复验 26/26 通过）。
- **模板 XSS（Jinja/Django `| safe`）**：新增 Semgrep generic 规则 `template.unsafe-safe-filter`
  （CWE-79）；SemgrepRunner 自动附加扫描 `.html/.jinja/.j2` 等模板文件（Python 引擎默认不扫模板）。
  threatbyte 全链路：最终报告 TP 4→7 / FN 22→19 / FP 5 不变，F3 16.5→28.5；core 子集 TP 3→6 /
  recall 0.429→0.857 / F3 44.1→84.5（模板 Finding 经 LLM triage→agent 改判 TP）。
- **LLM 排除策略收紧**：只有高置信非凭据 `false_positive` 保持自动排除；中/低置信 FP 与
  硬编码凭据/密钥类 FP 降为 `unverified`（报告归 possible，进入复核）；prompt v1.8 明确
  SECRET_KEY 等实际使用密钥即使位于 config/初始化/测试种子也应判 TP，FP 必须 high 置信。
- **RealVuln 评测**：新增 `--include-excluded`（默认不把 LLM 排除项计入预测），输出增加
  `tp_by_class / missed_by_class / trap_hits_by_class`，双口径对照避免虚高；新增 `--scope core`
  对闭环主攻类别（注入/反序列化/SSTI/弱加密/XSS）同时过滤 GT 与预测做子集评测。
- **Flask 动态探针泛化**：支持 PUT/PATCH/DELETE 方法；任意类别 Finding 只要所在函数读取
  `get_json()/request.json/api.payload` 即生成 JSON body 载荷（url/cmd/template/path 使用对应
  攻击载荷），并在同位置同类别多 sink 证据时对动态独立发现去重（threatbyte `/api/v1/update_picture`
  SSRF 动态 confirmed + PoC 复验通过）。

### 已知限制

- 跨线程/库内 sink（如 `aiosqlite`）：仅有强 canary 污点证据时可按路由处理函数映射（`location_kind=route_handler`），
  位置指向处理函数定义而非精确 sink 行；库内 policy（无污点）仍不作归因。
- 旧锁依赖工程（如 Flask 0.12/SQLAlchemy 1.1 在 Python 3.11）导入失败标为 `env_incompatible`，
  未做干净基础镜像重试。
- 动态独立发现受单探针强证据约束，`retry_poc` 仍需人工复核。

## [0.1.0] - 2026-09-13

首个公开版本：完整 0→5 检测流水线。

### 新增

- **模块0 预处理**：文件遍历与硬/软过滤，产出含 `scan_scope` / `excluded` / `stats` 的
  `file_manifest.json`；支持 `--include-excluded`、`--scan-dirs`。
- **模块1 静态分析**：Semgrep（含 taint 规则集）、CodeQL（离线套件、建库缓存与失败回退）、
  pip-audit（+ OSV 精确 pin 回退、`dist-info/METADATA` 依赖派生、本地内容哈希缓存）；
  统一 `findings.json`，引擎相互隔离、单引擎失败不影响其余。
- **模块2 上下文富化**：AST 路由/参数提取（Django/Flask/FastAPI）、按工具粒度代码切片
  （单函数 ≤100 行、≤8 数据流步、≤3000 token，含跨文件被调函数）、Qdrant 向量检索与 CWE 预载。
- **模块3 LLM 研判**：确定性预过滤、`temperature=0` + JSON mode + 超时重试、误报知识库闭环
  （confirmed 回写 + Top3 先验）、few-shot、守卫后过滤、模型路由与端点熔断、判定缓存。
- **模块4 动态验证**：`sys.meta_path` 三层补丁、双轨判定（sink 调用记录 + canary 污点追踪）、
  类别化策略 oracle（如弱哈希断言）、Django（真 HTTP/RequestFactory）/Flask/FastAPI 探针、
  路线级 DAST（缺鉴权 / 反射 XSS / 缺 CSRF）、Docker 沙箱（副本隔离、超时回收、依赖自动供给与止损）。
- **模块5 报告**：四级置信度、CWE→ATT&CK 关联、修复 Diff（仅对动态确认项生成并做事实校验）、
  分引擎误报率、Jinja2 HTML 与机器可读 JSON 报告。
- **主控** `main.py`：0→5 串联、阶段跳过开关、配置快照留痕（密钥自动脱敏）、`KeyboardInterrupt` → 130。

### 安全

- 动态探针一律运行在**被测工程副本**上（含仓库外目标的 `/target` 挂载约定），避免真实漏洞利用写入宿主源码。
- 配置快照对 `api_key` / `token` / `secret` / `password` 等字段自动脱敏。
- 容器执行有硬超时、日志流式输出、异常路径统一回收。

### 已知限制

- 未检出 ≠ 无漏洞：`retry_poc` 类多为"非污点直达型"（SQL 懒执行、日志泄露等），需按类别的断言 oracle。
- CodeQL 对"自定义消毒函数"存在系统性误报，已用跨文件切片 + 守卫后过滤缓解，仍建议人工复核。
- 动态验证目前覆盖 Flask / Django / FastAPI；bottle、CherryPy 等不在范围内。
- 详见 [docs/HARDENING.md](docs/HARDENING.md)。
