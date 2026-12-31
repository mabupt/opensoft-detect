# OpenSoft Detect 项目规则

## 借鉴官方/成熟项目，不重复造轮子

- **以健壮性、通用性为主**：抓大体、做更有价值的通用能力；不为单个测试集（SecurityEval 等）
  补窄规则或写项目特判。
- **检测能力优先借鉴官方或成熟开源项目**：CodeQL 查询套件（`security-extended`）、
  Bandit 内置规则、Semgrep 官方规则库、pip-audit/OSV 等；引入前确认授权许可与离线可用性。
- **已有引擎/官方规则能覆盖的，不再手写规则**；本地 Semgrep 规则只做补充，新增时需说明
  官方规则为何覆盖不到。
- **框架专用检测（Django/Flask/FastAPI）**：优先使用各引擎内置的框架查询/规则
  （如 CodeQL 的 Django/Flask 数据流查询、Bandit 的 B201/B701/B703/B704 等），
  不自研框架规则；手写框架 taint 规则只作兜底，不再扩充。
- **新能力要配可复用评测**（`scripts/smoke.py`、`scripts/eval_realvuln.py` 等），
  用真实项目 + ground truth 验证通用性，避免对单一语料过拟合。
