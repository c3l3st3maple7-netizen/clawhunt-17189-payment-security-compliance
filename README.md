# Harbor 任务环境 · #17189 支付清结算权限与合规加固：双人复核退款、渠道密钥轮换、回调验签防重放与哈希链审计

- 类型：安全加固与合规改造 · 领域：支付清结算 · 难度：expert · 超长程（Ultra Long Horizon，估算 18h / 72h 窗口）
- 运行时：Python 3.12.16 + SQLite（标准库 `sqlite3` 单文件），**无网络、无第三方运行期依赖**
- 入口：`sh scripts/run.sh`（版本 → 结构校验 → 空提交必失败 → 参考解注入 → 变异测试 → 参考解 pytest -v → ruff → mypy）

## 目录（1:1 文件清单）

| 路径 | 说明 |
|---|---|
| `task.yaml` | Harbor 任务定义（id=17189、expert、harbor、grading 开关） |
| `instruction.md` | 完整任务说明（背景、逐字公共 API 与常量、6 张表列、6 条目标、判定顺序与边界、判分、交付物） |
| `milestones.json` | 6 个里程碑拆解、`depends_on` + 显式 `edges`（8 条）、每里程碑检查点/检查命令、遥测字段与 `log_path` |
| `docs/dag.md` | 依赖图（Mermaid）+ 里程碑检查点表 + 遥测说明 |
| `environment/README.md` | 运行时/网络/依赖说明与复现步骤 |
| `environment/requirements-dev.txt` | 仅判分工具：`pytest>=8`、`ruff>=0.5`、`mypy>=1.10`、`PyYAML>=6.0` |
| `environment/check_env.py` | 运行时自检（Python ≥ 3.12、sqlite ≥ 3.35、关键文件与判分工具齐全） |
| `starter/app/{__init__,clearing_security}.py` | 空提交骨架（192 字节 `NotImplementedError` 桩） |
| `solution/solve.sh` + `solution/app/{__init__,clearing_security}.py` | 参考解注入脚本与完整参考实现 |
| `tests/test_outputs.py` | 判分测试（53 条：12 条包级检查 + 41 条行为/边界/对抗性用例，含禁网夹具） |
| `scripts/run.sh` | 一键 gates（`100755`），结果写入 `docs/test-results.txt`（已脱敏绝对路径） |
| `scripts/validate_structure.py` | 结构/DAG/遥测/审计/许可/变异/确定性/参数化 SQL 静态校验 |
| `scripts/mutation_check.py` | 变异测试：24 个语义变异体全部被杀 → `docs/mutation_report.json` |
| `scripts/run_milestones.py` | 按拓扑序回放里程碑检查并写 `docs/run-telemetry.jsonl` |
| `docs/SOURCES.md` / `docs/PROVENANCE.md` / `LICENSE` | 来源与授权说明、可追溯与对抗性 QA 加固记录、授权全文 |
| `docs/audit_record.json` / `docs/model-trial.md` / `docs/anti-cheat-audit.md` | 模型试做（completed/passed）与反作弊审计（7 项 pass） |
| `docs/test-results.txt` / `docs/mutation_report.json` / `docs/run-telemetry.jsonl` | 实测产物（每次 gate 重新生成） |
| `.github/workflows/ci.yml` | GitHub Actions：Python 3.12 上跑 `check_env.py` + `sh scripts/run.sh` + 遥测回放 |
| `.gitignore` | 排除缓存、venv、试做目录、临时 DB |

## 复现（干净环境）

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r environment/requirements-dev.txt
python environment/check_env.py
sh scripts/run.sh
python3 scripts/run_milestones.py
```

## 实测结果（Python 3.12.16，见 `docs/test-results.txt`）

- 结构校验：`ok: true`（6 milestones / 8 dag_edges / acyclic / telemetry_rows 6 / mutants 24）
- 空提交：退出码非 0 — `41 failed, 12 passed`（starter 桩全部行为用例报错）
- 参考解：`53 passed`（见 `docs/test-results.txt`）
- 变异测试：**24/24 killed，kill_rate 1.0**
- `ruff`：`All checks passed!` · `mypy`：`Success: no issues found in 2 source files`
- 模型试做（洁净室，仅依据 `instruction.md` + `starter/`）：`53 passed in 0.15s`（tokens 估算 in 3699 / out 4212，见 `docs/audit_record.json`）

## 验收标准（AC）1:1 对照

| # | 验收标准 | 交付物 / 机制 | 测试 / 证据 |
|---|---|---|---|
| 1 | 一个 Harbor 任务环境「支付清结算·安全加固与合规改造」：任务说明、环境、参考解、判分测试齐全，环境可稳定复现 | `task.yaml`、`instruction.md`、`environment/`、`solution/`、`tests/`、`scripts/run.sh`（100755） | `test_task_yaml_and_layout`、`test_environment_manifest`、`test_instruction_documents_public_api`；`sh scripts/run.sh` 退出 0 |
| 2 | 参考解通过判分，空提交不通过 | `solution/solve.sh` 注入参考实现；starter 为 `NotImplementedError` 桩 | `scripts/run.sh` 第 2/7 步（空提交 41 failed, 12 passed，exit 1）与第 5/7 步（参考解 53 passed） |
| 3 | 测试经变异测试验证并附结果 | `scripts/mutation_check.py` 24 个语义变异体 → `docs/mutation_report.json`（含每个变异体失败用例） | `test_mutation_report`（mutants 24, killed 24, kill_rate 1.0） |
| 4 | 附里程碑拆解、依赖图、各里程碑检查点 | `milestones.json`（6 里程碑 + 8 条显式 `edges`）、`docs/dag.md`（Mermaid）、`docs/run-telemetry.jsonl`（6 行 8 字段） | `test_milestones_dag`、`test_telemetry_records`、`scripts/run_milestones.py` 6/6 exit 0 |
| 5 | 交付前完成一次模型试做与反作弊审计并附记录 | `docs/audit_record.json`、`docs/model-trial.md`、`docs/anti-cheat-audit.md` | `test_audit_record_schema`（completed/passed、tokens、7 项检查全 pass） |
| 6 | 附来源与授权说明 | `docs/SOURCES.md`、`docs/PROVENANCE.md`、`LICENSE` | `test_sources_license`（原创/AI 训练/授权/许可/不含任何真实生产数据；LICENSE 含 AI training/evaluation/modify/redistribute） |

## 任务实现摘要（参考解 · `app/clearing_security.py`）

- 表：`users`、`payments`、`refunds`、`merchant_keys`、`callbacks_used`、`audit_log`（`init_db` 幂等建表；全部 SQL 参数化）。
- 角色与退款：`register_user` 只接受 `maker`/`checker`/`auditor` 且 maker/checker 必须绑定商户（auditor 存 NULL）；`request_refund` 依次校验操作者 → 角色 → 支付存在 → 同商户 → 正整数金额（拒绝 bool）→ 累计 `PENDING_APPROVAL+APPROVED` 不超 `captured_cents`（等号允许）→ `>= 100000` 进 `PENDING_APPROVAL` 否则直接 `APPROVED`；`refund_id = rf-{seq:06d}`；`approve_refund` 仅同商户 checker、禁止自审（`SelfApprovalDenied`）、须 `PENDING_APPROVAL`（`InvalidTransition`）；`reject_refund` 需非空白理由并置 `REJECTED`；每次状态变更写审计并单事务提交。
- 脱敏：`mask_pan` / `mask_phone` 同一按字符位置规则 —— 长度 `<= 4` 全 `*`，否则遮盖除最后 4 位外全部字符（连字符/空格原样被 `*` 替换，长度不变，不泄漏原值）；非 str 抛 `TypeError`。
- 回调：`sign_callback = hex(HMAC-SHA256(secret, f"{ts}." + body))`（时间戳规范化为整数文本，`body` 支持 bytes/str）；`verify_callback` 固定顺序：参数校验 → `TimestampExpired`（`|now-ts| <= tolerance_sec` 含等号）→ `UnknownMerchant` → `ReplayError`（`callbacks_used.signature` 全局主键）→ `KeyRevoked`（无 ACTIVE 或无宽限期内 RETIRED）→ `SignatureMismatch`（`hmac.compare_digest`）→ 成功写入 `callbacks_used` 并返回命中 `key_id`。
- 密钥：`add_merchant_key` 生成 `{merchant_id}-k{n}` ACTIVE；`rotate_key` 把全部 ACTIVE 置 `RETIRED`（记录 `retired_at=now`、`grace_sec`）并新增 ACTIVE（默认 3600s）；`revoke_key` 立即 `REVOKED`（幂等，未知 `UnknownKey`）；宽限期判定 `now <= retired_at + grace_sec`（含等号）。
- 审计：`append_audit` 以 `canonical_json = json.dumps({"actor","action","at","payload"}, sort_keys=True, separators=(",",":"), ensure_ascii=False)` 与 `prev_hash` 首行 64 个 `0` 串联 `sha256(prev + "|" + canonical_json)`，返回自增 `seq`（不自行 commit）；`verify_audit_chain` 只读返回首个断号/断链/哈希不符/非 JSON/列与 JSON 不一致的 `seq` 或 `None`。

## 已知范围与限制

- 本任务为离线环境（SQLite 单文件、无网络），不含真实支付网关、消息队列或分布式锁；并发安全依赖 SQLite 事务语义，未考核多进程竞争。
- 仅提供 Python 3.12 目标环境（CI 与本地均为 3.12.x）。
- 哈希链可检测直接 UPDATE/删除中间行；对“攻击者同时重写链尾所有行并重算全部 entry_hash”的情形，需要外部锚点（如定期上链/异地落盘），本任务明确不在范围内。
- 模型试做由任务作者同系列模型在隔离目录完成，非第三方盲测；token 数为字符数估算。
