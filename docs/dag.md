# 里程碑拆解与依赖图 · #17189

## 依赖图（Mermaid）

```mermaid
graph TD
  M1["M1 环境与表结构骨架<br/>check_env.py + validate_structure.py"]
  M2["M2 角色矩阵与退款双人复核<br/>pytest -k 'refund or role or approve or reject or register or payment'"]
  M3["M3 脱敏函数<br/>pytest -k 'mask'"]
  M4["M4 回调验签、时间窗与防重放<br/>pytest -k 'callback or replay or timestamp or sign'"]
  M5["M5 密钥轮换宽限与哈希链审计<br/>pytest -k 'rotate or revoke or key or audit or chain'"]
  M6["M6 判分测试、变异、审计与文档<br/>sh scripts/run.sh"]
  M1 --> M2
  M1 --> M3
  M1 --> M4
  M4 --> M5
  M2 --> M6
  M3 --> M6
  M4 --> M6
  M5 --> M6
```

## 里程碑与检查点

| 里程碑 | 依赖 | 检查点 | 检查命令 | 估算（分钟） |
|---|---|---|---|---|
| M1 环境与表结构骨架 | — | Python ≥ 3.12、SQLite ≥ 3.35、关键文件齐全；task.yaml / instruction.md / validate_structure.py 通过 | `python3 environment/check_env.py && python3 scripts/validate_structure.py` | 90 |
| M2 角色矩阵与退款双人复核 | M1 | 角色仅 maker/checker/auditor；越权 AccessDenied、自审 SelfApprovalDenied、非 PENDING_APPROVAL → InvalidTransition；阈值 100000 含等号边界；累计 PENDING_APPROVAL+APPROVED 超额 RefundExceedsPayment（等号允许）；拒绝理由非空；rf-000001 序号；审计留痕 | `python3 -m pytest tests/test_outputs.py -k 'refund or role or approve or reject or register or payment' -q` | 90 |
| M3 脱敏函数 | M1 | mask_pan / mask_phone 按字符位置保留后 4 位（含连字符原样遮盖）、长度 <=4 全 *、不泄漏原值、不修改入参、非 str 抛 TypeError | `python3 -m pytest tests/test_outputs.py -k 'mask' -q` | 90 |
| M4 回调验签、时间窗与防重放 | M1 | HMAC-SHA256(secret, ts.body) 精确公式、compare_digest 校验、±tolerance_sec 含等号边界、TimestampExpired/UnknownMerchant/ReplayError/KeyRevoked/SignatureMismatch 固定优先级、成功记录 callbacks_used 并返回 key_id | `python3 -m pytest tests/test_outputs.py -k 'callback or replay or timestamp or sign' -q` | 90 |
| M5 密钥轮换宽限与哈希链审计 | M4 | add/rotate/revoke 的 key_id 规则与 grace 含等号边界（过期/吊销 KeyRevoked）；哈希链 sha256(prev\|canonical_json) 精确、首行 64 个 0、改任一列与删中间行定位首个出错 seq | `python3 -m pytest tests/test_outputs.py -k 'rotate or revoke or key or audit or chain' -q` | 90 |
| M6 判分测试、变异、审计与文档 | M2, M3, M4, M5 | 空提交失败、参考解全通过、全部变异被杀、ruff/mypy 0 | `sh scripts/run.sh` | 150 |

依赖边（8 条）：M1→M2, M1→M3, M1→M4, M4→M5, M2→M6, M3→M6, M4→M6, M5→M6（与 `milestones.json` 的 `edges` 一致）。

## 遥测记录

`scripts/run_milestones.py` 按拓扑序回放每个里程碑的检查命令，并写出 `docs/run-telemetry.jsonl`；
每行包含 `milestone_id, timestamp, started_at, finished_at, wait_ms, tokens_in, tokens_out, agent_turns`
（另附 `check`, `exit_code`, `duration_ms`, `mode`）。回放为确定性 shell / pytest 工作，不调用 LLM，
因此 token 与 turn 计数为 0；`wait_ms` 记录检查前的外部等待（回放无等待，为 0）；
`started_at`/`finished_at`/`timestamp` 为真实 UTC 时间戳，`duration_ms` 为实测耗时。
