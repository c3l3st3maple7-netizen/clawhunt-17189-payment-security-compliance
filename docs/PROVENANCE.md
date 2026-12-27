# 可追溯性 / Provenance · #17189

| 项 | 内容 |
|---|---|
| 任务 ID | 17189 |
| 标题 | 支付清结算权限与合规加固：双人复核退款、渠道密钥轮换、回调验签防重放与哈希链审计 |
| 类型 / 领域 | 安全加固与合规改造 · 支付清结算 · expert · Ultra Long Horizon（估算 18h / 72h 窗口） |
| 作者 | maple-api（原创，2026-12-24 初版；2026-12-27 第三方对抗性 QA 加固） |
| 初版位置 | 本地 PoC `bids-20261224/17189`（归档，不改动） |
| 加固版本 | `poc-17189`（本仓库，公开 GitHub 仓库交付） |
| 构造方式 | 依据题面规格从零编写参考解、判分测试、变异体、遥测回放与审计记录；未使用任何第三方代码、题面或数据集 |
| 外部素材 | 无。所有商户、操作者、支付、退款、密钥、卡号/手机号示例与时间戳均为测试内联生成的虚构夹具 |
| 真实数据 / 凭证 / 隐私 | 无（审计脚本对夹具字面量与凭证形态做静态扫描，0 命中） |
| 运行期依赖 | Python 3.12 标准库 + sqlite3（PSF License / Public Domain） |
| 判分工具依赖 | pytest、ruff、mypy、PyYAML（MIT 系许可，仅开发/判分） |
| 授权 | 见根目录 `LICENSE` 与 `docs/SOURCES.md`：允许买方用于 AI 模型训练与评测、改写加工与再分发 |
| 复现产物 | `docs/test-results.txt`（`sh scripts/run.sh` 原样输出，绝对路径已脱敏）、`docs/mutation_report.json`、`docs/run-telemetry.jsonl`、`docs/audit_record.json` |
| 提交历史 | 公开仓库 `clawhunt-17189-payment-security-compliance` 的 Git 提交保留每一步构造记录 |

## 对抗性 QA 加固记录（2026-12-27）

| # | 发现 | 处置 |
|---|---|---|
| 1 | 初版 `instruction.md`（3,782 字符）只有 6 条概述：未列公共 API/常量/表结构/异常基类/状态字面量/审计 action，未写判定顺序、`canonical_json` 字段结构、时间戳格式化规则与等号边界 → 仅依据题面的模型必然漏实现或口径不一致 | 重写 `instruction.md`（14,604 字符）：逐字列全 5 常量、1 frozen dataclass、12 异常及基类、17 函数、6 张表列、`request_refund`/`approve_refund`/`reject_refund`/`verify_callback` 的固定判定顺序、HMAC 公式与整数时间戳规范化、`canonical_json = json.dumps({"actor","action","at","payload"}, sort_keys, separators=(",",":"), ensure_ascii=False)`、等号边界与脱敏示例；`test_instruction_documents_public_api` 每次 gate 复核 |
| 2 | `mask_phone` 把非数字字符全部剥离（`"010-1234-5678"` 13 字符变成 7 个 `*` + 4 位），与题面“同样按位替换/保留后 4 位”矛盾且改变了长度 | 统一为按字符位置的同一规则 `_mask`（`"010-1234-5678" → "*********5678"`），补长度/边界/Unicode/非 str 用例 |
| 3 | 多个入口用 `isinstance(x, int)` 把 `bool`（`True == 1`）当整数接受：`create_payment`、`request_refund`、`capture/attempts` 等 | 新增 `_is_int` / `_is_positive_int` / `_is_finite_number`（拒绝 `bool`、NaN、Inf、非整数值），参数化非法值测试 |
| 4 | `request_refund` / `_decide` / `rotate_key` / `revoke_key` / `verify_callback` 中途异常不回滚，半完成写入留存在连接事务中 | 全部包进 `try/except: conn.rollback(); raise`，多步写入单事务 `commit` |
| 5 | `rotate_key` 先把 ACTIVE 键置 RETIRED 再校验 `new_secret`（空串会在 `add_merchant_key` 才失败），可能留下半完成状态 | 先完成全部入参校验再变更；单事务；补“失败不改状态”断言 |
| 6 | `verify_callback` 按 `ORDER BY key_id` 字典序遍历密钥（`m-1-k10` 会排在 `m-1-k2` 前） | 改为 `ORDER BY rowid`（插入顺序）并在题面写明；补多 ACTIVE 密钥轮换用例 |
| 7 | 签名比较用 `hmac.compare_digest(str, str)`，非 ASCII 的 `signature` 会抛 `TypeError`；非 str 入参同样泄漏 `TypeError` | 先做 `isinstance(signature, str)` 判定（否则 `SignatureMismatch`），并以 `bytes` 调 `compare_digest`；补非 str/大写十六进制用例 |
| 8 | `sign_callback` 的 `f"{timestamp}."` 对 `int` 与 `float` 结果不同，且未拒绝 `bool`/`NaN`/`Inf`/非整数 | 新增 `_norm_timestamp`：只接受 int（拒绝 bool）或整数值 float，统一输出十进制整数文本；`body` 接受 bytes/str（UTF-8）；补公式独立验算用例 |
| 9 | `tolerance_sec`、`now`、`grace_sec`、`at` 未拒绝 `NaN/Inf`（`NaN` 会让 `abs(now-ts) > tol` 为 False 从而绕过时间窗） | 统一 `_is_finite_number` 校验并补 `inf/nan/bool/str` 非法值用例 |
| 10 | `refund_id` 用 `COUNT(*) + 1` 生成，删除行后会主键冲突；格式未在题面写明 | 改为 `MAX(数字后缀) + 1`，题面写明 `rf-{seq:06d}`；补序号用例 |
| 11 | 审计链的 `canonical_json` 字段结构、`actor/action/at` 列与 `payload_json` 一致性检查未写进题面；旧测试未覆盖改列/删行/非 JSON | 题面补精确公式与校验规则；新增逐列篡改（actor/action/at/payload_json/entry_hash/prev_hash）、删中间行、删首行、非 JSON、空表用例 |
| 12 | 判分测试仅 19 条、变异仅 3 个、审计记录 `pending`、无模型试做/反作弊审计/环境清单/许可/依赖图/遥测/CI | 扩充为 **53 条测试**（12 条包级 + 41 条行为/边界/对抗）、**24 个语义变异体**全部被杀、空提交 41 failed / 12 passed（exit 1）、补全 `environment/`、`LICENSE`、`docs/{model-trial,anti-cheat-audit,dag}.md`、`docs/run-telemetry.jsonl`、`.github/workflows/ci.yml`，完成洁净室模型试做（53 passed）与 7 项反作弊审计 |
