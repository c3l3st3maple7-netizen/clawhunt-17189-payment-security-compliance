# 任务：支付清结算权限与合规加固：双人复核退款、渠道密钥轮换、回调验签防重放与哈希链审计

## 背景
清结算后台任何一个运营都能单方面发起并放行大额退款，退款单和回调报文里的卡号、手机号明文落库，渠道回调可以被原样重放，
旧密钥下线后要么立即失效打断对账要么永久有效，审计日志还能被直接 UPDATE。团队需要一套可复现的合规改造环境来验证
职责分离、验签防重放、密钥轮换与防篡改留痕。

## 目标（交付的参考解须全部满足）
实现模块 `app/clearing_security.py`（仅标准库 + `sqlite3`），对外公共接口如下（判分测试按名称导入并断言）：

- 常量：`DUAL_CONTROL_THRESHOLD_CENTS = 100000`、`CALLBACK_TOLERANCE_SEC = 300`、`KEY_GRACE_SEC = 3600.0`、
  `HASH_ZERO = "0" * 64`（64 个字符 `0` 的字符串）、`ROLES = ("maker", "checker", "auditor")`。
- 状态字面量（字符串）：退款状态 `PENDING_APPROVAL` / `APPROVED` / `REJECTED`；
  密钥状态 `ACTIVE` / `RETIRED` / `REVOKED`；审计 action `REFUND_REQUESTED` / `REFUND_APPROVED` / `REFUND_REJECTED`。
- 数据结构（frozen dataclass）：`RefundRequest(refund_id, payment_id, merchant_id, amount_cents, status, requested_by, approved_by, created_at)`，
  其中 `approved_by` 为 `str | None`，`created_at` 为 `float`。
- 异常（基类必须一致）：
  - `AccessDenied(PermissionError)`、`SelfApprovalDenied(PermissionError)`；
  - `InvalidTransition(ValueError)`、`RefundExceedsPayment(ValueError)`、`SignatureMismatch(ValueError)`、
    `TimestampExpired(ValueError)`、`ReplayError(ValueError)`、`KeyRevoked(ValueError)`；
  - `UnknownMerchant(KeyError)`、`UnknownPayment(KeyError)`、`UnknownRefund(KeyError)`、`UnknownKey(KeyError)`。
- 函数：`init_db(conn)`、`register_user(conn, actor_id, role, merchant_id=None)`、
  `create_payment(conn, payment_id, merchant_id, amount_cents, captured_cents)`、
  `get_refund(conn, refund_id) -> RefundRequest`、
  `request_refund(conn, actor_id, payment_id, amount_cents, now) -> RefundRequest`、
  `approve_refund(conn, actor_id, refund_id, now) -> RefundRequest`、
  `reject_refund(conn, actor_id, refund_id, reason, now) -> RefundRequest`、
  `mask_pan(value) -> str`、`mask_phone(value) -> str`、
  `sign_callback(secret, timestamp, body) -> str`、
  `verify_callback(conn, merchant_id, timestamp, body, signature, now, tolerance_sec=CALLBACK_TOLERANCE_SEC) -> str`、
  `add_merchant_key(conn, merchant_id, secret, now) -> str`、
  `rotate_key(conn, merchant_id, new_secret, now, grace_sec=KEY_GRACE_SEC) -> str`、
  `revoke_key(conn, key_id) -> None`、
  `append_audit(conn, actor, action, payload, at) -> int`、`verify_audit_chain(conn) -> int | None`。

1. **表结构与基础操作**：`init_db(conn)` 用 `CREATE TABLE IF NOT EXISTS` 幂等建表并 `commit`：
   - `users(actor_id TEXT PRIMARY KEY, role TEXT NOT NULL, merchant_id TEXT)`
   - `payments(payment_id TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, amount_cents INTEGER NOT NULL, captured_cents INTEGER NOT NULL)`
   - `refunds(refund_id TEXT PRIMARY KEY, payment_id TEXT NOT NULL, merchant_id TEXT NOT NULL, amount_cents INTEGER NOT NULL, status TEXT NOT NULL, requested_by TEXT NOT NULL, approved_by TEXT, created_at REAL NOT NULL)`
   - `merchant_keys(key_id TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, secret TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL, retired_at REAL, grace_sec REAL NOT NULL DEFAULT 0)`
   - `callbacks_used(signature TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, used_at REAL NOT NULL)`
   - `audit_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, at REAL NOT NULL, payload_json TEXT NOT NULL)`
   - 全部 SQL 必须参数化绑定（不得把运行期值拼进 SQL 字符串）。
   - `register_user(conn, actor_id, role, merchant_id=None)`：`role` 只能是 `maker` / `checker` / `auditor`（其他抛 `ValueError`）；
     `actor_id` 为空串或非 str 抛 `ValueError`；`maker` / `checker` 必须提供非空 `merchant_id`（否则 `ValueError`）；
     `auditor` 忽略 `merchant_id` 并以 `NULL` 存储。同一 `actor_id` 重复注册时覆盖更新 `role` / `merchant_id`；`commit`。
   - `create_payment(conn, payment_id, merchant_id, amount_cents, captured_cents)`：`payment_id` / `merchant_id` 为空抛 `ValueError`；
     `amount_cents` 必须是正整数、`captured_cents` 必须是 `0 <= captured_cents <= amount_cents` 的整数（两者都**拒绝 `bool`**，`True`/`False` 不算整数），
     否则 `ValueError`；`payment_id` 重复触发 `sqlite3.IntegrityError`；`commit`。
   - `get_refund(conn, refund_id)`：不存在抛 `UnknownRefund`；返回 `RefundRequest`。

2. **角色与双人复核退款**：
   - `request_refund(conn, actor_id, payment_id, amount_cents, now)`，按以下顺序判定：
     1) `actor_id` 不存在 → `AccessDenied`；
     2) 角色不是 `maker` 或 `checker`（如 `auditor`）→ `AccessDenied`；
     3) `payment_id` 不存在 → `UnknownPayment`；
     4) 支付属于其他商户 → `AccessDenied`；
     5) `amount_cents` 不是正整数（**拒绝 `bool`、`float`、`0`、负数**）→ `ValueError`；
     6) 该支付上处于 `PENDING_APPROVAL` 或 `APPROVED` 状态的退款金额合计 `committed`（`REJECTED` 不计），
        若 `committed + amount_cents > captured_cents` → `RefundExceedsPayment`（**等号允许**，即 `== captured_cents` 合法）；
     7) `amount_cents >= DUAL_CONTROL_THRESHOLD_CENTS`（**含等号**）→ 新退款状态 `PENDING_APPROVAL`，否则直接 `APPROVED`；
     8) `refund_id = f"rf-{seq:06d}"`，`seq` 为该表已有 `refund_id` 数字后缀最大值 + 1（首单 `rf-000001`）；
        `requested_by=actor_id`、`created_at=now`、`approved_by=NULL`（自动通过的退款 `approved_by` 也为 `NULL`）；
     9) 写一条审计（`action="REFUND_REQUESTED"`，`payload={"refund_id","payment_id","amount_cents","status"}`）；与退款插入同一事务 `commit`，异常时 `rollback` 后重抛。
   - `approve_refund(conn, actor_id, refund_id, now)`，按以下顺序判定：
     1) `actor_id` 不存在或角色不是 `checker` → `AccessDenied`；
     2) 退款不存在 → `UnknownRefund`；
     3) 退款属于其他商户 → `AccessDenied`；
     4) `actor_id == requested_by`（申请人本人审批）→ `SelfApprovalDenied`；
     5) 状态不是 `PENDING_APPROVAL` → `InvalidTransition`；
     6) 置 `status="APPROVED"`、`approved_by=actor_id`，写审计 `action="REFUND_APPROVED"`、`payload={"refund_id": refund_id}`，`commit`，返回更新后的 `RefundRequest`。
   - `reject_refund(conn, actor_id, refund_id, reason, now)`，按以下顺序判定：
     1) `actor_id` 不存在或角色不是 `checker` → `AccessDenied`；
     2) 退款不存在 → `UnknownRefund`；
     3) 退款属于其他商户 → `AccessDenied`；
     4) 状态不是 `PENDING_APPROVAL` → `InvalidTransition`；
     5) `reason` 不是 str，或去除首尾空白后为空串 → `ValueError`（仅空白也算空）；
     6) 置 `status="REJECTED"`（`approved_by` 保持 `NULL`），写审计 `action="REFUND_REJECTED"`、`payload={"refund_id": refund_id, "reason": reason.strip()}`，`commit`，返回更新后的 `RefundRequest`。
     （`reject_refund` 不禁止申请人自己驳回，因为申请人本来就是 checker 时驳回不构成自批。）

3. **脱敏**：
   - `mask_pan(value)`：`value` 必须是 `str`（否则 `TypeError`）；长度 `<= 4` 时返回等长的全 `*`（空串返回空串）；
     长度 `> 4` 时**按字符位置**把除最后 4 个字符外的每个字符替换为 `*`、保留最后 4 个字符原样
     （例如 `mask_pan("4111111111111234") == "************1234"`、`mask_pan("1234") == "****"`、`mask_pan("12") == "**"`）。
   - `mask_phone(value)`：与 `mask_pan` **完全相同的按字符位置规则**（不去除连字符/空格等任何字符，
     例如 `mask_phone("010-1234-5678") == "*********5678"`、`mask_phone("12345") == "*2345"`、`mask_phone("123") == "***"`）。
   - 两者都不修改入参（返回新字符串），且返回串不得包含被遮盖位置的任何原字符。

4. **回调验签与防重放**：
   - `sign_callback(secret, timestamp, body) -> str`：
     `hex(HMAC-SHA256(key=secret.encode("utf-8"), msg=f"{ts}.".encode("ascii") + body_bytes))`。
     `timestamp` 必须是整数（`int`，**拒绝 `bool`**）或值为整数的 `float`，统一规范化为十进制整数文本 `ts`（如 `1000`，无小数点、无 `+` 号），
     非法抛 `ValueError`；`body` 接受 `bytes`，若为 `str` 则按 UTF-8 编码；`secret` 必须是 `str`（否则 `TypeError`）。
   - `verify_callback(conn, merchant_id, timestamp, body, signature, now, tolerance_sec=CALLBACK_TOLERANCE_SEC) -> str`：
     1) 校验 `tolerance_sec` 为 `>= 0` 的数值（拒绝 `bool`、负数）且 `timestamp` 合法（同 `sign_callback`），否则 `ValueError`；
     2) 时间窗：`abs(now - float(timestamp)) > tolerance_sec` → `TimestampExpired`（**等号允许**，即恰好等于 `tolerance_sec` 仍有效）；
     3) 该商户在 `merchant_keys` 中一行都没有 → `UnknownMerchant`；
     4) 该 `signature` 已存在于 `callbacks_used`（全局主键，不论商户）→ `ReplayError`；
     5) 可用密钥 = 状态 `ACTIVE` 的密钥，或状态 `RETIRED` 且 `retired_at is not None` 且 `now <= retired_at + grace_sec`（**等号含宽限边界**）的密钥；
        按密钥插入顺序（`rowid` 升序）检查；可用密钥为空 → `KeyRevoked`；
     6) 逐个可用密钥用 `sign_callback(secret, timestamp, body)` 重算并用 `hmac.compare_digest` 比较 `signature`：
        命中则把 `(signature, merchant_id, used_at=now)` 写入 `callbacks_used`、`commit`、返回命中的 `key_id`；
        全部不匹配 → `SignatureMismatch`（此前的失败不写 `callbacks_used`，修正签名后仍可用）。
     - 判定顺序固定为：参数校验 → `TimestampExpired` → `UnknownMerchant` → `ReplayError` → `KeyRevoked` → `SignatureMismatch` → 成功。

5. **渠道密钥轮换**：
   - `add_merchant_key(conn, merchant_id, secret, now) -> str`：`merchant_id` / `secret` 不是非空 `str` 抛 `ValueError`；
     `key_id = f"{merchant_id}-k{n}"`，`n` = 该商户已有 `merchant_keys` 行数 + 1；插入 `status="ACTIVE"`、`created_at=now`、`retired_at=NULL`、`grace_sec=0`，`commit`，返回 `key_id`。
     允许同一商户存在多张 `ACTIVE` 密钥（不强制唯一）。
   - `rotate_key(conn, merchant_id, new_secret, now, grace_sec=KEY_GRACE_SEC) -> str`：
     先校验 `new_secret` 为非空 `str`、`grace_sec` 为 `>= 0` 的数值（拒绝 `bool`、负数），否则 `ValueError` 且**不修改任何行**；
     该商户没有 `ACTIVE` 密钥 → `KeyRevoked`；否则把该商户全部 `ACTIVE` 密钥置 `status="RETIRED"`、`retired_at=now`、`grace_sec=grace_sec`，
     再以同一 `key_id` 规则新增一张 `ACTIVE` 密钥；单事务 `commit`，异常 `rollback` 后重抛；返回新 `key_id`。
   - `revoke_key(conn, key_id)`：把该 `key_id` 置 `status="REVOKED"`（`retired_at` / `grace_sec` 不变），`commit`；
     `key_id` 不存在 → `UnknownKey`；对已 `REVOKED` 或 `RETIRED` 的密钥再次调用是幂等成功（不报错）。
   - 被 `REVOKED` 的密钥立即不可用；`RETIRED` 密钥仅在宽限期内可用（见 `verify_callback` 第 5 步）。

6. **哈希链审计**：
   - `append_audit(conn, actor, action, payload, at) -> int`：
     `actor` / `action` 必须是非空 `str`，`payload` 必须是 `dict`，`at` 必须是数值（拒绝 `bool`），否则 `ValueError`；
     `canonical_json = json.dumps({"actor": actor, "action": action, "at": at, "payload": payload}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`；
     `prev_hash` = 上一条审计的 `entry_hash`（按 `seq DESC LIMIT 1`），空表时为 `HASH_ZERO`（64 个 `0`）；
     `entry_hash = sha256((prev_hash + "|" + canonical_json).encode("utf-8")).hexdigest()`；
     以 `prev_hash, entry_hash, actor, action, at, payload_json=canonical_json` 插入 `audit_log`，返回新行的 `seq`（1 起自增）；
     **不自行 `commit`**（由调用方 `commit`；`request_refund` / `approve_refund` / `reject_refund` 在同一事务内调用并提交）。
   - `verify_audit_chain(conn) -> int | None`：只读，按 `seq` 升序遍历 `audit_log`，期望 `seq` 从 1 连续递增、`prev_hash` 首行为 `HASH_ZERO`。
     对每行，以下任一成立即返回该行 `seq`（首个出问题的行）：`seq != 期望值`（缺行/断号）、
     `prev_hash != 上一行 entry_hash`、`sha256((prev_hash + "|" + payload_json).encode("utf-8")).hexdigest() != entry_hash`（用 `hmac.compare_digest`）、
     `payload_json` 不是合法 JSON 对象、或解析出的 `actor` / `action` / `at` 与同行的 `actor` / `action` / `at` 列不一致；
     全部通过或表为空返回 `None`。
   - 必须能检测：直接 `UPDATE` 任一列（`actor` / `action` / `at` / `payload_json` / `entry_hash` / `prev_hash`）、删除中间行（断号）。

## 环境约定
- Python 3.12，仅标准库 + sqlite3（SQLite 清结算安全库 payments / refunds / users / merchant_keys / callbacks_used / audit_log），无网络访问，无第三方 SDK，不得读取或导入判分测试。
- 交付目录 `app/`（包内模块 `clearing_security.py`），`HARBOR_WORKDIR` 指向提交根目录。
- 金额统一用整数分（cents）；时间戳用 Unix 秒（callback 的 `timestamp` 用整数秒，见上文）；时区无关；所有时间由调用方以 `now` 传入，实现不得依赖系统时钟或随机数。
- 运行期配置只读环境变量，代码内不得出现任何真实凭证、真实个人数据或生产数据。

## 判分
```sh
HARBOR_WORKDIR=<submission> python3 -m pytest tests/test_outputs.py -v
```
判分包含：结构检查（task.yaml / 里程碑 DAG / 遥测 / 审计记录 / 来源授权 / 环境清单）、参考解全量通过、空提交必须失败、变异测试全部被杀、ruff 与 mypy 0 错误。

## 交付物
- `app/clearing_security.py` 实现全部接口与 SQLite 表结构
- `tests/test_outputs.py` 判分测试全部通过
- `scripts/run.sh` 一键复现 gates
