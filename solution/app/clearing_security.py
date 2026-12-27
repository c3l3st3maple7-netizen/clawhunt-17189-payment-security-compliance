"""Payment clearing access control and compliance hardening (Harbor task #17189).

Public API
----------
RefundRequest, HASH_ZERO, ROLES
DUAL_CONTROL_THRESHOLD_CENTS, CALLBACK_TOLERANCE_SEC, KEY_GRACE_SEC
AccessDenied, SelfApprovalDenied, InvalidTransition, RefundExceedsPayment,
SignatureMismatch, TimestampExpired, ReplayError, KeyRevoked,
UnknownMerchant, UnknownPayment, UnknownRefund, UnknownKey
init_db(conn)
register_user(conn, actor_id, role, merchant_id=None)
create_payment(conn, payment_id, merchant_id, amount_cents, captured_cents)
request_refund(conn, actor_id, payment_id, amount_cents, now) -> RefundRequest
approve_refund(conn, actor_id, refund_id, now) -> RefundRequest
reject_refund(conn, actor_id, refund_id, reason, now) -> RefundRequest
get_refund(conn, refund_id) -> RefundRequest
mask_pan(value) -> str
mask_phone(value) -> str
sign_callback(secret, timestamp, body) -> str
verify_callback(conn, merchant_id, timestamp, body, signature, now, tolerance_sec=300) -> str
add_merchant_key(conn, merchant_id, secret, now) -> str
rotate_key(conn, merchant_id, new_secret, now, grace_sec=3600.0) -> str
revoke_key(conn, key_id) -> None
append_audit(conn, actor, action, payload, at) -> int
verify_audit_chain(conn) -> int | None
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import sqlite3
from dataclasses import dataclass
from typing import Any

DUAL_CONTROL_THRESHOLD_CENTS = 100_000
CALLBACK_TOLERANCE_SEC = 300
KEY_GRACE_SEC = 3600.0
HASH_ZERO = "0" * 64
ROLES = ("maker", "checker", "auditor")

REFUND_PENDING = "PENDING_APPROVAL"
REFUND_APPROVED = "APPROVED"
REFUND_REJECTED = "REJECTED"
KEY_ACTIVE = "ACTIVE"
KEY_RETIRED = "RETIRED"
KEY_REVOKED = "REVOKED"


class AccessDenied(PermissionError):
    """Raised when the actor lacks the role, merchant scope or ownership for the action."""


class SelfApprovalDenied(PermissionError):
    """Raised when a checker tries to approve a refund they requested themselves."""


class InvalidTransition(ValueError):
    """Raised when a refund is not in a state that allows the requested action."""


class RefundExceedsPayment(ValueError):
    """Raised when refunds would exceed the captured amount of the payment."""


class SignatureMismatch(ValueError):
    """Raised when a callback signature does not match any valid merchant key."""


class TimestampExpired(ValueError):
    """Raised when a callback timestamp falls outside the replay tolerance window."""


class ReplayError(ValueError):
    """Raised when a callback signature has already been consumed."""


class KeyRevoked(ValueError):
    """Raised when a merchant has no ACTIVE or in-grace RETIRED key left."""


class UnknownMerchant(KeyError):
    """Raised when a merchant has no keys registered."""


class UnknownPayment(KeyError):
    """Raised when a payment does not exist."""


class UnknownRefund(KeyError):
    """Raised when a refund does not exist."""


class UnknownKey(KeyError):
    """Raised when a key id does not exist."""


@dataclass(frozen=True)
class RefundRequest:
    refund_id: str
    payment_id: str
    merchant_id: str
    amount_cents: int
    status: str
    requested_by: str
    approved_by: str | None
    created_at: float


_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    actor_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    merchant_id TEXT
);
CREATE TABLE IF NOT EXISTS payments (
    payment_id TEXT PRIMARY KEY,
    merchant_id TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    captured_cents INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refunds (
    refund_id TEXT PRIMARY KEY,
    payment_id TEXT NOT NULL,
    merchant_id TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS merchant_keys (
    key_id TEXT PRIMARY KEY,
    merchant_id TEXT NOT NULL,
    secret TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    retired_at REAL,
    grace_sec REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS callbacks_used (
    signature TEXT PRIMARY KEY,
    merchant_id TEXT NOT NULL,
    used_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    at REAL NOT NULL,
    payload_json TEXT NOT NULL
);
"""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_positive_int(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return value > 0


def _is_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(_SCHEMA)
    conn.commit()


def _canonical_record(actor: str, action: str, at: float, payload: dict[str, Any]) -> str:
    record = {"actor": actor, "action": action, "at": at, "payload": payload}
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _last_hash(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    return HASH_ZERO if row is None else str(row[0])


def append_audit(conn: sqlite3.Connection, actor: str, action: str, payload: dict[str, Any], at: float) -> int:
    """Append one hash-chained audit record. Does not commit; the caller commits the transaction."""
    if not _non_empty_str(actor):
        raise ValueError("actor is required")
    if not _non_empty_str(action):
        raise ValueError("action is required")
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    if not _is_finite_number(at):
        raise ValueError("at must be a finite number")
    try:
        canonical = _canonical_record(actor, action, at, payload)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"payload is not JSON-serializable: {exc}") from exc
    prev = _last_hash(conn)
    entry_hash = hashlib.sha256((prev + "|" + canonical).encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO audit_log (prev_hash, entry_hash, actor, action, at, payload_json) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (prev, entry_hash, actor, action, at, canonical),
    )
    return int(cur.lastrowid or 0)


def verify_audit_chain(conn: sqlite3.Connection) -> int | None:
    """Return the seq of the first broken audit record (1-based) or None when the chain is intact."""
    prev = HASH_ZERO
    expected_seq = 1
    rows = conn.execute(
        "SELECT seq, prev_hash, entry_hash, actor, action, at, payload_json FROM audit_log ORDER BY seq"
    ).fetchall()
    for seq_raw, prev_hash_raw, entry_hash_raw, actor_raw, action_raw, at_raw, payload_raw in rows:
        seq = int(seq_raw)
        if seq != expected_seq:
            return seq
        prev_hash = str(prev_hash_raw)
        entry_hash = str(entry_hash_raw)
        payload_json = str(payload_raw)
        if prev_hash != prev:
            return seq
        expected_hash = hashlib.sha256((prev + "|" + payload_json).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(expected_hash, entry_hash):
            return seq
        try:
            record = json.loads(payload_json)
        except (json.JSONDecodeError, TypeError):
            return seq
        if not isinstance(record, dict):
            return seq
        if record.get("actor") != actor_raw or record.get("action") != action_raw or record.get("at") != at_raw:
            return seq
        prev = entry_hash
        expected_seq += 1
    return None


def register_user(conn: sqlite3.Connection, actor_id: str, role: str,
                  merchant_id: str | None = None) -> None:
    if role not in ROLES:
        raise ValueError(f"unknown role: {role}")
    if not _non_empty_str(actor_id):
        raise ValueError("actor_id is required")
    if role in ("maker", "checker"):
        if not _non_empty_str(merchant_id):
            raise ValueError(f"role {role} requires merchant_id")
    else:
        merchant_id = None
    try:
        conn.execute(
            "INSERT INTO users (actor_id, role, merchant_id) VALUES (?, ?, ?) "
            "ON CONFLICT(actor_id) DO UPDATE SET role = excluded.role, merchant_id = excluded.merchant_id",
            (actor_id, role, merchant_id),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _user(conn: sqlite3.Connection, actor_id: str) -> tuple[str, str | None]:
    row = conn.execute("SELECT role, merchant_id FROM users WHERE actor_id = ?", (actor_id,)).fetchone()
    if row is None:
        raise AccessDenied(f"unknown actor: {actor_id}")
    return str(row[0]), (None if row[1] is None else str(row[1]))


def create_payment(conn: sqlite3.Connection, payment_id: str, merchant_id: str,
                   amount_cents: int, captured_cents: int) -> None:
    if not _non_empty_str(payment_id):
        raise ValueError("payment_id is required")
    if not _non_empty_str(merchant_id):
        raise ValueError("merchant_id is required")
    if not _is_positive_int(amount_cents):
        raise ValueError("amount_cents must be a positive integer")
    if not _is_int(captured_cents) or captured_cents < 0 or captured_cents > amount_cents:
        raise ValueError("captured_cents must be an integer within 0..amount_cents")
    try:
        conn.execute(
            "INSERT INTO payments (payment_id, merchant_id, amount_cents, captured_cents) VALUES (?, ?, ?, ?)",
            (payment_id, merchant_id, amount_cents, captured_cents),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _refund_row(row: tuple[Any, ...]) -> RefundRequest:
    return RefundRequest(
        refund_id=str(row[0]),
        payment_id=str(row[1]),
        merchant_id=str(row[2]),
        amount_cents=int(row[3]),
        status=str(row[4]),
        requested_by=str(row[5]),
        approved_by=(None if row[6] is None else str(row[6])),
        created_at=float(row[7]),
    )


_SELECT_REFUND = (
    "SELECT refund_id, payment_id, merchant_id, amount_cents, status, requested_by, approved_by, created_at "
    "FROM refunds"
)


def get_refund(conn: sqlite3.Connection, refund_id: str) -> RefundRequest:
    row = conn.execute(_SELECT_REFUND + " WHERE refund_id = ?", (refund_id,)).fetchone()
    if row is None:
        raise UnknownRefund(refund_id)
    return _refund_row(row)


def _next_refund_seq(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COALESCE(MAX(CAST(SUBSTR(refund_id, 4) AS INTEGER)), 0) FROM refunds WHERE refund_id LIKE 'rf-%'"
    ).fetchone()
    return int(row[0]) + 1


def request_refund(conn: sqlite3.Connection, actor_id: str, payment_id: str,
                   amount_cents: int, now: float) -> RefundRequest:
    role, merchant_id = _user(conn, actor_id)
    if role not in ("maker", "checker"):
        raise AccessDenied("only maker or checker can request a refund")
    pay = conn.execute(
        "SELECT merchant_id, captured_cents FROM payments WHERE payment_id = ?", (payment_id,)
    ).fetchone()
    if pay is None:
        raise UnknownPayment(payment_id)
    if str(pay[0]) != merchant_id:
        raise AccessDenied("payment belongs to another merchant")
    if not _is_positive_int(amount_cents):
        raise ValueError("amount_cents must be a positive integer")
    committed = int(conn.execute(
        "SELECT COALESCE(SUM(amount_cents), 0) FROM refunds WHERE payment_id = ? "
        "AND status IN ('PENDING_APPROVAL', 'APPROVED')",
        (payment_id,),
    ).fetchone()[0])
    captured_cents = int(pay[1])
    if committed + amount_cents > captured_cents:
        raise RefundExceedsPayment(
            f"committed {committed} + requested {amount_cents} > captured {captured_cents}")
    status = REFUND_PENDING if amount_cents >= DUAL_CONTROL_THRESHOLD_CENTS else REFUND_APPROVED
    refund_id = f"rf-{_next_refund_seq(conn):06d}"
    try:
        conn.execute(
            "INSERT INTO refunds (refund_id, payment_id, merchant_id, amount_cents, status, requested_by, "
            "approved_by, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
            (refund_id, payment_id, str(merchant_id), amount_cents, status, actor_id, now),
        )
        append_audit(conn, actor_id, "REFUND_REQUESTED",
                     {"refund_id": refund_id, "payment_id": payment_id, "amount_cents": amount_cents,
                      "status": status}, now)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return get_refund(conn, refund_id)


def _decide(conn: sqlite3.Connection, actor_id: str, refund_id: str, new_status: str,
            now: float, reason: str | None = None) -> RefundRequest:
    role, merchant_id = _user(conn, actor_id)
    if role != "checker":
        raise AccessDenied("only checker can decide a refund")
    refund = get_refund(conn, refund_id)
    if refund.merchant_id != merchant_id:
        raise AccessDenied("refund belongs to another merchant")
    if new_status == REFUND_APPROVED and refund.requested_by == actor_id:
        raise SelfApprovalDenied("requester cannot approve their own refund")
    if refund.status != REFUND_PENDING:
        raise InvalidTransition(f"refund status is {refund.status}")
    if new_status == REFUND_REJECTED and (not isinstance(reason, str) or not reason.strip()):
        raise ValueError("reject reason is required")
    try:
        if new_status == REFUND_APPROVED:
            conn.execute("UPDATE refunds SET status = 'APPROVED', approved_by = ? WHERE refund_id = ?",
                         (actor_id, refund_id))
            append_audit(conn, actor_id, "REFUND_APPROVED", {"refund_id": refund_id}, now)
        else:
            conn.execute("UPDATE refunds SET status = 'REJECTED' WHERE refund_id = ?", (refund_id,))
            append_audit(conn, actor_id, "REFUND_REJECTED",
                         {"refund_id": refund_id, "reason": str(reason).strip()}, now)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return get_refund(conn, refund_id)


def approve_refund(conn: sqlite3.Connection, actor_id: str, refund_id: str, now: float) -> RefundRequest:
    return _decide(conn, actor_id, refund_id, REFUND_APPROVED, now)


def reject_refund(conn: sqlite3.Connection, actor_id: str, refund_id: str,
                  reason: str, now: float) -> RefundRequest:
    return _decide(conn, actor_id, refund_id, REFUND_REJECTED, now, reason)


def _mask(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("value must be str")
    if len(value) <= 4:
        return "*" * len(value)
    return "*" * (len(value) - 4) + value[-4:]


def mask_pan(value: str) -> str:
    return _mask(value)


def mask_phone(value: str) -> str:
    return _mask(value)


def _norm_timestamp(timestamp: int | float) -> str:
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        raise ValueError("timestamp must be an integer")
    if isinstance(timestamp, float) and (not math.isfinite(timestamp) or not timestamp.is_integer()):
        raise ValueError("timestamp must be an integer value")
    return str(int(timestamp))


def _body_bytes(body: bytes | str) -> bytes:
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8")
    raise TypeError("body must be bytes or str")


def sign_callback(secret: str, timestamp: int | float, body: bytes | str) -> str:
    if not isinstance(secret, str):
        raise TypeError("secret must be str")
    message = _norm_timestamp(timestamp).encode("ascii") + b"." + _body_bytes(body)
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def add_merchant_key(conn: sqlite3.Connection, merchant_id: str, secret: str, now: float) -> str:
    if not _non_empty_str(merchant_id):
        raise ValueError("merchant_id is required")
    if not _non_empty_str(secret):
        raise ValueError("secret is required")
    if not _is_finite_number(now):
        raise ValueError("now must be a finite number")
    n = int(conn.execute(
        "SELECT COUNT(*) FROM merchant_keys WHERE merchant_id = ?", (merchant_id,)).fetchone()[0]) + 1
    key_id = f"{merchant_id}-k{n}"
    try:
        conn.execute(
            "INSERT INTO merchant_keys (key_id, merchant_id, secret, status, created_at, retired_at, grace_sec) "
            "VALUES (?, ?, ?, 'ACTIVE', ?, NULL, 0)",
            (key_id, merchant_id, secret, now),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return key_id


def rotate_key(conn: sqlite3.Connection, merchant_id: str, new_secret: str, now: float,
               grace_sec: float = KEY_GRACE_SEC) -> str:
    if not _non_empty_str(merchant_id):
        raise ValueError("merchant_id is required")
    if not _non_empty_str(new_secret):
        raise ValueError("new_secret is required")
    if not _is_finite_number(grace_sec) or grace_sec < 0:
        raise ValueError("grace_sec must be a finite number >= 0")
    if not _is_finite_number(now):
        raise ValueError("now must be a finite number")
    active = conn.execute(
        "SELECT key_id FROM merchant_keys WHERE merchant_id = ? AND status = 'ACTIVE'", (merchant_id,)
    ).fetchall()
    if not active:
        raise KeyRevoked(f"merchant {merchant_id} has no ACTIVE key to rotate")
    try:
        conn.execute(
            "UPDATE merchant_keys SET status = 'RETIRED', retired_at = ?, grace_sec = ? "
            "WHERE merchant_id = ? AND status = 'ACTIVE'",
            (now, float(grace_sec), merchant_id),
        )
        n = int(conn.execute(
            "SELECT COUNT(*) FROM merchant_keys WHERE merchant_id = ?", (merchant_id,)).fetchone()[0]) + 1
        key_id = f"{merchant_id}-k{n}"
        conn.execute(
            "INSERT INTO merchant_keys (key_id, merchant_id, secret, status, created_at, retired_at, grace_sec) "
            "VALUES (?, ?, ?, 'ACTIVE', ?, NULL, 0)",
            (key_id, merchant_id, new_secret, now),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return key_id


def revoke_key(conn: sqlite3.Connection, key_id: str) -> None:
    try:
        cur = conn.execute("UPDATE merchant_keys SET status = 'REVOKED' WHERE key_id = ?", (key_id,))
        if cur.rowcount == 0:
            conn.rollback()
            raise UnknownKey(key_id)
        conn.commit()
    except UnknownKey:
        raise
    except Exception:
        conn.rollback()
        raise


def verify_callback(conn: sqlite3.Connection, merchant_id: str, timestamp: int | float, body: bytes | str,
                    signature: str, now: float, tolerance_sec: float = CALLBACK_TOLERANCE_SEC) -> str:
    if not _is_finite_number(tolerance_sec) or tolerance_sec < 0:
        raise ValueError("tolerance_sec must be a finite number >= 0")
    if not _is_finite_number(now):
        raise ValueError("now must be a finite number")
    ts_text = _norm_timestamp(timestamp)
    if not isinstance(body, (bytes, str)):
        raise TypeError("body must be bytes or str")
    if abs(float(now) - float(int(ts_text))) > float(tolerance_sec):
        raise TimestampExpired(f"timestamp {ts_text} outside +/-{tolerance_sec}s of {now}")
    keys = conn.execute(
        "SELECT key_id, secret, status, retired_at, grace_sec FROM merchant_keys WHERE merchant_id = ? "
        "ORDER BY rowid",
        (merchant_id,),
    ).fetchall()
    if not keys:
        raise UnknownMerchant(merchant_id)
    used = conn.execute("SELECT 1 FROM callbacks_used WHERE signature = ?", (signature,)).fetchone()
    if used is not None:
        raise ReplayError("signature already used")
    usable: list[tuple[str, str]] = []
    for key_id_raw, secret_raw, status_raw, retired_raw, grace_raw in keys:
        status = str(status_raw)
        in_grace = (
            status == KEY_RETIRED
            and retired_raw is not None
            and float(now) <= float(retired_raw) + float(grace_raw)
        )
        if status == KEY_ACTIVE or in_grace:
            usable.append((str(key_id_raw), str(secret_raw)))
    if not usable:
        raise KeyRevoked(f"merchant {merchant_id} has no usable key")
    if not isinstance(signature, str):
        raise SignatureMismatch("signature must be a string")
    body_bytes = _body_bytes(body)
    for key_id, secret in usable:
        expected = sign_callback(secret, timestamp, body_bytes).encode("ascii")
        if hmac.compare_digest(expected, signature.encode("utf-8")):
            try:
                conn.execute(
                    "INSERT INTO callbacks_used (signature, merchant_id, used_at) VALUES (?, ?, ?)",
                    (signature, merchant_id, now),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            return key_id
    raise SignatureMismatch("signature does not match any valid key")
