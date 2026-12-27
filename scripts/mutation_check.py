#!/usr/bin/env python3
"""Mutation testing for #17189: apply semantic mutants to the reference module and require every one to be killed.

Writes docs/mutation_report.json with per-mutant label, module, description, status and failing tests.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

TASK_ROOT = Path(__file__).resolve().parents[1]
MODULE = "app/clearing_security.py"
MUTANTS = [
    {
        "label": "threshold_off_by_one",
        "description": "dual-control threshold uses > instead of >= (an exact 100000-cent refund is auto-approved)",
        "old": '    status = REFUND_PENDING if amount_cents >= DUAL_CONTROL_THRESHOLD_CENTS else REFUND_APPROVED',
        "new": '    status = REFUND_PENDING if amount_cents > DUAL_CONTROL_THRESHOLD_CENTS else REFUND_APPROVED',
    },
    {
        "label": "self_approval_allowed",
        "description": "approve_refund no longer rejects the requester approving their own refund",
        "old": '    if new_status == REFUND_APPROVED and refund.requested_by == actor_id:',
        "new": '    if False:',
    },
    {
        "label": "audit_hash_drops_prev",
        "description": "audit entry hash ignores the previous entry hash (chain broken)",
        "old": '    entry_hash = hashlib.sha256((prev + "|" + canonical).encode("utf-8")).hexdigest()',
        "new": '    entry_hash = hashlib.sha256(("|" + canonical).encode("utf-8")).hexdigest()',
    },
    {
        "label": "replay_check_removed",
        "description": "verify_callback skips the callbacks_used replay lookup",
        "old": '    if used is not None:\n        raise ReplayError("signature already used")',
        "new": '    if False:\n        raise ReplayError("signature already used")',
    },
    {
        "label": "callback_not_recorded",
        "description": "a verified callback signature is never persisted into callbacks_used",
        "old": '                    "INSERT INTO callbacks_used (signature, merchant_id, used_at) VALUES (?, ?, ?)",',
        "new": '                    "SELECT ?, ?, ?",',
    },
    {
        "label": "timestamp_window_strict",
        "description": "callback tolerance window excludes the exact +/- tolerance_sec boundary",
        "old": '    if abs(float(now) - float(int(ts_text))) > float(tolerance_sec):',
        "new": '    if abs(float(now) - float(int(ts_text))) >= float(tolerance_sec):',
    },
    {
        "label": "timestamp_window_removed",
        "description": "verify_callback never enforces the |now - timestamp| tolerance window",
        "old": '    if abs(float(now) - float(int(ts_text))) > float(tolerance_sec):',
        "new": '    if False:',
    },
    {
        "label": "grace_ignores_expiry",
        "description": "RETIRED keys stay usable forever regardless of retired_at + grace_sec",
        "old": '            and float(now) <= float(retired_raw) + float(grace_raw)',
        "new": '            and True',
    },
    {
        "label": "grace_boundary_strict",
        "description": "retired key grace window excludes the exact retired_at + grace_sec boundary",
        "old": '            and float(now) <= float(retired_raw) + float(grace_raw)',
        "new": '            and float(now) < float(retired_raw) + float(grace_raw)',
    },
    {
        "label": "rotate_keeps_old_active",
        "description": "rotate_key leaves the old keys in ACTIVE status instead of retiring them",
        "old": '"UPDATE merchant_keys SET status = \'RETIRED\', retired_at = ?, grace_sec = ? "',
        "new": '"UPDATE merchant_keys SET status = \'ACTIVE\', retired_at = ?, grace_sec = ? "',
    },
    {
        "label": "revoke_noop",
        "description": "revoke_key leaves the key status unchanged",
        "old": '        cur = conn.execute("UPDATE merchant_keys SET status = \'REVOKED\' WHERE key_id = ?", (key_id,))',
        "new": '        cur = conn.execute("UPDATE merchant_keys SET status = status WHERE key_id = ?", (key_id,))',
    },
    {
        "label": "mask_short_boundary_off_by_one",
        "description": "masking a 4-character value leaks the original instead of returning all stars",
        "old": '    if len(value) <= 4:\n        return "*" * len(value)',
        "new": '    if len(value) < 4:\n        return "*" * len(value)',
    },
    {
        "label": "mask_last4_off_by_one",
        "description": "masking keeps only the last 3 characters instead of 4",
        "old": '    return "*" * (len(value) - 4) + value[-4:]',
        "new": '    return "*" * (len(value) - 3) + value[-3:]',
    },
    {
        "label": "cumulative_excludes_pending",
        "description": "cumulative refund exposure ignores PENDING_APPROVAL refunds",
        "old": "\"AND status IN ('PENDING_APPROVAL', 'APPROVED')\",",
        "new": "\"AND status IN ('APPROVED')\",",
    },
    {
        "label": "cumulative_boundary_strict",
        "description": "refund cap rejects the exact captured_cents boundary",
        "old": '    if committed + amount_cents > captured_cents:',
        "new": '    if committed + amount_cents >= captured_cents:',
    },
    {
        "label": "pending_status_not_required",
        "description": "approve/reject no longer require the refund to be PENDING_APPROVAL",
        "old": '    if refund.status != REFUND_PENDING:\n        raise InvalidTransition(f"refund status is {refund.status}")',
        "new": '    if False:\n        raise InvalidTransition(f"refund status is {refund.status}")',
    },
    {
        "label": "reject_reason_not_validated",
        "description": "reject_refund accepts an empty or whitespace-only reason",
        "old": '    if new_status == REFUND_REJECTED and (not isinstance(reason, str) or not reason.strip()):',
        "new": '    if False:',
    },
    {
        "label": "cross_merchant_refund_allowed",
        "description": "request_refund allows a maker to request a refund on another merchant's payment",
        "old": '    if str(pay[0]) != merchant_id:\n        raise AccessDenied("payment belongs to another merchant")',
        "new": '    if False:\n        raise AccessDenied("payment belongs to another merchant")',
    },
    {
        "label": "decide_cross_merchant_allowed",
        "description": "approve/reject allow a checker of another merchant to decide the refund",
        "old": '    if refund.merchant_id != merchant_id:\n        raise AccessDenied("refund belongs to another merchant")',
        "new": '    if False:\n        raise AccessDenied("refund belongs to another merchant")',
    },
    {
        "label": "audit_verify_ignores_columns",
        "description": "verify_audit_chain no longer compares actor/action/at columns with the hashed payload_json",
        "old": '        if record.get("actor") != actor_raw or record.get("action") != action_raw or record.get("at") != at_raw:\n            return seq',
        "new": '        if False:\n            return seq',
    },
    {
        "label": "audit_verify_skips_gap",
        "description": "verify_audit_chain ignores missing seq numbers (deleted audit rows)",
        "old": '        if seq != expected_seq:\n            return seq',
        "new": '        if False:\n            return seq',
    },
    {
        "label": "bool_amount_accepted",
        "description": "_is_positive_int accepts bool True as an amount (isinstance(True, int) without bool guard)",
        "old": '    if isinstance(value, bool) or not isinstance(value, int):\n        return False\n    return value > 0',
        "new": '    if not isinstance(value, int):\n        return False\n    return value > 0',    },
    {
        "label": "sign_callback_missing_dot",
        "description": "sign_callback concatenates timestamp and body without the '.' separator",
        "old": '    message = _norm_timestamp(timestamp).encode("ascii") + b"." + _body_bytes(body)',
        "new": '    message = _norm_timestamp(timestamp).encode("ascii") + _body_bytes(body)',
    },
    {
        "label": "refund_seq_off_by_one",
        "description": "refund id sequence skips a number (max suffix + 2)",
        "old": '    return int(row[0]) + 1',
        "new": '    return int(row[0]) + 2',
    },
]

_FAILED = re.compile(r"FAILED (tests/[^\s:]+::[^\s]+)")


def main() -> int:
    workdir = Path(sys.argv[1]).resolve()
    source = (workdir / MODULE).read_text(encoding="utf-8")
    results: list[dict[str, object]] = []
    for mutant in MUTANTS:
        label = str(mutant["label"])
        old = str(mutant["old"])
        new = str(mutant["new"])
        if old not in source:
            results.append({"label": label, "module": MODULE, "description": mutant["description"],
                            "status": "invalid", "reason": "pattern not found"})
            continue
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "work"
            shutil.copytree(workdir, copy)
            (copy / MODULE).write_text(source.replace(old, new, 1), encoding="utf-8")
            env = dict(os.environ)
            env["HARBOR_WORKDIR"] = str(copy)
            env["HARBOR_GATE_RUN"] = "1"
            env["HARBOR_MUTATION_RUN"] = "1"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "tests/test_outputs.py", "-p", "no:cacheprovider"],
                cwd=TASK_ROOT, env=env, capture_output=True, text=True,
            )
            killed = proc.returncode != 0
            failed = sorted(set(_FAILED.findall(proc.stdout + proc.stderr)))[:6]
            results.append({
                "label": label,
                "module": MODULE,
                "description": mutant["description"],
                "status": "killed" if killed else "survived",
                "returncode": proc.returncode,
                "failed_tests": failed,
            })
    total = len(MUTANTS)
    killed_count = sum(1 for r in results if r["status"] == "killed")
    report = {
        "task_id": "17189",
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python": platform.python_version(),
        "mutants": total,
        "killed": killed_count,
        "kill_rate": round(killed_count / total, 3),
        "results": results,
    }
    out = TASK_ROOT / "docs" / "mutation_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0 if killed_count == total else 1


if __name__ == "__main__":
    sys.exit(main())
