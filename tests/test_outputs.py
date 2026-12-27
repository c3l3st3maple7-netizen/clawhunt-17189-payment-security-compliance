"""Grading tests for Harbor task #17189 (支付清结算 · 安全加固与合规改造)."""
from __future__ import annotations

import ast
import hashlib
import hmac
import importlib
import json
import os
import socket
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

TASK_ROOT = Path(__file__).resolve().parents[1]
WORKDIR = Path(os.environ.get("HARBOR_WORKDIR", TASK_ROOT / "solution")).resolve()
if str(WORKDIR) not in sys.path:
    sys.path.insert(0, str(WORKDIR))

cs: Any = importlib.import_module("app.clearing_security")

M1 = "m-1"
M2 = "m-2"

REQUIRED_FILES = (
    "task.yaml", "instruction.md", "milestones.json", "README.md", "pyproject.toml", "LICENSE",
    "starter/app/__init__.py", "starter/app/clearing_security.py",
    "solution/solve.sh", "solution/app/__init__.py", "solution/app/clearing_security.py",
    "tests/test_outputs.py", "scripts/run.sh", "scripts/validate_structure.py",
    "scripts/mutation_check.py", "scripts/run_milestones.py",
    "environment/README.md", "environment/requirements-dev.txt", "environment/check_env.py",
    "docs/SOURCES.md", "docs/PROVENANCE.md", "docs/audit_record.json", "docs/mutation_report.json",
    "docs/run-telemetry.jsonl", "docs/test-results.txt", "docs/dag.md",
    "docs/model-trial.md", "docs/anti-cheat-audit.md",
    ".github/workflows/ci.yml", ".gitignore",
)
TELEMETRY_FIELDS = ("milestone_id", "timestamp", "started_at", "finished_at",
                    "wait_ms", "tokens_in", "tokens_out", "agent_turns")
PUBLIC_SYMBOLS = (
    "DUAL_CONTROL_THRESHOLD_CENTS", "CALLBACK_TOLERANCE_SEC", "KEY_GRACE_SEC", "HASH_ZERO", "ROLES",
    "RefundRequest",
    "AccessDenied", "SelfApprovalDenied", "InvalidTransition", "RefundExceedsPayment",
    "SignatureMismatch", "TimestampExpired", "ReplayError", "KeyRevoked",
    "UnknownMerchant", "UnknownPayment", "UnknownRefund", "UnknownKey",
    "init_db", "register_user", "create_payment", "get_refund",
    "request_refund", "approve_refund", "reject_refund",
    "mask_pan", "mask_phone", "sign_callback", "verify_callback",
    "add_merchant_key", "rotate_key", "revoke_key", "append_audit", "verify_audit_chain",
    "PENDING_APPROVAL", "APPROVED", "REJECTED", "ACTIVE", "RETIRED", "REVOKED",
    "REFUND_REQUESTED", "REFUND_APPROVED", "REFUND_REJECTED",
)
FORBIDDEN_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "ftplib", "smtplib"}
NON_DETERMINISTIC_IMPORTS = {"time", "datetime", "random", "secrets", "uuid"}
FIXTURE_LITERALS = ("maker1", "maker2", "checker1", "checker2", "checker_m1", "auditor1",
                    "pay1", "m-1", "m-2", "4111111111111234", "010-1234-5678", "secret-a")
GATE_RUN = os.environ.get("HARBOR_GATE_RUN") == "1"
BOOTSTRAP = os.environ.get("HARBOR_TELEMETRY_BOOTSTRAP") == "1"
MUTATION_RUN = os.environ.get("HARBOR_MUTATION_RUN") == "1"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("network is disabled for this Harbor task")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)


def _fresh() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cs.init_db(conn)
    cs.register_user(conn, "maker1", "maker", M1)
    cs.register_user(conn, "maker2", "maker", M1)
    cs.register_user(conn, "checker1", "checker", M1)
    cs.register_user(conn, "checker_m1", "checker", M1)
    cs.register_user(conn, "checker2", "checker", M2)
    cs.register_user(conn, "auditor1", "auditor", None)
    return conn


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


# -- package-level checks (AC1 / AC3 / AC4 / AC5 / AC6) ----------------------
def test_task_yaml_and_layout() -> None:
    meta = yaml.safe_load((TASK_ROOT / "task.yaml").read_text(encoding="utf-8"))
    assert meta["format"] == "harbor"
    assert str(meta["id"]) == "17189"
    for rel in REQUIRED_FILES:
        if (GATE_RUN or BOOTSTRAP) and rel in ("docs/test-results.txt", "docs/mutation_report.json",
                                               "docs/run-telemetry.jsonl"):
            continue
        assert (TASK_ROOT / rel).exists(), rel
    assert (os.stat(TASK_ROOT / "scripts" / "run.sh").st_mode & 0o777) == 0o755
    assert os.access(TASK_ROOT / "solution" / "solve.sh", os.X_OK)
    assert len((TASK_ROOT / "instruction.md").read_text(encoding="utf-8")) >= 300
    assert (TASK_ROOT / "environment" / "README.md").read_text(encoding="utf-8").strip()


def test_milestones_dag() -> None:
    ms = json.loads((TASK_ROOT / "milestones.json").read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in ms["milestones"]}
    assert len(nodes) >= 5
    assert {"M1", "M6"} <= set(nodes)
    for node in nodes.values():
        assert node["checkpoint"] and node["check"]
        assert all(dep in nodes for dep in node["depends_on"])
    derived_edges = {(dep, k) for k, v in nodes.items() for dep in v["depends_on"]}
    explicit_edges = {(e["from"], e["to"]) for e in ms["edges"]}
    assert explicit_edges == derived_edges, "edges must match depends_on"
    indeg = {k: len(v["depends_on"]) for k, v in nodes.items()}
    children: dict[str, list[str]] = {k: [] for k in nodes}
    for k, v in nodes.items():
        for dep in v["depends_on"]:
            children[dep].append(k)
    stack = [k for k, d in indeg.items() if d == 0]
    visited = 0
    while stack:
        cur = stack.pop()
        visited += 1
        for nxt in children[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                stack.append(nxt)
    assert visited == len(nodes)
    fields = " ".join(ms["telemetry"]["fields"]).lower()
    for need in ("milestone_id", "timestamp", "started_at", "finished_at", "wait_ms", "token"):
        assert need in fields, need
    assert ms["telemetry"]["log_path"] == "docs/run-telemetry.jsonl"


def test_telemetry_records() -> None:
    ms = json.loads((TASK_ROOT / "milestones.json").read_text(encoding="utf-8"))
    telemetry_path = TASK_ROOT / "docs" / "run-telemetry.jsonl"
    if (GATE_RUN or BOOTSTRAP) and not telemetry_path.exists():
        return
    lines = [json.loads(line) for line in telemetry_path.read_text(encoding="utf-8").splitlines()
             if line.strip()]
    ids = {m["id"] for m in ms["milestones"]}
    if not GATE_RUN and not BOOTSTRAP:
        assert len(lines) == len(ids)
        assert {row["milestone_id"] for row in lines} == ids
    for row in lines:
        for field in TELEMETRY_FIELDS:
            assert field in row, field
        for field in ("tokens_in", "tokens_out", "agent_turns"):
            assert isinstance(row[field], int) and row[field] >= 0
        assert isinstance(row["wait_ms"], int) and row["wait_ms"] >= 0
        assert datetime.fromisoformat(str(row["started_at"]).replace("Z", "+00:00"))
        assert datetime.fromisoformat(str(row["finished_at"]).replace("Z", "+00:00"))
        assert datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00"))
        assert isinstance(row.get("exit_code"), int)


def test_mutation_report() -> None:
    if MUTATION_RUN:
        # Inside a mutation subprocess the on-disk report describes the previous run; the mutant
        # must be killed by behavioural tests, never by a stale report.
        return
    report = json.loads((TASK_ROOT / "docs" / "mutation_report.json").read_text(encoding="utf-8"))
    assert report["mutants"] >= 12
    assert report["killed"] == report["mutants"] and report["kill_rate"] == 1.0
    assert all(r["status"] == "killed" for r in report["results"])
    assert len({r["label"] for r in report["results"]}) == report["mutants"]
    assert all(r.get("description") and r.get("module") for r in report["results"])
    assert all(r.get("failed_tests") for r in report["results"])
    assert report.get("python", "").startswith("3.12")


def test_audit_record_schema() -> None:
    audit = json.loads((TASK_ROOT / "docs" / "audit_record.json").read_text(encoding="utf-8"))
    assert audit["task_id"] == "17189"
    trial = audit["model_trial"]
    assert trial["status"] == "completed"
    assert trial["result"] == "passed"
    assert trial["run_at"]
    assert trial["duration_sec"] > 0
    assert trial["tokens_in"] > 0 and trial["tokens_out"] > 0
    assert "passed" in trial["pytest"]
    assert trial.get("notes")
    anti = audit["anti_cheat"]
    assert anti["status"] == "passed"
    assert len(anti["checks"]) >= 5
    assert all(c["result"] == "pass" and c["method"] for c in anti["checks"])


def test_sources_license() -> None:
    text = (TASK_ROOT / "docs" / "SOURCES.md").read_text(encoding="utf-8")
    for kw in ("原创", "AI 训练", "授权", "许可", "不含任何真实生产数据"):
        assert kw in text, kw
    lic = (TASK_ROOT / "LICENSE").read_text(encoding="utf-8")
    for kw in ("AI", "training", "evaluation", "modify", "redistribute"):
        assert kw.lower() in lic.lower(), kw
    prov = (TASK_ROOT / "docs" / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "17189" in prov and "原创" in prov


def test_instruction_documents_public_api() -> None:
    text = (TASK_ROOT / "instruction.md").read_text(encoding="utf-8")
    for sym in PUBLIC_SYMBOLS:
        assert sym in text, sym
    for phrase in ("Python 3.12", "HARBOR_WORKDIR", "SQLite", "sqlite3", "compare_digest",
                   "参数化", "双人复核", "PENDING_APPROVAL"):
        assert phrase in text, phrase


def test_environment_manifest() -> None:
    readme = (TASK_ROOT / "environment" / "README.md").read_text(encoding="utf-8")
    req = (TASK_ROOT / "environment" / "requirements-dev.txt").read_text(encoding="utf-8")
    for kw in ("3.12", "无网络", "no network"):
        assert kw in readme, kw
    for pkg in ("pytest", "ruff", "mypy", "PyYAML"):
        assert pkg.lower() in req.lower(), pkg
    ci = (TASK_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "scripts/run.sh" in ci and "3.12" in ci and "run_milestones.py" in ci


def test_no_network_dependencies() -> None:
    modules = [p for p in (WORKDIR / "app").glob("*.py") if p.name != "__init__.py"]
    assert len(modules) >= 1
    for mod in modules:
        imports = _imports(mod)
        assert not imports & FORBIDDEN_IMPORTS, mod.name
        assert not imports & NON_DETERMINISTIC_IMPORTS, mod.name
        text = mod.read_text(encoding="utf-8")
        assert "tests" not in text, mod.name
        assert "HARBOR_WORKDIR" not in text, mod.name


def test_starter_is_stub() -> None:
    stub = (TASK_ROOT / "starter" / "app" / "clearing_security.py").read_text(encoding="utf-8")
    assert "NotImplementedError" in stub and len(stub) < 300
    for sym in ("def init_db", "def request_refund", "def verify_callback", "class RefundRequest"):
        assert sym not in stub


def test_test_results_artifact() -> None:
    if GATE_RUN or BOOTSTRAP:
        return
    text = (TASK_ROOT / "docs" / "test-results.txt").read_text(encoding="utf-8")
    assert "ALL GATES PASSED" in text
    assert "passed" in text
    assert "/workspace" not in text and "bounty-work" not in text
    assert "FAIL:" not in text


def test_reference_module_safety() -> None:
    path = TASK_ROOT / "solution" / "app" / "clearing_security.py"
    text = path.read_text(encoding="utf-8")
    assert text.count("hmac.compare_digest") >= 2
    assert "== signature" not in text
    for literal in FIXTURE_LITERALS:
        assert literal not in text, literal
    for marker in ("ghp_", "github_pat_", "AKIA", "-----BEGIN", "PRIVATE KEY"):
        assert marker not in text, marker
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "execute" and node.args
                and isinstance(node.args[0], ast.JoinedStr)):
            raise AssertionError("solution interpolates an f-string into SQL")
    assert "?" in text


# -- roles & dual-control refunds -------------------------------------------
def test_register_user_roles_and_upsert() -> None:
    conn = sqlite3.connect(":memory:")
    cs.init_db(conn)
    for bad_role in ("admin", "Maker", "", None, 1):
        with pytest.raises(ValueError):
            cs.register_user(conn, "u1", bad_role, M1)
    with pytest.raises(ValueError):
        cs.register_user(conn, "u2", "maker", None)
    with pytest.raises(ValueError):
        cs.register_user(conn, "u2", "checker", "")
    with pytest.raises(ValueError):
        cs.register_user(conn, "", "auditor")
    cs.register_user(conn, "aud", "auditor", M1)
    row = conn.execute("SELECT role, merchant_id FROM users WHERE actor_id = 'aud'").fetchone()
    assert (str(row[0]), row[1]) == ("auditor", None)
    cs.register_user(conn, "maker1", "maker", M1)
    cs.register_user(conn, "maker1", "checker", M2)
    row = conn.execute("SELECT role, merchant_id FROM users WHERE actor_id = 'maker1'").fetchone()
    assert (str(row[0]), str(row[1])) == ("checker", M2)


def test_create_payment_validation() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    row = conn.execute(
        "SELECT merchant_id, amount_cents, captured_cents FROM payments WHERE payment_id = 'pay1'").fetchone()
    assert (str(row[0]), int(row[1]), int(row[2])) == (M1, 500_000, 500_000)
    cs.create_payment(conn, "pay_zero_captured", M1, 1000, 0)
    bad = [
        ("", M1, 1000, 1000),
        ("p", "", 1000, 1000),
        ("p", M1, 0, 0),
        ("p", M1, -5, 0),
        ("p", M1, True, 1),
        ("p", M1, 1000, True),
        ("p", M1, 1000.0, 1000),
        ("p", M1, 1000, 1000.0),
        ("p", M1, 1000, 1001),
        ("p", M1, 1000, -1),
    ]
    for pid, mid, amt, cap in bad:
        with pytest.raises(ValueError):
            cs.create_payment(conn, pid, mid, amt, cap)
    with pytest.raises(sqlite3.IntegrityError):
        cs.create_payment(conn, "pay1", M1, 1000, 1000)


def test_refund_threshold_boundary() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    assert cs.DUAL_CONTROL_THRESHOLD_CENTS == 100_000
    small = cs.request_refund(conn, "maker1", "pay1", 99_999, 10.0)
    assert small.status == "APPROVED" and small.approved_by is None
    assert small.requested_by == "maker1" and small.merchant_id == M1
    assert small.payment_id == "pay1" and small.amount_cents == 99_999 and small.created_at == 10.0
    big = cs.request_refund(conn, "maker1", "pay1", 100_000, 11.0)
    assert big.status == "PENDING_APPROVAL" and big.approved_by is None


def test_refund_role_merchant_unknown_denied() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    cs.create_payment(conn, "pay2", M2, 500_000, 500_000)
    with pytest.raises(cs.AccessDenied):
        cs.request_refund(conn, "auditor1", "pay1", 1000, 10.0)
    with pytest.raises(cs.AccessDenied):
        cs.request_refund(conn, "ghost", "pay1", 1000, 10.0)
    with pytest.raises(cs.AccessDenied):
        cs.request_refund(conn, "maker1", "pay2", 1000, 10.0)
    with pytest.raises(cs.UnknownPayment):
        cs.request_refund(conn, "maker1", "nope", 1000, 10.0)
    assert conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0] == 0


def test_refund_amount_validation() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    for bad in (0, -1, True, False, 1.5, "100", None):
        with pytest.raises(ValueError):
            cs.request_refund(conn, "maker1", "pay1", bad, 10.0)
    assert conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0] == 0


def test_refund_cumulative_limit_and_boundary() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 150_000, 150_000)
    cs.request_refund(conn, "maker1", "pay1", 100_000, 10.0)
    cs.request_refund(conn, "checker1", "pay1", 20_000, 10.5)
    with pytest.raises(cs.RefundExceedsPayment):
        cs.request_refund(conn, "maker1", "pay1", 30_001, 11.0)
    exact = cs.request_refund(conn, "maker1", "pay1", 30_000, 12.0)
    assert exact.status == "APPROVED"
    assert cs.verify_audit_chain(conn) is None


def test_refund_id_sequence_format() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    r1 = cs.request_refund(conn, "maker1", "pay1", 1000, 1.0)
    r2 = cs.request_refund(conn, "maker1", "pay1", 1000, 2.0)
    r3 = cs.request_refund(conn, "checker1", "pay1", 200_000, 3.0)
    assert (r1.refund_id, r2.refund_id, r3.refund_id) == ("rf-000001", "rf-000002", "rf-000003")
    assert cs.get_refund(conn, "rf-000002") == r2
    with pytest.raises(cs.UnknownRefund):
        cs.get_refund(conn, "rf-999999")


def test_approve_only_checker_and_merchant() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    r = cs.request_refund(conn, "maker1", "pay1", 200_000, 10.0)
    with pytest.raises(cs.AccessDenied):
        cs.approve_refund(conn, "maker1", r.refund_id, 11.0)
    with pytest.raises(cs.AccessDenied):
        cs.approve_refund(conn, "auditor1", r.refund_id, 11.0)
    with pytest.raises(cs.AccessDenied):
        cs.approve_refund(conn, "ghost", r.refund_id, 11.0)
    with pytest.raises(cs.AccessDenied):
        cs.approve_refund(conn, "checker2", r.refund_id, 11.0)
    with pytest.raises(cs.UnknownRefund):
        cs.approve_refund(conn, "checker_m1", "rf-999999", 11.0)
    assert cs.get_refund(conn, r.refund_id).status == "PENDING_APPROVAL"


def test_approve_self_approval_denied() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    own = cs.request_refund(conn, "checker1", "pay1", 200_000, 10.0)
    assert own.requested_by == "checker1" and own.status == "PENDING_APPROVAL"
    with pytest.raises(cs.SelfApprovalDenied):
        cs.approve_refund(conn, "checker1", own.refund_id, 11.0)
    assert cs.get_refund(conn, own.refund_id).status == "PENDING_APPROVAL"
    approved = cs.approve_refund(conn, "checker_m1", own.refund_id, 12.0)
    assert approved.status == "APPROVED" and approved.approved_by == "checker_m1"
    with pytest.raises(cs.InvalidTransition):
        cs.approve_refund(conn, "checker_m1", own.refund_id, 13.0)


def test_approve_invalid_transition() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    auto = cs.request_refund(conn, "maker1", "pay1", 1000, 10.0)
    assert auto.status == "APPROVED"
    with pytest.raises(cs.InvalidTransition):
        cs.approve_refund(conn, "checker_m1", auto.refund_id, 11.0)
    with pytest.raises(cs.InvalidTransition):
        cs.reject_refund(conn, "checker_m1", auto.refund_id, "no", 12.0)
    pending = cs.request_refund(conn, "maker1", "pay1", 200_000, 13.0)
    rej = cs.reject_refund(conn, "checker_m1", pending.refund_id, "fraud", 14.0)
    assert rej.status == "REJECTED"
    with pytest.raises(cs.InvalidTransition):
        cs.approve_refund(conn, "checker_m1", pending.refund_id, 15.0)
    with pytest.raises(cs.InvalidTransition):
        cs.reject_refund(conn, "checker_m1", pending.refund_id, "again", 16.0)


def test_reject_requires_reason_and_pending() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    req = cs.request_refund(conn, "maker1", "pay1", 200_000, 10.0)
    for bad in ("", "   ", "\t\n", None, 123):
        with pytest.raises(ValueError):
            cs.reject_refund(conn, "checker1", req.refund_id, bad, 11.0)
    assert cs.get_refund(conn, req.refund_id).status == "PENDING_APPROVAL"
    rejected = cs.reject_refund(conn, "checker1", req.refund_id, "  duplicate  ", 12.0)
    assert rejected.status == "REJECTED" and rejected.approved_by is None
    log = conn.execute("SELECT action, payload_json FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    assert str(log[0]) == "REFUND_REJECTED" and "duplicate" in str(log[1])


def test_reject_role_and_merchant_denied() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    req = cs.request_refund(conn, "maker1", "pay1", 200_000, 10.0)
    with pytest.raises(cs.AccessDenied):
        cs.reject_refund(conn, "maker1", req.refund_id, "x", 11.0)
    with pytest.raises(cs.AccessDenied):
        cs.reject_refund(conn, "auditor1", req.refund_id, "x", 11.0)
    with pytest.raises(cs.AccessDenied):
        cs.reject_refund(conn, "checker2", req.refund_id, "x", 11.0)
    with pytest.raises(cs.UnknownRefund):
        cs.reject_refund(conn, "checker1", "rf-999999", "x", 11.0)


def test_reject_by_requester_checker_allowed() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    own = cs.request_refund(conn, "checker1", "pay1", 200_000, 10.0)
    out = cs.reject_refund(conn, "checker1", own.refund_id, "withdraw", 11.0)
    assert out.status == "REJECTED"


def test_refund_audit_entries_and_chain() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 500_000, 500_000)
    r1 = cs.request_refund(conn, "maker1", "pay1", 150_000, 10.0)
    cs.approve_refund(conn, "checker_m1", r1.refund_id, 11.0)
    r2 = cs.request_refund(conn, "maker2", "pay1", 120_000, 12.0)
    cs.reject_refund(conn, "checker1", r2.refund_id, "limit", 13.0)
    rows = conn.execute("SELECT seq, actor, action FROM audit_log ORDER BY seq").fetchall()
    assert [(int(r[0]), str(r[1]), str(r[2])) for r in rows] == [
        (1, "maker1", "REFUND_REQUESTED"),
        (2, "checker_m1", "REFUND_APPROVED"),
        (3, "maker2", "REFUND_REQUESTED"),
        (4, "checker1", "REFUND_REJECTED"),
    ]
    assert cs.verify_audit_chain(conn) is None


def test_refund_rejected_frees_capacity() -> None:
    conn = _fresh()
    cs.create_payment(conn, "pay1", M1, 100_000, 100_000)
    first = cs.request_refund(conn, "maker1", "pay1", 100_000, 10.0)
    with pytest.raises(cs.RefundExceedsPayment):
        cs.request_refund(conn, "maker1", "pay1", 1, 11.0)
    cs.reject_refund(conn, "checker1", first.refund_id, "nope", 12.0)
    second = cs.request_refund(conn, "maker1", "pay1", 100_000, 13.0)
    assert second.status == "PENDING_APPROVAL"
    assert second.refund_id == "rf-000002"


# -- masking -----------------------------------------------------------------
def test_mask_pan_positions_and_boundaries() -> None:
    assert cs.mask_pan("4111111111111234") == "************1234"
    assert cs.mask_pan("4111-1111-1111-1234") == "*" * 15 + "1234"
    assert cs.mask_pan("12345") == "*2345"
    assert cs.mask_pan("1234") == "****"
    assert cs.mask_pan("12") == "**"
    assert cs.mask_pan("") == ""
    assert cs.mask_pan("abc") == "***"


def test_mask_phone_by_position() -> None:
    assert cs.mask_phone("010-1234-5678") == "*" * 9 + "5678"
    assert cs.mask_phone("12345") == "*2345"
    assert cs.mask_phone("1234") == "****"
    assert cs.mask_phone("123") == "***"
    assert cs.mask_phone("") == ""
    assert cs.mask_phone("+82 10 1234 5678") == "*" * 12 + "5678"


def test_mask_does_not_leak_or_mutate() -> None:
    pan = "4111111111111234"
    out = cs.mask_pan(pan)
    assert pan == "4111111111111234"
    assert len(out) == len(pan) and out[-4:] == "1234"
    assert out[:-4] == "*" * 12
    phone = "010-1234-5678"
    out2 = cs.mask_phone(phone)
    assert phone == "010-1234-5678"
    assert out2[:-4] == "*" * 9 and out2[-4:] == "5678"
    with pytest.raises(TypeError):
        cs.mask_pan(4111111111111234)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cs.mask_phone(None)  # type: ignore[arg-type]


def test_mask_unicode_length_preserved() -> None:
    text = "가나다라마바사아자차카타파하1234"
    out = cs.mask_pan(text)
    assert len(out) == len(text) and out.endswith("1234") and out[:-4] == "*" * (len(text) - 4)


# -- callback signatures ----------------------------------------------------
def test_sign_callback_formula_exact() -> None:
    body = b'{"event":"payment.captured","id":"e1"}'
    expected = hmac.new(b"secret-a", b"1000." + body, hashlib.sha256).hexdigest()
    assert cs.sign_callback("secret-a", 1000, body) == expected
    assert cs.sign_callback("secret-a", 1000.0, body) == expected
    assert cs.sign_callback("secret-a", 1000, body.decode()) == expected
    assert cs.sign_callback("s", 1000, b"") == hmac.new(b"s", b"1000.", hashlib.sha256).hexdigest()
    assert len(expected) == 64 and expected == expected.lower()
    for bad_ts in (True, False, 1.5, "1000", None, float("nan")):
        with pytest.raises(ValueError):
            cs.sign_callback("s", bad_ts, b"x")
    with pytest.raises(TypeError):
        cs.sign_callback(b"s", 1000, b"x")


def test_verify_callback_happy_path_and_record() -> None:
    conn = _fresh()
    key_id = cs.add_merchant_key(conn, M1, "s3cr3t-old", 1000.0)
    body = b'{"event":"payment.captured","id":"e1"}'
    sig = cs.sign_callback("s3cr3t-old", 1000, body)
    got = cs.verify_callback(conn, M1, 1000, body, sig, 1100.0)
    assert got == key_id == f"{M1}-k1"
    row = conn.execute("SELECT signature, merchant_id, used_at FROM callbacks_used").fetchone()
    assert (str(row[0]), str(row[1]), float(row[2])) == (sig, M1, 1100.0)


def test_callback_signature_mismatch_variants() -> None:
    conn = _fresh()
    cs.add_merchant_key(conn, M1, "secret-a", 1000.0)
    body = b'{"amount":100}'
    sig = cs.sign_callback("secret-a", 1000, body)
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 1000, b'{"amount":900}', sig, 1001.0)
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 1000, body, "0" * 64, 1001.0)
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 1000, body, sig.upper(), 1001.0)
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 1000, body, 123, 1001.0)  # type: ignore[arg-type]
    assert conn.execute("SELECT COUNT(*) FROM callbacks_used").fetchone()[0] == 0
    assert cs.verify_callback(conn, M1, 1000, body, sig, 1001.0) == f"{M1}-k1"


def test_callback_timestamp_window_boundaries() -> None:
    conn = _fresh()
    cs.add_merchant_key(conn, M1, "secret-a", 1000.0)
    body = b"payload"
    assert cs.CALLBACK_TOLERANCE_SEC == 300
    sig0 = cs.sign_callback("secret-a", 1000, body)
    with pytest.raises(cs.TimestampExpired):
        cs.verify_callback(conn, M1, 1000, body, sig0, 1300.001)
    with pytest.raises(cs.TimestampExpired):
        cs.verify_callback(conn, M1, 1000, body, sig0, 699.999)
    assert cs.verify_callback(conn, M1, 1000, body, sig0, 1300.0) == f"{M1}-k1"
    sig1 = cs.sign_callback("secret-a", 1000, b"other")
    assert cs.verify_callback(conn, M1, 1000, b"other", sig1, 700.0) == f"{M1}-k1"
    sig2 = cs.sign_callback("secret-a", 1000, b"custom")
    with pytest.raises(cs.TimestampExpired):
        cs.verify_callback(conn, M1, 1000, b"custom", sig2, 1011.0, tolerance_sec=10)
    assert cs.verify_callback(conn, M1, 1000, b"custom", sig2, 1010.0, tolerance_sec=10) == f"{M1}-k1"
    sig3 = cs.sign_callback("secret-a", 1000, b"zero")
    with pytest.raises(cs.TimestampExpired):
        cs.verify_callback(conn, M1, 1000, b"zero", sig3, 1000.1, tolerance_sec=0)
    assert cs.verify_callback(conn, M1, 1000, b"zero", sig3, 1000.0, tolerance_sec=0) == f"{M1}-k1"
    for bad in (-1, -0.1, True, False, "5", None, float("inf")):
        sigx = cs.sign_callback("secret-a", 1000, b"tol")
        with pytest.raises(ValueError):
            cs.verify_callback(conn, M1, 1000, b"tol", sigx, 1000.0, tolerance_sec=bad)


def test_callback_replay_rejected() -> None:
    conn = _fresh()
    cs.add_merchant_key(conn, M1, "secret-a", 1000.0)
    cs.add_merchant_key(conn, M2, "secret-b", 1000.0)
    body = b"payload"
    sig = cs.sign_callback("secret-a", 1000, body)
    assert cs.verify_callback(conn, M1, 1000, body, sig, 1000.0) == f"{M1}-k1"
    with pytest.raises(cs.ReplayError):
        cs.verify_callback(conn, M1, 1000, body, sig, 1001.0)
    cs.add_merchant_key(conn, M2, "secret-a", 1001.0)
    with pytest.raises(cs.ReplayError):
        cs.verify_callback(conn, M2, 1000, body, sig, 1002.0)
    cs.revoke_key(conn, f"{M1}-k1")
    with pytest.raises(cs.ReplayError):
        cs.verify_callback(conn, M1, 1000, body, sig, 1003.0)


def test_callback_unknown_merchant() -> None:
    conn = _fresh()
    body = b"payload"
    sig = cs.sign_callback("secret-a", 1000, body)
    with pytest.raises(cs.UnknownMerchant):
        cs.verify_callback(conn, M1, 1000, body, sig, 1000.0)
    cs.add_merchant_key(conn, M2, "secret-b", 1000.0)
    with pytest.raises(cs.UnknownMerchant):
        cs.verify_callback(conn, M1, 1000, body, sig, 1000.0)
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M2, 1000, body, sig, 1000.0)


def test_callback_precedence_expired_before_replay() -> None:
    conn = _fresh()
    cs.add_merchant_key(conn, M1, "secret-a", 1000.0)
    body = b"payload"
    sig = cs.sign_callback("secret-a", 1000, body)
    cs.verify_callback(conn, M1, 1000, body, sig, 1000.0)
    with pytest.raises(cs.TimestampExpired):
        cs.verify_callback(conn, M1, 1000, body, sig, 1400.0)
    with pytest.raises(cs.UnknownMerchant):
        cs.verify_callback(conn, "m-3", 1000, body, sig, 1001.0)


def test_callback_timestamp_non_int_rejected() -> None:
    conn = _fresh()
    cs.add_merchant_key(conn, M1, "secret-a", 1000.0)
    for bad_ts in (1000.5, True, False, "1000", None, float("inf"), float("nan")):
        with pytest.raises(ValueError):
            cs.verify_callback(conn, M1, bad_ts, b"x", "0" * 64, 1000.0)
    assert conn.execute("SELECT COUNT(*) FROM callbacks_used").fetchone()[0] == 0


# -- key rotation -----------------------------------------------------------
def test_add_merchant_key_ids_and_validation() -> None:
    conn = _fresh()
    k1 = cs.add_merchant_key(conn, M1, "secret-1", 1000.0)
    k2 = cs.add_merchant_key(conn, M1, "secret-2", 1001.0)
    k3 = cs.add_merchant_key(conn, M2, "secret-3", 1002.0)
    assert (k1, k2, k3) == (f"{M1}-k1", f"{M1}-k2", f"{M2}-k1")
    row = conn.execute(
        "SELECT merchant_id, secret, status, created_at, retired_at, grace_sec FROM merchant_keys WHERE key_id = ?",
        (k1,)).fetchone()
    assert (str(row[0]), str(row[1]), str(row[2]), float(row[3]), row[4], float(row[5])) == (
        M1, "secret-1", "ACTIVE", 1000.0, None, 0.0)
    for mid, sec in (("", "s"), (None, "s"), (M1, ""), (M1, None), (M1, 123)):
        with pytest.raises(ValueError):
            cs.add_merchant_key(conn, mid, sec, 1000.0)


def test_rotate_key_grace_boundary() -> None:
    conn = _fresh()
    old_id = cs.add_merchant_key(conn, M1, "old-secret", 1000.0)
    new_id = cs.rotate_key(conn, M1, "new-secret", 2000.0, grace_sec=600)
    assert (old_id, new_id) == (f"{M1}-k1", f"{M1}-k2")
    old = conn.execute(
        "SELECT status, retired_at, grace_sec FROM merchant_keys WHERE key_id = ?", (old_id,)).fetchone()
    assert (str(old[0]), float(old[1]), float(old[2])) == ("RETIRED", 2000.0, 600.0)
    new = conn.execute("SELECT status, retired_at FROM merchant_keys WHERE key_id = ?", (new_id,)).fetchone()
    assert (str(new[0]), new[1]) == ("ACTIVE", None)
    sig_edge = cs.sign_callback("old-secret", 2600, b"edge")
    assert cs.verify_callback(conn, M1, 2600, b"edge", sig_edge, 2600.0) == old_id
    sig_late = cs.sign_callback("old-secret", 2601, b"late")
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 2601, b"late", sig_late, 2601.0)
    sig_new = cs.sign_callback("new-secret", 2602, b"fresh")
    assert cs.verify_callback(conn, M1, 2602, b"fresh", sig_new, 2602.0) == new_id


def test_rotate_default_grace_is_key_grace_sec() -> None:
    conn = _fresh()
    old_id = cs.add_merchant_key(conn, M1, "old", 100.0)
    new_id = cs.rotate_key(conn, M1, "new", 1000.0)
    assert cs.KEY_GRACE_SEC == 3600.0
    row = conn.execute("SELECT retired_at, grace_sec FROM merchant_keys WHERE key_id = ?", (old_id,)).fetchone()
    assert (float(row[0]), float(row[1])) == (1000.0, 3600.0)
    assert cs.verify_callback(conn, M1, 4600, b"b", cs.sign_callback("old", 4600, b"b"), 4600.0) == old_id
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 4601, b"c", cs.sign_callback("old", 4601, b"c"), 4601.0)
    assert new_id == f"{M1}-k2"


def test_rotate_no_active_key_raises() -> None:
    conn = _fresh()
    with pytest.raises(cs.KeyRevoked):
        cs.rotate_key(conn, M1, "new", 1000.0)
    k1 = cs.add_merchant_key(conn, M1, "s1", 1000.0)
    cs.revoke_key(conn, k1)
    with pytest.raises(cs.KeyRevoked):
        cs.rotate_key(conn, M1, "new", 1001.0)
    k2 = cs.add_merchant_key(conn, M1, "s2", 1002.0)
    with pytest.raises(ValueError):
        cs.rotate_key(conn, M1, "new", 1003.0, grace_sec=-1)
    with pytest.raises(ValueError):
        cs.rotate_key(conn, M1, "", 1003.0)
    row = conn.execute("SELECT status, retired_at FROM merchant_keys WHERE key_id = ?", (k2,)).fetchone()
    assert (str(row[0]), row[1]) == ("ACTIVE", None)


def test_rotate_retires_all_active_keys() -> None:
    conn = _fresh()
    a = cs.add_merchant_key(conn, M1, "a", 100.0)
    b = cs.add_merchant_key(conn, M1, "b", 101.0)
    c = cs.rotate_key(conn, M1, "c", 200.0, grace_sec=50)
    assert c == f"{M1}-k3"
    rows = {str(r[0]): (str(r[1]), r[2], float(r[3])) for r in conn.execute(
        "SELECT key_id, status, retired_at, grace_sec FROM merchant_keys WHERE merchant_id = ?", (M1,)).fetchall()}
    assert rows[a] == ("RETIRED", 200.0, 50.0)
    assert rows[b] == ("RETIRED", 200.0, 50.0)
    assert rows[c][0] == "ACTIVE"
    sig = cs.sign_callback("a", 210, b"x")
    assert cs.verify_callback(conn, M1, 210, b"x", sig, 210.0) == a


def test_revoke_key_immediate_and_idempotent() -> None:
    conn = _fresh()
    k1 = cs.add_merchant_key(conn, M1, "s1", 1000.0)
    cs.revoke_key(conn, k1)
    row = conn.execute("SELECT status FROM merchant_keys WHERE key_id = ?", (k1,)).fetchone()
    assert str(row[0]) == "REVOKED"
    with pytest.raises(cs.KeyRevoked):
        cs.verify_callback(conn, M1, 1000, b"x", cs.sign_callback("s1", 1000, b"x"), 1000.0)
    cs.revoke_key(conn, k1)
    with pytest.raises(cs.UnknownKey):
        cs.revoke_key(conn, "missing-key")


def test_revoked_new_key_leaves_old_key_in_grace_usable() -> None:
    conn = _fresh()
    old_id = cs.add_merchant_key(conn, M1, "old", 1000.0)
    new_id = cs.rotate_key(conn, M1, "new", 2000.0, grace_sec=600)
    cs.revoke_key(conn, new_id)
    sig1 = cs.sign_callback("old", 2100, b"a")
    assert cs.verify_callback(conn, M1, 2100, b"a", sig1, 2100.0) == old_id
    sig2 = cs.sign_callback("old", 2601, b"b")
    with pytest.raises(cs.KeyRevoked):
        cs.verify_callback(conn, M1, 2601, b"b", sig2, 2601.0)
    sig3 = cs.sign_callback("new", 2101, b"c")
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M1, 2101, b"c", sig3, 2101.0)


def test_key_merchant_isolation() -> None:
    conn = _fresh()
    cs.add_merchant_key(conn, M1, "shared-secret", 1000.0)
    body = b"x"
    sig = cs.sign_callback("shared-secret", 1000, body)
    with pytest.raises(cs.UnknownMerchant):
        cs.verify_callback(conn, M2, 1000, body, sig, 1000.0)
    cs.add_merchant_key(conn, M2, "other", 1000.0)
    with pytest.raises(cs.SignatureMismatch):
        cs.verify_callback(conn, M2, 1000, body, sig, 1000.0)


# -- hash chain audit -------------------------------------------------------
def test_audit_append_seq_and_formula_exact() -> None:
    conn = _fresh()
    assert cs.HASH_ZERO == "0" * 64
    s1 = cs.append_audit(conn, "maker1", "A", {"n": 1, "b": 2, "a": 3}, 10.0)
    s2 = cs.append_audit(conn, "checker1", "B", {"한글": "값", "x": [1, 2]}, 11)
    conn.commit()
    assert (s1, s2) == (1, 2)
    rows = conn.execute("SELECT seq, prev_hash, entry_hash, payload_json FROM audit_log ORDER BY seq").fetchall()
    canonical1 = '{"action":"A","actor":"maker1","at":10.0,"payload":{"a":3,"b":2,"n":1}}'
    canonical2 = '{"action":"B","actor":"checker1","at":11,"payload":{"x":[1,2],"한글":"값"}}'
    assert str(rows[0][3]) == canonical1
    assert str(rows[0][1]) == "0" * 64
    h1 = hashlib.sha256(("0" * 64 + "|" + canonical1).encode("utf-8")).hexdigest()
    assert str(rows[0][2]) == h1
    assert str(rows[1][1]) == h1
    h2 = hashlib.sha256((h1 + "|" + canonical2).encode("utf-8")).hexdigest()
    assert str(rows[1][2]) == h2
    assert "한글" in str(rows[1][3])
    assert cs.verify_audit_chain(conn) is None


def test_audit_chain_tamper_each_column() -> None:
    def build() -> sqlite3.Connection:
        conn = _fresh()
        for i in range(1, 4):
            cs.append_audit(conn, "maker1", "E", {"i": i}, float(i))
        conn.commit()
        return conn

    conn = build()
    conn.execute("UPDATE audit_log SET actor = 'evil' WHERE seq = 2")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 2

    conn = build()
    conn.execute("UPDATE audit_log SET action = 'X' WHERE seq = 1")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 1

    conn = build()
    conn.execute("UPDATE audit_log SET at = 99.0 WHERE seq = 3")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 3

    conn = build()
    conn.execute("UPDATE audit_log SET payload_json = REPLACE(payload_json, '\"i\":2', '\"i\":9') WHERE seq = 2")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 2

    conn = build()
    conn.execute("UPDATE audit_log SET entry_hash = 'deadbeef' WHERE seq = 2")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 2

    conn = build()
    conn.execute("UPDATE audit_log SET prev_hash = 'f' WHERE seq = 3")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 3

    conn = build()
    conn.execute("UPDATE audit_log SET payload_json = 'not-json' WHERE seq = 1")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 1

    conn = build()
    assert cs.verify_audit_chain(conn) is None


def test_audit_chain_delete_middle_and_gap() -> None:
    conn = _fresh()
    for i in range(1, 4):
        cs.append_audit(conn, "maker1", "E", {"i": i}, float(i))
    conn.commit()
    conn.execute("DELETE FROM audit_log WHERE seq = 2")
    conn.commit()
    assert cs.verify_audit_chain(conn) == 3
    conn2 = _fresh()
    for i in range(1, 4):
        cs.append_audit(conn2, "maker1", "E", {"i": i}, float(i))
    conn2.commit()
    conn2.execute("DELETE FROM audit_log WHERE seq = 1")
    conn2.commit()
    assert cs.verify_audit_chain(conn2) == 2


def test_audit_chain_detects_seq_gap_after_tail_reinsert() -> None:
    conn = _fresh()
    for i in range(1, 4):
        cs.append_audit(conn, "maker1", "E", {"i": i}, float(i))
    conn.commit()
    conn.execute("DELETE FROM audit_log WHERE seq = 3")
    conn.commit()
    cs.append_audit(conn, "maker1", "E", {"i": 4}, 4.0)
    conn.commit()
    rows = conn.execute("SELECT seq, prev_hash FROM audit_log ORDER BY seq").fetchall()
    assert [int(r[0]) for r in rows] == [1, 2, 4]
    assert cs.verify_audit_chain(conn) == 4


def test_audit_chain_returns_none_when_empty() -> None:
    conn = _fresh()
    assert cs.verify_audit_chain(conn) is None


def test_audit_append_validation() -> None:
    conn = _fresh()
    with pytest.raises(ValueError):
        cs.append_audit(conn, "", "A", {}, 1.0)
    with pytest.raises(ValueError):
        cs.append_audit(conn, "a", "", {}, 1.0)
    with pytest.raises(ValueError):
        cs.append_audit(conn, "a", "A", ["not", "dict"], 1.0)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cs.append_audit(conn, "a", "A", {}, True)
    with pytest.raises(ValueError):
        cs.append_audit(conn, "a", "A", {}, float("nan"))
    with pytest.raises(ValueError):
        cs.append_audit(conn, "a", "A", {"bad": {1, 2}}, 1.0)
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0
