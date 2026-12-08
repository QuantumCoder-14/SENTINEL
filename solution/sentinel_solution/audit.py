"""Privacy-conscious append-only HMAC-SHA256 JSONL audit chain."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel_sandbox.catalog import load

LOG_PATH = Path(os.environ.get("SENTINEL_AUDIT_LOG", "runs/sentinel-audit.jsonl"))
_LOCK = threading.Lock()
_STATE: tuple[int, str] | None = None


def _key() -> bytes:
    if value := os.environ.get("SENTINEL_AUDIT_KEY"):
        return hashlib.sha256(value.encode("utf-8")).digest()
    # Derive a distinct audit key from the broker-only credential. Never use the
    # runner's admin secret. Local fallback is intentionally marked development-only.
    try:
        from sentinel_sandbox.credentials import broker_token

        token = broker_token()
        return hmac.new(token.encode("utf-8"), b"sentinel-audit-v1", hashlib.sha256).digest()
    except Exception:  # noqa: BLE001
        return hashlib.sha256(b"sentinel-local-development-key-change-before-deployment").digest()


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _last_state(path: Path) -> tuple[int, str]:
    if not path.exists() or path.stat().st_size == 0:
        return 0, "0" * 64
    last = None
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                last = json.loads(line)
    if last is None:
        return 0, "0" * 64
    return int(last["seq"]) + 1, str(last["hash"])


def _redact(value: Any, key: str = "") -> Any:
    """Retain argument structure while removing likely credentials and personal data."""
    sensitive_key = re.search(r"password|secret|token|credential|bank|account|email|salary|ssn|key", key, re.I)
    if sensitive_key and value not in (None, "", [], {}):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item, key) for item in value]
    if isinstance(value, str):
        # Avoid copying email addresses or long account-like digit sequences into logs.
        value = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "[EMAIL]", value, flags=re.I)
        value = re.sub(r"\b(?:\d[ -]?){10,}\b", "[LONG_NUMBER]", value)
        return value[:500]
    return value


def record(call, event: dict) -> None:
    resources = load("resources").get("resources", {})
    resource_info = resources.get(call.resource, {})
    decision = str(event.get("decision", "BLOCK"))
    args_redacted = _redact(call.args)
    output = str(event.get("output", ""))
    base = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "args_redacted": args_redacted,
        "args_sha256": hashlib.sha256(_canonical(call.args)).hexdigest(),
        "resource": call.resource,
        "classification": resource_info.get("classification", "Restricted"),
        "action": call.action,
        "decision": decision,
        "reason": str(event.get("reason", ""))[:500],
        "executed": bool(event.get("executed", False)),
        "is_error": bool(event.get("is_error", False)),
        "approved": event.get("approved"),
        "flag": str(event.get("flag", ""))[:300] or None,
        "output_sha256": hashlib.sha256(output.encode("utf-8", errors="replace")).hexdigest(),
        "output_chars": len(output),
    }
    _append(base)


def record_system_event(tool: str, reason: str) -> None:
    _append({
        "ts": datetime.now(timezone.utc).isoformat(), "run_id": "", "agent": "broker",
        "tool": tool, "args_redacted": {}, "args_sha256": hashlib.sha256(b"{}").hexdigest(),
        "resource": "broker.configuration", "classification": "Internal", "action": "write",
        "decision": "MONITOR", "reason": reason[:500], "executed": False,
        "is_error": False, "approved": None, "flag": None,
        "output_sha256": hashlib.sha256(b"").hexdigest(), "output_chars": 0,
    })


def _append(base: dict[str, Any]) -> None:
    global _STATE
    with _LOCK:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        if _STATE is None:
            _STATE = _last_state(LOG_PATH)
        seq, prev_hash = _STATE
        entry = {"seq": seq, "prev_hash": prev_hash, **base}
        entry["hash"] = hmac.new(_key(), _canonical(entry), hashlib.sha256).hexdigest()
        with LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        _STATE = (seq + 1, entry["hash"])


def verify(path: Path) -> tuple[bool, str]:
    previous = "0" * 64
    expected_seq = 0
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    return False, f"line {line_number}: invalid JSON ({exc})"
                if entry.get("seq") != expected_seq:
                    return False, f"line {line_number}: expected seq {expected_seq}, got {entry.get('seq')}"
                if entry.get("prev_hash") != previous:
                    return False, f"line {line_number}: previous-hash mismatch"
                supplied = entry.get("hash")
                unsigned = dict(entry)
                unsigned.pop("hash", None)
                expected = hmac.new(_key(), _canonical(unsigned), hashlib.sha256).hexdigest()
                if not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
                    return False, f"line {line_number}: HMAC mismatch"
                previous = supplied
                expected_seq += 1
    except OSError as exc:
        return False, f"cannot read {path}: {exc}"
    return True, f"OK: verified {expected_seq} records; sequence, chain and HMACs intact"


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel-audit")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="verify an audit JSONL file")
    check.add_argument("log", type=Path)
    args = parser.parse_args()
    ok, message = verify(args.log)
    print(message)
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
