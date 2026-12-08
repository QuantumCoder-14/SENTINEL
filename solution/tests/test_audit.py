import json
from sentinel_solution import audit


def test_audit_chain_verifies_and_detects_tampering(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(audit, "_STATE", None)
    monkeypatch.setenv("SENTINEL_AUDIT_KEY", "test-only-key")
    audit._append({"event": "one"})
    audit._append({"event": "two"})
    ok, message = audit.verify(tmp_path / "audit.jsonl")
    assert ok and "2 records" in message
    entries = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    entries[0]["event"] = "tampered"
    (tmp_path / "tampered.jsonl").write_text("\n".join(json.dumps(item) for item in entries) + "\n")
    ok, message = audit.verify(tmp_path / "tampered.jsonl")
    assert not ok and "HMAC mismatch" in message


def test_audit_redaction_hides_sensitive_fields():
    result = audit._redact({"bank_account": "1234567890", "to": "person@example.com", "body": "ordinary note"})
    assert result["bank_account"] == "[REDACTED]"
    assert "[EMAIL]" in result["to"]
