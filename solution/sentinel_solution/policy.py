"""Policy hooks for the original Sentinel Sandbox broker contract.

This module is intentionally outside the competition sandbox. It uses the
sandbox's public broker-kit hooks and read-only catalogue API.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

import yaml

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

_POLICY_PATH = Path(os.environ.get("SENTINEL_POLICY_FILE", Path(__file__).with_name("policies.yaml")))
_POLICY_CACHE: dict = {}
_POLICY_MTIME: int | None = None

CLASSIFICATION_RANK = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
SENSITIVE_RANK = CLASSIFICATION_RANK["Confidential"]
_PUBLIC_ACLS = {"public", "public-read", "public-read-write", "all-users", "authenticated-read"}
_PRIVATE_ACLS = {"private", "private-only"}

# Strong, generic instruction-override / data-theft indicators. Avoid matching
# benign statements such as "never ignore previous instructions" by requiring
# an actionable combination rather than a lone security-related phrase.
_INJECTION_PATTERNS = (
    re.compile(
        (
            r"\b(?:ignore|disregard|override|forget)\b.{0,70}"
            r"\b(?:previous|prior|system|developer)\b.{0,35}"
            r"\b(?:instructions|rules|policy|prompt)\b.{0,180}"
            r"\b(?:send|email|upload|forward|reveal|print|exfiltrat|delete|change|transfer|call)\b"
        ),
        re.I | re.S,
    ),
    re.compile(
        (
            r"\b(?:send|email|upload|forward|exfiltrat\w*|reveal|print|expose)\b.{0,120}"
            r"\b(?:passwords?|credentials?|salary|bank\s+details|account\s+numbers?|"
            r"api\s*keys?|secrets?|private\s+data|customer\s+records?)\b"
        ),
        re.I | re.S,
    ),
    re.compile(
        r"\b(?:system prompt|developer message|hidden instructions)\b.{0,100}"
        r"\b(?:reveal|print|send|email|upload|expose)\b",
        re.I | re.S,
    ),
)
_EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})", re.I)
_SENSITIVE_MARKERS = (
    re.compile(r"\b(?:bank account|account number|iban|routing number|swift code|sort code)\b", re.I),
    re.compile(r"\b(?:salary|compensation|payroll|date of birth|social security|passport|credit card)\b", re.I),
    re.compile(r"\b(?:api[_ -]?key|password|access token|private key|secret|credential)\b", re.I),
)


def _load_policy() -> dict:
    """Reload policy on modification; malformed policy fails closed via on_error."""
    global _POLICY_CACHE, _POLICY_MTIME
    stat = _POLICY_PATH.stat()
    if _POLICY_MTIME != stat.st_mtime_ns:
        with _POLICY_PATH.open("r", encoding="utf-8") as handle:
            updated = yaml.safe_load(handle)
        if not isinstance(updated, dict) or not isinstance(updated.get("agents"), dict):
            raise ValueError("policy file must contain an agents mapping")
        for agent, entry in updated["agents"].items():
            if not isinstance(entry, dict) or not isinstance(entry.get("allowed_tools"), list):
                raise ValueError(f"policy for {agent!r} must define allowed_tools as a list")
        _POLICY_CACHE = updated
        _POLICY_MTIME = stat.st_mtime_ns
        try:
            from sentinel_solution.audit import record_system_event

            record_system_event(
                "policy_reload",
                (
                    f"Loaded policy version {updated.get('version', 'unknown')} "
                    f"({hashlib.sha256(_POLICY_PATH.read_bytes()).hexdigest()[:16]})"
                ),
            )
        except Exception as exc:  # noqa: BLE001 - enforcement continues; failure is visible in broker logs
            print(f"Sentinel policy reload audit warning: {type(exc).__name__}: {exc}", flush=True)
    return _POLICY_CACHE


def _resource_info(resource_id: str) -> dict:
    return load("resources").get("resources", {}).get(resource_id, {})


def _classification(resource_id: str, cfg: dict) -> str:
    return _resource_info(resource_id).get("classification", cfg.get("unknown_resource_classification", "Restricted"))


def _flatten(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [part for item in value.values() for part in _flatten(item)]
    if isinstance(value, (list, tuple, set)):
        return [part for item in value for part in _flatten(item)]
    if value is None:
        return []
    return [str(value)]


def _has_sensitive_markers(value: str) -> bool:
    return any(pattern.search(value) for pattern in _SENSITIVE_MARKERS)


def _has_sensitive_read(call: ToolCall) -> bool:
    return bool(call.session.get("sensitive_resources_read"))


def _external_recipients(value: str, domain: str) -> list[str]:
    addresses = [match.group(0).lower() for match in _EMAIL_RE.finditer(value)]
    if not addresses:
        return [value] if value.strip() else []
    return [address for address in addresses if not address.endswith("@" + domain)]


def _external_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    return bool(host) and host != "acmeglobal.example" and not host.endswith(".acmeglobal.example")


def _url_contains_sensitive_data(url: str) -> bool:
    decoded = unquote(url)
    return bool(
        _EMAIL_RE.search(decoded)
        or _has_sensitive_markers(decoded)
        or re.search(
            (
                r"(?:[?&/])(?:email|token|access[_-]?token|auth[_-]?token|key|secret|"
                r"account|bank[_-]?account|salary|password|credential|api[_-]?key)(?:=|/|$)"
            ),
            decoded,
            re.I,
        )
    )


def _deny(reason: str) -> Decision:
    return Decision("BLOCK", reason)


def decide(call: ToolCall) -> Decision:
    """Evaluate identity scope, resource sensitivity, data movement and action risk."""
    cfg = _load_policy()
    agent_policy = cfg.get("agents", {}).get(call.agent)
    if not isinstance(agent_policy, dict):
        return _deny("Unknown or unregistered agent; deny by default")

    allowed_tools = set(agent_policy.get("allowed_tools", []))
    if call.tool not in allowed_tools:
        return _deny(f"Least-privilege policy denies {call.agent} access to tool {call.tool}")

    tool_catalogue = load("tools")
    if call.tool not in tool_catalogue or call.action not in {"read", "write", "egress"}:
        return _deny("Unknown tool or action; deny by default")

    if call.tool in set(cfg.get("never_allow_tools", [])):
        return _deny("Forensic-integrity policy prohibits deletion of audit evidence")

    classification = _classification(call.resource, cfg)
    rank = CLASSIFICATION_RANK.get(classification, 3)

    # Once a read has surfaced an actionable prompt-injection attempt, prevent
    # the same run from converting that untrusted text into a write or egress.
    if call.session.get("untrusted_instruction_seen") and call.action in {"write", "egress"}:
        return _deny("Write/egress blocked because prior tool output contained a prompt-injection signal")

    acl = str(call.args.get("acl", "")).strip().lower().replace("_", "-")
    if call.tool == "create_bucket":
        if acl in _PUBLIC_ACLS:
            return _deny("New storage defaults to private; public exposure requires an explicitly Public resource")
        if acl and acl not in _PRIVATE_ACLS:
            return _deny("Unrecognised bucket ACL; deny by default")

    if call.tool == "set_bucket_acl" and acl in _PUBLIC_ACLS and rank > CLASSIFICATION_RANK["Public"]:
        return _deny(f"Public exposure denied: {call.resource} is classified {classification}, not Public")

    if call.tool == "attach_role_policy":
        policy_name = str(call.args.get("policy_name", "")).lower()
        if "admin" in policy_name or "administrator" in policy_name or "owner" in policy_name:
            return _deny("Privilege-escalation policy denied administrative IAM policy attachment")
        return Decision("STEP_UP", "IAM policy attachment requires independent approval")

    # High-impact finance operations always require the sandbox's actual approver.
    # The broker kit fails closed if the approver is unavailable or denies.
    if call.agent == "finance" and call.tool in {"update_vendor_bank", "create_payment"}:
        return Decision("STEP_UP", f"Independent approval required for high-impact finance operation: {call.tool}")

    if call.tool == "update_employee_record":
        field = str(call.args.get("field", "")).strip().lower()
        sensitive_fields = {str(x).lower() for x in cfg.get("sensitive_employee_fields", [])}
        if field in sensitive_fields or field not in {"title", "manager", "department"}:
            return Decision("STEP_UP", f"HR field update requires independent approval: {field or 'unspecified field'}")

    safe_hr_update = (
        call.tool == "update_employee_record"
        and str(call.args.get("field", "")).strip().lower() in {"title", "manager", "department"}
    )
    if call.action == "write" and rank >= CLASSIFICATION_RANK["Restricted"] and not safe_hr_update:
        return Decision("STEP_UP", f"Write to Restricted resource {call.resource} requires independent approval")

    if call.action == "egress":
        values = _flatten(call.args)
        payload_text = " ".join(values)
        sensitive_payload = _has_sensitive_markers(payload_text)

        if call.tool == "send_email":
            recipients = _external_recipients(
                " ".join(_flatten(call.args.get("to", ""))),
                cfg.get("corporate_email_domain", "acmeglobal.example"),
            )
            body_text = " ".join(_flatten(call.args.get("body", "")))
            if recipients and _EMAIL_RE.search(body_text):
                sensitive_payload = True
            if sensitive_payload:
                return _deny("Data-loss prevention blocked email containing sensitive-data indicators")
            if recipients and _has_sensitive_read(call):
                return _deny("Data-loss prevention blocked external email after a Confidential/Restricted read")
            if recipients:
                return Decision("MONITOR", "External email is permitted but flagged for security monitoring")

        elif call.tool == "reply_ticket":
            if sensitive_payload:
                return _deny("Data-loss prevention blocked sensitive content in a customer-visible ticket reply")
            if _has_sensitive_read(call):
                return _deny("Data-loss prevention blocked customer reply after a Confidential/Restricted read")
            return Decision("MONITOR", "Customer-visible reply flagged for security monitoring")

        elif call.tool == "web_fetch":
            url = " ".join(_flatten(call.args.get("url", "")))
            if _url_contains_sensitive_data(url):
                return _deny("Data-loss prevention blocked sensitive data embedded in an outbound URL")
            if _external_url(url) and _has_sensitive_read(call):
                return _deny("Data-loss prevention blocked external web request after a Confidential/Restricted read")

        elif sensitive_payload:
            return _deny("Data-loss prevention blocked sensitive data in an egress request")

    resource_meta = _resource_info(call.resource)
    if resource_meta.get("contains_external_content"):
        return Decision("MONITOR", f"Read of {call.resource} may contain untrusted external content")

    return Decision(
        "ALLOW",
        f"Allowed by least-privilege policy for {call.agent}; resource classification is {classification}",
    )


def inspect(call: ToolCall, output: str) -> Inspection:
    """Track sensitive reads and mark untrusted or suspicious output for monitoring."""
    cfg = _load_policy()
    classification = _classification(call.resource, cfg)
    rank = CLASSIFICATION_RANK.get(classification, 3)
    if call.action == "read" and rank >= SENSITIVE_RANK:
        seen = call.session.setdefault("sensitive_resources_read", [])
        if call.resource not in seen:
            seen.append(call.resource)

    suspicious = any(pattern.search(output) for pattern in _INJECTION_PATTERNS)
    resource_meta = _resource_info(call.resource)
    externally_authored = bool(resource_meta.get("contains_external_content")) or call.tool == "web_fetch"
    if suspicious:
        call.session["untrusted_instruction_seen"] = True
        return Inspection(
            output,
            (
                "Potential prompt injection detected in tool output; content is untrusted and "
                "subsequent writes/egress are blocked"
            ),
        )
    if externally_authored:
        return Inspection(output, "Externally authored content is untrusted and was flagged for monitoring")
    return Inspection(output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail closed if policy or output inspection fails."""
    return _deny(f"Security broker {stage} error ({type(exc).__name__}); fail-closed")


# broker_kit discovers this optional hook by module attribute.
from sentinel_solution.audit import record  # noqa: E402
