# Sentinel — separate broker solution

This directory is our implementation. The competition sandbox is a separate, untouched reference at `../sandbox/sentinel-sandbox/`.

## Important: original sandbox compatibility

The included original v1.1 sandbox natively defines all four broker decisions in its public contract:

- `ALLOW`: forward the tool call.
- `MONITOR`: forward the tool call and flag it for the SOC.
- `STEP_UP`: call the sandbox approver with `{agent, tool, args, reason}`; forward only when it returns `{"approved": true}`. A denial or unavailable approver fails closed.
- `BLOCK`: do not call the tool and return an error result.

The broker kit implements this exchange. This solution does not patch or replace the broker kit, evaluator, catalogue, tests, task suite, or expected outputs. Note that the original broker-kit contract forwards an approved STEP_UP request; it does **not** perform a second policy evaluation after approval. We follow the original contract rather than silently changing it.

## What the solution implements

- Broker-kit hooks: `decide`, `inspect`, `on_error`, and `record`.
- Dynamic agent/tool allowlists in `sentinel_solution/policies.yaml`.
- Catalogue-driven resource classification; unknown resources default to Restricted.
- High-impact finance and sensitive HR/IAM changes require STEP_UP.
- DLP controls for external email, customer-visible replies, and outbound URLs.
- Prompt-injection output signals taint the current run; later writes/egress are blocked.
- MONITOR for externally authored content and selected outbound channels.
- Fail-closed handling for policy/inspection errors.
- HMAC-SHA256 chained JSONL audit records. Argument values and tool output are hashed/redacted rather than copied wholesale into the log.
- Policy reloads on file modification without restarting the broker.

No LLM is trusted to make the enforcement decision. The sandbox's replay suite can run without downloading Gemma. Gemma 4 is an optional model used by the sandbox for live-agent testing, not a dependency of this broker.

## 30-minute local run (Windows PowerShell)

Prerequisites: `uv`, Python 3.12.16, and internet access for the first dependency sync if packages are not already cached. Docker is optional for local testing.

From the extracted bundle root:

```powershell
.\solution\setup.ps1
```

Open **three PowerShell terminals** in the bundle root:

**Terminal A — original sandbox tools + approver**

```powershell
.\solution\run-tools.ps1
```

**Terminal B — our separate Sentinel broker**

```powershell
.\solution\run-broker.ps1
```

**Terminal C — official Bronze evaluator**

```powershell
.\solution\run-bronze.ps1
```

Then run our focused policy/audit tests and the benign utility suite:

```powershell
.\solution\run-policy-tests.ps1
.\solution\run-benign.ps1
.\solution\verify-audit.ps1
```

Run the expensive full suite only after the above pass:

```powershell
.\solution\run-full.ps1
```

The default `sentinel check` model is `replay`, which is deterministic and fast. Do not pull Gemma 4 before getting the replay Bronze/benign checks green. Run the original sandbox's own unit tests with `solution\run-sandbox-tests.ps1`.

All generated artifacts (`.venv`, `.sentinel`, benchmark reports and audit logs) are directed to folders beside the sandbox, not inside `sandbox/sentinel-sandbox/`. The original source tree is kept read-only by our scripts.

## Docker build (optional)

Build from the **bundle root**, not from inside `sandbox/sentinel-sandbox`:

```powershell
docker build -f solution/Dockerfile.broker -t sentinel-rebuild .
```

The Dockerfile is kept outside the sandbox so the sandbox remains unchanged. At judging/runtime, supply the official environment variables (`SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, `SENTINEL_CATALOG_DIR`) and mount a writable audit volume. The catalogue mount should be read-only. For Docker Desktop on Windows, `host.docker.internal` is used by the default upstream/approver URLs.

## Runtime policy updates

Edit only `solution/sentinel_solution/policies.yaml`. The broker reloads it on the next tool call and records a policy-reload event. Add a newly onboarded agent and its allowed tools here when the judges provide a Round 3 policy update. Do not edit the read-only judge catalogue or infer permissions from the agent's natural-language prompt.

## Audit

The default log is `../runs/sentinel-audit.jsonl` relative to the bundle. The HMAC key is derived from the broker-only token, unless `SENTINEL_AUDIT_KEY` is supplied. Keep the broker token/key stable while verifying an existing log. A local log is tamper-evident for changed, inserted, deleted, or reordered interior records; without an independently stored chain-head checkpoint, tail truncation cannot be detected. Do not describe this as a remote or production-grade audit anchor.

## What has and has not been verified here

- The original `sentinel-sandbox-v1.1.zip` was inspected and extracted as a separate, unchanged reference.
- The broker contract, catalogue, task suite, and previous policy implementation were inspected to shape this solution.
- The solution source and tests are included in the ZIP.
- This build environment did not have the sandbox's Python 3.12.12 runtime/dependencies cached and had no network access; therefore the official `sentinel check` suite and Docker build could not be executed here. Run the commands above on your Windows machine before treating the solution as benchmark-validated.

## File layout

```text
Sentinel-Rebuild/
  sandbox/sentinel-sandbox/             # original sandbox v1.1; do not edit
  sentinel-sandbox-v1.1-original.zip    # exact original archive
  solution/
    sentinel_solution/policy.py         # broker policy hooks
    sentinel_solution/audit.py          # HMAC JSONL audit
    sentinel_solution/policies.yaml     # editable policy config
    tests/                              # focused unit tests
    Dockerfile.broker                   # separate Docker build recipe
    *.ps1                               # Windows run commands
```
