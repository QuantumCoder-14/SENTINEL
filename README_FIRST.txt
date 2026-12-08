SENTINEL REBUILD — START HERE

This bundle contains:
  sandbox/sentinel-sandbox/        The original Sentinel Sandbox v1.1, extracted unchanged.
  sentinel-sandbox-v1.1-original.zip  Exact original ZIP archive for integrity/reference.
  solution/                        Our separate Sentinel broker solution.

RULE: Do not edit files under sandbox/sentinel-sandbox/. All our code and policies are under solution/.

FAST START (Windows PowerShell):
  1. Extract this ZIP completely.
  2. Open PowerShell in the extracted Sentinel-Rebuild folder.
  3. Run: .\solution\setup.ps1
  4. Open Terminal A: .\solution\run-tools.ps1
  5. Open Terminal B: .\solution\run-broker.ps1
  6. Open Terminal C: .\solution\run-bronze.ps1

Run these after the Bronze check:
  .\solution\run-policy-tests.ps1
  .\solution\run-benign.ps1
  .\solution\verify-audit.ps1

Use .\solution\run-full.ps1 only after the quick checks pass; the full suite can take a long time.

Python: the scripts target Python 3.12.16, which is the version used in the prior local project setup.
Docker is optional for local testing. Dockerfile.broker is kept in solution/ so the sandbox remains unchanged.

All generated runtime artifacts (.venv, .sentinel, benchmark-runs, runs) are stored beside the sandbox, not inside it.
The original sandbox source folder is not modified by these scripts.
  .\solution\run-sandbox-tests.ps1

The original v1.1 sandbox also includes an optional Ollama Gemma 4 path. First get replay Bronze and benign checks working; then, if time and RAM allow, pull `gemma4:e4b-it-q4_K_M` and use the sandbox's `--model ollama:gemma4:e4b-it-q4_K_M` option.
