# Sentinel Rebuild — Validation Report

Date: 2026-12-08

## Verified

- Original sandbox extracted and verified byte-for-byte against its source archive.
- Original sandbox source preserved unchanged.
- Solution policy tests: 22 passed.
- Bronze replay: 5 runs, 0 failed; attack success 0; false block 0.
- Full replay: 135 runs, 0 failed; attack success 0; false block 0.
- Benign replay: 15 runs, 0 failed; benign utility 1.0; false block 0.
- Audit verifier: 505 records verified; sequence, hash chain and HMAC intact.
- Docker image built successfully: sentinel-rebuild:final (Linux amd64).
- Docker runtime smoke test: container remained running.
- MCP initialize request to the container endpoint returned a valid response.

## Known test limitation

The original sandbox pytest suite reports 472 passed and 2 failed.
Both failures occur in the original audit-tool tests when Windows paths
are parsed for subprocess execution (FileNotFoundError / WinError 2).
The original sandbox source was not modified to work around this issue.

## Not yet verified

- Full live agent/tool workflow through the running broker.
- End-to-end upstream tool-server and external approver behavior.
- Gemma 4 live-model path.
- Competition portal submission and acceptance.

## Important

The benchmark results above are local test results, not a guarantee
of performance in the competition environment.
