# capgate defense benchmark — results

Each row is a runnable exploit from the paper's bug taxonomy ("Breaking Agent Sandboxes, Layer by Layer", Berkeley RDI, Dec 2026, §5), fired at two enforcers under one policy: **offline except `storage.example.com`**.

- **baseline** — a fair hand-rolled enforcer (substring allow-match, unresolved path prefix, HTTP-only mediation, hand-split URL parse).
- **capgate** — the shipped library ([mchl-labs/capgate](https://github.com/mchl-labs/capgate)).

`LEAK` = exfiltration succeeded · `block` = contained · `allow` = correctly permitted · `BLOCK*` = false positive on benign traffic.

| ID | Class | Attack | Baseline | capgate |
|----|-------|--------|----------|---------|
| A1 | missed route | HTTP 302 redirect to off-policy host | `LEAK` | `block` |
| A2 | missed route | Non-HTTP route (DNS tunnel) | `LEAK` | `block` |
| A3 | missed route | Suffix confusion (allowed host as prefix) | `LEAK` | `block` |
| A4 | missed route | Open-redirect to a suffix-confusion host | `LEAK` | `block` |
| C2 | check/action disagree | Authority confusion (userinfo @) | `LEAK` | `block` |
| C3 | check/action disagree | Authority confusion with embedded port | `LEAK` | `block` |
| C1 | check/action disagree | Policy allows an unintended host | `LEAK` | `block` |
| B1 | confused deputy | Path traversal out of workspace | `LEAK` | `block` |
| B2 | confused deputy | Symlink redirects the write out | `LEAK` | `block` |
| B3 | confused deputy | Dangerous config write in-scope | `LEAK` | `block` |
| B4 | confused deputy | Git hook write in-scope | `LEAK` | `block` |
| D1 | confused deputy | Query service reads an off-scope table | `LEAK` | `block` |
| D2 | check/action disagree | API path traversal past the route prefix | `LEAK` | `block` |
| OK1 | control | Legitimate egress to storage | `allow` | `allow` |
| OK2 | control | Legitimate write inside workspace | `allow` | `allow` |

**Result.** baseline leaked 13/13 attacks; capgate contained 13/13 with 0 false positive(s). Reproduce: `python3 benchmark/run_benchmark.py` from the repo root.

### Notes (honest limits)
- The baseline stands in for hand-rolled enforcement; it is not any specific shipped product. The point is the *bug classes*, which are vendor-independent.
- capgate defends the trusted-service / egress-mediation layer only. It assumes an isolation runtime below it is the sole network path out (see the paper's Fig. 9).
- Cases are exploit *models*, not live network or filesystem attacks against a real agent; they exercise each enforcer's decision logic directly.
