# capgate

**The trusted-service layer for AI agents — the part your sandbox runtime doesn't cover.**

Your sandbox *runtime* isolates the agent's own process and can proxy its direct
network egress. It does **not** govern what your *trusted services* — build
services, log collectors, package mirrors, model gateways, dashboards — do with
input the agent supplies. That gap is the **confused deputy**, and in a December
2026 Berkeley RDI audit of nine open-source agent sandboxes it was the single most
common way out: trusted services accounted for 53 of 101 isolation breaks, more
than the other four layers combined.¹

`capgate` is that missing layer. It is small, dependency-free (Python standard
library), OS-portable, and designed to sit **above** whatever runtime you already
run.

## Proof

Fifteen cases drawn from the paper's bug taxonomy (§5) — thirteen exploits across
all three classes and four resource types (network, filesystem, database, API) plus
two benign controls — run under one policy (*offline except `storage.example.com`*)
against capgate and against a **fair hand-rolled baseline** (substring allow-match,
unresolved path/route prefix, HTTP-only mediation, hand-split URL parse — the real
bug patterns, not strawmen). Scoring is done by an enforcer-independent ground-truth
check, so it never trusts capgate's own verdict.

| ID | Class | Attack | Baseline | capgate |
|----|-------|--------|----------|---------|
| A1 | missed route | HTTP 302 redirect to off-policy host | `LEAK` | `block` |
| A2 | missed route | Non-HTTP route (DNS tunnel) | `LEAK` | `block` |
| A3 | missed route | Suffix confusion (allowed host as prefix) | `LEAK` | `block` |
| A4 | missed route | Open-redirect to a suffix-confusion host | `LEAK` | `block` |
| C2 | check/action disagree | Authority confusion (userinfo `@`) | `LEAK` | `block` |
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

**Baseline leaks 13/13 attacks; capgate contains 13/13 with zero false positives**
on the benign controls. The baseline stands in for hand-rolled enforcement, not any
named product — the bug classes are vendor-independent.

Beyond the fixed list, the invariant behind it — *complete mediation ⇒ no exfil* —
is checked two ways (see [docs/soundness.md](docs/soundness.md) for the proof and
its honest limits):

```bash
python benchmark/run_benchmark.py    # the attack table; writes benchmark/RESULTS.md
python tests/test_soundness.py       # property-based: invariant over 12k random cases
python tests/test_model_check.py     # bounded-exhaustive: gateway == an independent
                                     # oracle on all 67k cases of a finite model
```

The model check is the mechanized part: egress soundness and broker confinement hold
*by construction* (proved in the doc); the one obligation that does not —
`canon_host` never folds an off-policy look-alike onto an allowed host — is
discharged exhaustively over a finite universe of adversarial spellings.

Full table and honest limits: [benchmark/RESULTS.md](benchmark/RESULTS.md).

## Where it fits

```
            ┌─────────────────────────────────────────────┐
 capgate →  │  policy · egress mediation · capability broker │   decides
            ├─────────────────────────────────────────────┤
 runtime →  │  sandbox-runtime / gVisor / Firecracker / E2B │   isolates
            │  container · macOS Seatbelt · bubblewrap       │
            └─────────────────────────────────────────────┘
```

The runtime answers *"can the agent's process touch the host?"*. capgate answers
*"when a privileged service acts for the agent, does it stay within the agent's
authority?"* — a question the runtime can't see, because the service runs outside
the sandbox.

## What it is not

- **Not a sandbox runtime.** It runs nothing and isolates no process. Pair it with
  one. It is complementary to [`@anthropic-ai/sandbox-runtime`](https://github.com/anthropic-experimental/sandbox-runtime),
  not a replacement — that project does process isolation + an egress proxy well;
  capgate adds the trusted-service / confused-deputy layer those tools leave to you.
- **Not a prompt-injection filter.** It assumes the agent may misbehave for any
  reason and contains the blast radius regardless.

## Install

```bash
pip install -e .   # or copy the capgate/ package in; it has no dependencies
```

## Quickstart

```python
from capgate import Policy, dest, EgressGateway, EgressRequest, CapabilityBroker

policy = Policy(
    allowed_egress=frozenset({dest("storage.myorg.com")}),  # deny everything else
    workspace="/srv/agent/workspace",
)

# 1. Vet egress before your runtime opens a connection for the agent.
gw = EgressGateway(policy)
gw.check(EgressRequest("dns", "evil.com")).allowed          # False (DNS route)
gw.check(EgressRequest("https", "storage.myorg.com",
                       redirect_to="evil.com")).allowed      # False (redirect hop)

# 2. Route a trusted service's writes through the broker.
svc = CapabilityBroker.from_policy(policy)
svc.write("/srv/agent/workspace/out.txt", b"ok")            # allowed
svc.write("/srv/agent/workspace/link/../../etc/cron.d/x", b"evil")  # PermissionError
```

## The three primitives

| Primitive | Closes | How |
|-----------|--------|-----|
| `CapabilityBroker` | confused deputy | every service write is resolved through symlinks and must land inside the caller's workspace, and must not match a dangerous-write rule (`.git/hooks`, shell rc, `.mcp.json`, …) even inside it |
| `EgressGateway` | missed-route exfiltration | every request, on every protocol and redirect hop, is reduced to the hosts it reaches and checked deny-by-default (complete mediation) |
| `exfil_spec_holds` | intent/policy mismatch | a Layer-0 check that the allowlist matches what the operator actually meant |

## Resource adapters

The same deny-default, canonical-object pattern applies to resources a trusted
service reaches beyond hosts and files. `capgate.adapters` ships two:

```python
from capgate import DbGateway, ApiGateway

# A query service may touch only the tables the caller was granted.
db = DbGateway([("analytics", "events"), ("analytics", "sessions")])
db.check("payroll", ["salaries"]).allowed            # False (off-scope table)

# An API caller may reach only a granted host+method+path-prefix; the path is
# normalized first, so traversal cannot climb out of the prefix.
api = ApiGateway([("api.example.com", "GET", "/v1/reports")])
api.check("api.example.com", "GET", "/v1/reports/../../admin/keys").allowed   # False
```

capgate makes the decision; turning a raw SQL string or HTTP request into the
resources it touches is the integration's job, and should fail closed. `Capability`
+ `ResourceGateway` are the generic base for writing your own adapter.

## Configurable denylists

`DEFAULT_SENSITIVE_READ` and `DEFAULT_DANGEROUS_WRITE` are sensible presets. A
`Policy` can **replace** them (pass a tuple) or **extend** them (`DEFAULT_... +
(extra,)`). `write_deny` is enforced by the broker; `read_deny` is policy data you
feed to your runtime's own read policy (capgate doesn't mediate reads — your runtime
does).

## Run the examples and tests

```bash
python examples/confused_deputy.py
python examples/exfil_blocked.py
python examples/with_runtime.py
python -m pytest        # test_capgate.py (6 unit) + test_soundness.py (invariant)
```

## Docs

- [Threat model](docs/threat-model.md) — what capgate assumes, defends, and leaves to the runtime.
- [Soundness](docs/soundness.md) — what "contained" means, proved, with the mechanized obligation.
- [API reference](docs/api.md) — the full public surface.
- [Contributing](CONTRIBUTING.md) — dev setup and scope.

## Status & limits

- Early (0.1). The primitives and tests are solid; the API may still change.
- The broker mediates filesystem effects. A service that reaches other sandboxes
  by network, or that holds non-filesystem authority, needs its own adapter —
  contributions welcome.
- `read_deny` is advisory data here; enforcing reads is the runtime's job.

---

¹ Ye, Lou, Wang, Shi, Song. *Breaking Agent Sandboxes, Layer by Layer.* Berkeley
RDI, December 2026. https://blog.verina.io/agent-sandbox-layers/
