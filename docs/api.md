# API reference

Everything below is exported from the top-level `capgate` package.

## Policy

```python
Policy(allowed_egress: frozenset[Destination],
       workspace: str,
       risk: Risk = Risk.HIGH,
       read_deny: tuple | None = None,
       write_deny: tuple | None = None)
```

The operator's rules. `allowed_egress` is a deny-by-default allowlist of canonical
`Destination`s; `workspace` is the absolute path a trusted service may write under.
`read_deny` / `write_deny` are tuples of path regexes — `None` means use the
preset, a tuple replaces it.

- `allows_egress(d: Destination) -> bool` — is `d` on the allowlist (canonicalized)?
- `effective_read_deny() -> tuple` — the resolved read denylist (preset or override).
- `effective_write_deny() -> tuple` — the resolved write denylist.

`Risk` is an advisory `IntEnum` (`TRUSTED`, `LOW`, `MEDIUM`, `HIGH`) for your own
runtime selection; capgate does not act on it.

## Destinations

```python
dest(host: str, port: int = 443) -> Destination   # canonical; use for the allowlist
canon_host(host: str) -> str                       # IPs compressed; names lowercased,
                                                   # trailing-dot + IDNA/punycode folded
Destination(host: str, port: int = 443)            # frozen dataclass
```

## Egress mediation

```python
EgressRequest(scheme: str, target: str, port: int = 443, redirect_to: str | None = None)
Decision(allowed: bool, reason: str)
hops(req) -> list[Destination]          # every destination the request would reach
EgressGateway(policy).check(req) -> Decision
```

`check` denies if **any** hop (the target or a redirect) is not on the allowlist,
regardless of scheme — this is the complete-mediation guarantee.

## Capability broker

```python
CapabilityBroker(scope: str, write_deny=DEFAULT_DANGEROUS_WRITE)
CapabilityBroker.from_policy(policy) -> CapabilityBroker
broker.resolve(path) -> str     # resolved target, or raise PermissionError
broker.write(path, data: bytes) -> None
```

`resolve` and `write` raise `PermissionError` when the resolved target escapes
`scope` (confused deputy) or matches a `write_deny` rule (dangerous write). Call
`resolve` to vet a path without writing.

## Resource adapters

```python
Capability(kind: str, name: str)                      # a canonical resource identity
ResourceGateway(allowed).check(required) -> Decision  # deny-default membership

db_cap(database: str, table: str) -> Capability
DbGateway(allowed).check(database, tables) -> Decision        # allowed: (db, table) pairs
ApiGateway(allowed).check(host, method, path) -> Decision     # allowed: (host, method, prefix)
```

`DbGateway` denies if any requested table is outside the granted pairs (case-folded).
`ApiGateway` canonicalizes the host, upper-cases the method, and **normalizes the
path** (resolving `..`) before prefix-matching, so traversal cannot climb out of a
granted prefix. Reducing a raw query or request to its capabilities is the caller's
job and should fail closed. `Capability` + `ResourceGateway` are the generic base.

## Spec check

```python
exfil_spec_holds(policy, intended_hosts: set[str]) -> bool
```

True iff every allowed destination's host is in `intended_hosts` — a Layer-0 check
that the policy matches operator intent before enforcement runs.

## Presets

```python
DEFAULT_SENSITIVE_READ   # .env*, .ssh, .aws, .gnupg, .kube, .docker, .netrc, SSH keys, …
DEFAULT_DANGEROUS_WRITE  # .git/hooks, .git/config, shell rc files, .mcp.json, .claude/…
```

Extend with `DEFAULT_... + (r"/your/pattern$",)`; replace by passing your own tuple.
