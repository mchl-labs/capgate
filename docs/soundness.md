# Soundness of capgate's mediation

This note states what "contained" means precisely, proves the parts that hold by
construction, isolates the one obligation that does **not**, and says how that
obligation is discharged mechanically. It is deliberately modest about its reach:
the machine-checked part is *bounded-exhaustive* (complete over a finite model),
not an unbounded theorem over all possible inputs.

## Adversary and scope

The agent (and any input reaching a trusted service) is assumed fully malicious: it
may craft any host spelling, any redirect chain, any path. capgate governs two
effects — outbound destinations (`EgressGateway`) and trusted-service filesystem
writes (`CapabilityBroker`). It assumes the isolation runtime below it makes the
gateway the only network path out, and that the OS resolves symlinks and DNS
faithfully. Reads, timing channels, and in-memory exfiltration are out of scope.

## Notation

For a destination `d`, let `‖d‖ = (canon_host(d.host), d.port)` be its *canonical
identity*. A policy's allowlist is a set `A` of canonical identities. The network
endpoint a string actually reaches is written ` end(s)` — ground truth, independent
of capgate.

## Theorem 1 (egress soundness — by construction)

> If `EgressGateway(P).check(r).allowed`, then for every hop `d ∈ hops(r)`,
> `‖d‖ ∈ A`.

**Proof.** `check` returns `allowed` only when `policy.allows_egress(d)` holds for
*every* `d ∈ hops(r)` (it returns at the first failure). `allows_egress(d)` is
defined as `Destination(canon_host(d.host), d.port) ∈ A`. `hops(r)` enumerates the
initial target and every redirect hop, for any scheme — mediation is complete
because the one code path reduces every request to its hop set before checking.
Hence `allowed ⇒ ∀ d ∈ hops(r): ‖d‖ ∈ A`. ∎

## Corollary (no exfil to unintended hosts)

> If `exfil_spec_holds(P, I)` for an intended host set `I`, then an allowed request
> reaches only canonical identities drawn from `I`.

**Proof.** `exfil_spec_holds` establishes `{h : (h,·) ∈ A} ⊆ {canon_host(i) : i ∈ I}`.
Compose with Theorem 1. ∎

## Theorem 2 (broker confinement — by construction)

> If `CapabilityBroker(scope).resolve(p)` returns `t`, then `realpath(t)` is inside
> `scope` and matches no dangerous-write rule.

**Proof.** `resolve` computes `t` from the *real* path of `p`'s parent (symlinks
resolved) and raises unless `_in_scope(t)` and no deny-regex matches `t`. So a
returned `t` satisfies both. ∎

## The one obligation that is *not* by construction

Theorems 1–2 reduce containment to two facts about `canon_host` / `realpath`:

1. **No harmful canonical collision.** For real endpoints `e₁ ≠ e₂`, no spelling of
   `e₁` may canonicalize to the identity of an allowed `e₂`. Equivalently:
   `canon_host(s) = canon_host(h)` **iff** `end(s) = end(h)`, over the spellings an
   adversary can produce (case, IP format, IPv6 compression, trailing dot,
   Unicode↔punycode, suffix/prefix look-alikes, homoglyphs, userinfo `@`).
2. **Faithful symlink resolution** — delegated to the OS (`os.path.realpath`), trusted.

Obligation (1) is the only place a bypass could hide: if `canon_host` folded an
off-policy look-alike onto an allowed host, Theorem 1 would still "hold" but mean
the wrong thing. So (1) is what we check mechanically.

## Mechanical discharge (`tests/test_model_check.py`)

A **bounded-exhaustive model check**: fix a finite universe of distinct endpoints,
give each a finite set of adversarial spellings with known ground-truth `end(·)`,
and an independent semantic **oracle** `spec_allowed` defined purely in terms of
`end(·)` (never in terms of `canon_host`). Then enumerate the *entire* cross product
of allow-sets × targets × redirect hops × schemes and assert, for every case,

```
EgressGateway(P).check(r).allowed  ==  spec_allowed(P, r)
```

Because the oracle is written independently of the implementation, agreement on all
N cases is a bounded equivalence proof: over this model, the gateway's decisions are
exactly the intended semantics — so obligation (1) holds on the model. The check
also asserts it directly: every spelling folds to its own endpoint, every pair of
distinct endpoints stays distinct, and every look-alike folds to the attacker's
endpoint, not the victim's.

## Honest limits

- **Bounded.** The model is finite. It covers the spelling classes we know attackers
  use, exhaustively; it is not a proof over all Unicode strings. An unbounded proof
  (e.g. an SMT encoding of `canon_host`) is future work, and would have to model the
  stdlib IDNA codec faithfully to be sound.
- **`canon_host` fallback.** On IDNA-encoding failure the Unicode form is kept. That
  can only *over-deny* (two exotic spellings may not unify) — a completeness gap,
  never a soundness hole.
- **Trusted base.** OS `realpath`, DNS resolution, and the isolation runtime's claim
  to be the sole egress path are assumed correct; capgate does not verify them.
