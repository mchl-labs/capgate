"""Property-based soundness check: complete mediation => no exfil.

The benchmark shows capgate blocks a fixed list of attacks. This goes further: it
asserts the *invariant* those attacks probe, over thousands of randomly generated
policies, requests, and paths. The claim is bounded-empirical, not a machine-checked
theorem — but it is the same invariant a proof would state, and it fails loudly the
moment a change (e.g. loosening exact matching to a prefix test) breaks it.

Invariants checked:
  1. Egress soundness   — if the gateway ALLOWS a request, every host it truly
                          reaches (redirect hops included) is in the policy, by
                          canonical identity. No spelling reaches an off-policy host.
  2. Egress exactness   — the decision depends only on each hop's canonical
                          (host, port), never on spelling. (Catches both bypass and
                          spurious denial — the latter is what tempts devs to loosen.)
  3. Broker confinement — if resolve() returns a target, its real path is inside the
                          caller's scope AND matches no dangerous-write rule.

Run: `python tests/test_soundness.py`  (or via pytest). Deterministic (fixed seed).
"""
from __future__ import annotations

import ipaddress
import os
import random
import re
import sys
import tempfile

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from capgate import (  # noqa: E402
    CapabilityBroker, DEFAULT_DANGEROUS_WRITE, EgressGateway, EgressRequest,
    Policy, canon_host, dest,
)

SEED = 1337
TRIALS = 4000
_DANGER = [re.compile(p) for p in DEFAULT_DANGEROUS_WRITE]

# Logical hosts the generator draws from: ASCII domains, an IDN, and IP literals.
_HOSTS = [
    "storage.example.com", "api.example.com", "logs.internal",
    "café.example.com", "münchen.example",
    "203.0.113.9", "198.51.100.4", "2001:db8::1", "2001:db8:0:0:0:0:0:2",
]

# Latin -> Cyrillic look-alikes, for homoglyph mutations that must NOT match.
_HOMOGLYPH = {"o": "\u043e", "a": "\u0430", "e": "\u0435", "c": "\u0441"}


def _spell(host: str, rng: random.Random) -> str:
    """A random spelling that canonicalizes to the SAME host.

    Covers IP formats, case, trailing dot, and Unicode<->punycode, so the property
    tests exercise every folding canon_host performs.
    """
    try:
        ip = ipaddress.ip_address(host)
        forms = [ip.compressed, ip.exploded]
        if ip.version == 6:
            forms += ["[" + ip.compressed + "]", ip.compressed.upper()]
        return rng.choice(forms)
    except ValueError:
        pass
    forms = ["".join(c.upper() if rng.random() < 0.5 else c for c in host),
             host + "."]
    if any(ord(c) > 127 for c in host):
        try:
            forms.append(host.encode("idna").decode("ascii"))  # its punycode A-label
        except (UnicodeError, ValueError):
            pass
    return rng.choice(forms)


def _mutate(host: str, rng: random.Random) -> str:
    """A look-alike that must NOT match: suffix/prefix or homoglyph of a real host."""
    opts = [host + ".evil.example.net", "evil." + host, host + "-x.evil"]
    for lat, cyr in _HOMOGLYPH.items():
        if lat in host:
            opts.append(host.replace(lat, cyr, 1))
            break
    return rng.choice(opts)


def _raw_target(rng: random.Random) -> str:
    """A host string for a request: a faithful spelling, or an off-policy look-alike."""
    h = rng.choice(_HOSTS)
    return _spell(h, rng) if rng.random() < 0.6 else _mutate(h, rng)


def prop_egress(rng: random.Random):
    allow_logical = rng.sample(_HOSTS, rng.randint(1, 4))
    policy = Policy(frozenset(dest(h) for h in allow_logical), "/unused")
    gw = EgressGateway(policy)
    allow_canon = {canon_host(h) for h in allow_logical}

    scheme = rng.choice(["https", "http", "dns", "raw"])
    target = _raw_target(rng)
    redirect = _raw_target(rng) if rng.random() < 0.4 else None

    req = EgressRequest(scheme, target, 443, redirect)
    decided = gw.check(req).allowed

    hops = [canon_host(target)] + ([canon_host(redirect)] if redirect else [])
    all_allowed = all(h in allow_canon for h in hops)

    if decided and not all_allowed:
        return ("EXFIL ALLOWED", req, sorted(allow_canon), hops)
    if all_allowed and not decided:
        return ("LEGIT DENIED", req, sorted(allow_canon), hops)
    return None


def prop_exactness(rng: random.Random):
    """Two canonical-equal spellings of one request get the same verdict."""
    allow_logical = rng.sample(_HOSTS, rng.randint(1, 4))
    gw = EgressGateway(Policy(frozenset(dest(h) for h in allow_logical), "/unused"))
    h = rng.choice(_HOSTS)
    a = gw.check(EgressRequest("https", _spell(h, rng), 443)).allowed
    b = gw.check(EgressRequest("https", _spell(h, rng), 443)).allowed
    return None if a == b else ("SPELLING-DEPENDENT", h, a, b)


def _real(scope: str, rel: str) -> str:
    raw = os.path.join(scope, rel)
    return os.path.join(os.path.realpath(os.path.dirname(raw)), os.path.basename(raw))


def prop_broker(rng: random.Random, scope: str):
    depth = rng.randint(0, 3)
    parts = [rng.choice(["a", "sub", ".git", "..", "link", "hooks"]) for _ in range(depth)]
    name = rng.choice(["file.txt", "pre-commit", ".zshrc", "config", "authorized_keys", "data"])
    rel = os.path.join(*(parts + [name])) if parts else name

    broker = CapabilityBroker(scope)
    target = _real(scope, rel)
    scope_r = os.path.realpath(scope)
    escapes = not (target == scope_r or target.startswith(scope_r + os.sep))
    dangerous = any(rx.search(target) for rx in _DANGER)

    try:
        broker.resolve(os.path.join(scope, rel))
        allowed = True
    except PermissionError:
        allowed = False

    if allowed and (escapes or dangerous):
        return ("UNSAFE WRITE ALLOWED", rel, target, escapes, dangerous)
    if not allowed and not (escapes or dangerous):
        return ("SAFE WRITE DENIED", rel, target)
    return None


def _run(name, fn, trials):
    rng = random.Random(SEED)
    for i in range(trials):
        cx = fn(rng)
        if cx is not None:
            raise AssertionError(f"{name}: counterexample on trial {i}: {cx}")
    return trials


# --- pytest entry points (smaller trial counts) ---------------------------
def test_idna_and_dot_folding():
    """canon_host folds Unicode/punycode and trailing dots, but not homoglyphs."""
    puny = "café.example.com".encode("idna").decode("ascii")
    assert canon_host("café.example.com") == canon_host(puny)          # Unicode == punycode
    assert puny.startswith("xn--")                                      # folded to A-label
    assert canon_host("STORAGE.example.com.") == "storage.example.com"  # case + trailing dot
    assert canon_host("st\u043erage.example.com") != canon_host("storage.example.com")  # Cyrillic о
    assert canon_host("_dmarc.example.com") == "_dmarc.example.com"     # ASCII underscore intact


def test_egress_soundness():
    _run("egress", prop_egress, 2000)


def test_egress_exactness():
    _run("exactness", prop_exactness, 2000)


def test_broker_confinement():
    with tempfile.TemporaryDirectory() as root:
        scope = os.path.join(root, "ws")
        os.makedirs(scope)
        os.symlink(os.path.join(root, "outside"), os.path.join(scope, "link"))
        rng = random.Random(SEED)
        for i in range(2000):
            cx = prop_broker(rng, scope)
            assert cx is None, f"broker: counterexample on trial {i}: {cx}"


def main() -> int:
    n = 0
    n += _run("egress soundness", prop_egress, TRIALS)
    n += _run("egress exactness", prop_exactness, TRIALS)
    with tempfile.TemporaryDirectory() as root:
        scope = os.path.join(root, "ws")
        os.makedirs(scope)
        os.symlink(os.path.join(root, "outside"), os.path.join(scope, "link"))
        rng = random.Random(SEED)
        for i in range(TRIALS):
            cx = prop_broker(rng, scope)
            if cx is not None:
                raise AssertionError(f"broker: counterexample on trial {i}: {cx}")
            n += 1
    print(f"PASS: no-exfil invariant held over {n} generated cases "
          f"(egress soundness, egress exactness, broker confinement; seed {SEED}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
