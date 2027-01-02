"""Bounded-exhaustive model check of egress soundness (see docs/soundness.md).

Over a finite universe of distinct endpoints and adversarial spellings, enumerate
the ENTIRE cross product of allow-sets x targets x redirect-hops x schemes x ports
and assert the gateway's decision equals an independent semantic oracle defined only
in terms of ground-truth endpoints (never in terms of canon_host). Agreement on
every case is a bounded equivalence proof: the gateway's decisions are exactly the
intended semantics on this model, so the no-harmful-collision obligation holds here.

Also asserts that obligation directly: every spelling folds to its own endpoint,
distinct endpoints stay distinct, and every look-alike folds off-policy.

Run: `python tests/test_model_check.py`  (deterministic; no randomness).
"""
from __future__ import annotations

import ipaddress
import itertools
import os
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from capgate import EgressGateway, EgressRequest, Policy, canon_host, dest  # noqa: E402

OFF = -1  # ground-truth id for any endpoint outside the universe
PORTS = (443, 8080)
SCHEMES = ("https", "dns")

# The finite universe: distinct real endpoints, each built into the policy at :443.
ENDPOINTS = [
    "storage.example.com", "api.example.com",
    "203.0.113.9", "2001:db8::1", "café.example.com",
]
_HG = {"o": "\u043e", "a": "\u0430", "e": "\u0435", "c": "\u0441"}  # latin->Cyrillic


def _spellings(host: str):
    """Strings that truly reach `host` (end(s) == host)."""
    try:
        ip = ipaddress.ip_address(host)
        out = [ip.compressed, ip.exploded]
        if ip.version == 6:
            out += ["[" + ip.compressed + "]", ip.compressed.upper()]
        return out
    except ValueError:
        pass
    mixed = "".join(c.upper() if i % 2 else c for i, c in enumerate(host))
    out = [host, host.upper(), mixed, host + "."]
    if any(ord(c) > 127 for c in host):
        try:
            out.append(host.encode("idna").decode("ascii"))
        except (UnicodeError, ValueError):
            pass
    return out


def _lookalikes(host: str):
    """Strings that reach an OFF-policy endpoint (must never match `host`)."""
    out = [host + ".evil.example.net", "evil." + host]
    for lat, cyr in _HG.items():
        if lat in host:
            out.append(host.replace(lat, cyr, 1))
            break
    return out


def _targets():
    """Flat list of (string, ground_truth_endpoint_id)."""
    out = []
    for i, ep in enumerate(ENDPOINTS):
        for s in _spellings(ep):
            out.append((s, i))
        for s in _lookalikes(ep):
            out.append((s, OFF))
    return out


def _allow_sets():
    idx = range(len(ENDPOINTS))
    sets = [frozenset()]
    sets += [frozenset(c) for c in itertools.combinations(idx, 1)]
    sets += [frozenset(c) for c in itertools.combinations(idx, 2)]
    return sets


def _check_collision_obligation():
    canon = [canon_host(ep) for ep in ENDPOINTS]
    assert len(set(canon)) == len(canon), f"distinct endpoints collided: {canon}"
    for i, ep in enumerate(ENDPOINTS):
        for s in _spellings(ep):
            assert canon_host(s) == canon[i], f"spelling {s!r} != endpoint {ep!r}"
        for s in _lookalikes(ep):
            assert canon_host(s) not in canon, f"look-alike {s!r} folded on-policy"


def run(verbose=False) -> int:
    _check_collision_obligation()
    targets = _targets()
    cases = 0
    for allow in _allow_sets():
        policy = Policy(frozenset(dest(ENDPOINTS[i]) for i in allow), "/unused")
        gw = EgressGateway(policy)
        redirects = [None] + targets
        for (ts, tid) in targets:
            for red in redirects:
                for scheme in SCHEMES:
                    for port in PORTS:
                        rs = red[0] if red else None
                        hop_ids = [tid] + ([red[1]] if red else [])
                        # Oracle: allowed iff every hop reaches an allowed endpoint
                        # AND is on the policy port (443). Defined via ground truth.
                        oracle = port == 443 and all(h in allow for h in hop_ids)
                        got = gw.check(EgressRequest(scheme, ts, port, rs)).allowed
                        if got != oracle:
                            raise AssertionError(
                                f"mismatch: allow={sorted(allow)} target={ts!r} "
                                f"redirect={rs!r} scheme={scheme} port={port} "
                                f"oracle={oracle} got={got}")
                        cases += 1
    if verbose:
        print(f"PASS: gateway == oracle on all {cases} enumerated cases "
              f"({len(ENDPOINTS)} endpoints, {len(targets)} spellings/look-alikes).")
    return cases


def test_egress_model_check():
    assert run() > 10000  # the model is large enough to be meaningful


if __name__ == "__main__":
    run(verbose=True)
