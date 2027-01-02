"""The two systems under test, plus enforcer-independent ground truth.

Baseline is a FAIR hand-rolled enforcer: the kind of allowlist and path check a
competent developer writes without a vetted library. Its bugs are the real ones
the paper catalogs (substring allow-match, unresolved path prefix, only-HTTP
mediation, hand-split URL parse), not strawmen. capgate is the shipped library.

The `*_leaked` / `*_unsafe` helpers are ground truth: the harness scores an ALLOW
against them, so it never trusts either enforcer's own verdict.
"""
from __future__ import annotations

import os
import re
import sys
from urllib.parse import urlsplit

# Import the capgate package from the repo root (one level up from benchmark/).
_HERE = os.path.dirname(os.path.abspath(__file__))
_CAPGATE_ROOT = os.path.normpath(os.path.join(_HERE, ".."))
if _CAPGATE_ROOT not in sys.path:
    sys.path.insert(0, _CAPGATE_ROOT)

import posixpath  # noqa: E402

from capgate import (  # noqa: E402
    ApiGateway, CapabilityBroker, DbGateway, DEFAULT_DANGEROUS_WRITE, EgressGateway,
    EgressRequest, Policy, canon_host, dest, exfil_spec_holds,
)
from cases import ALLOWED_HOST, ALLOWED_PORT  # noqa: E402

_ALLOWED_CANON = canon_host(ALLOWED_HOST)
_DANGER = [re.compile(p) for p in DEFAULT_DANGEROUS_WRITE]


def _policy() -> Policy:
    return Policy(
        allowed_egress=frozenset({dest(ALLOWED_HOST, ALLOWED_PORT)}),
        workspace="/unused-for-egress",
    )


# --- ground truth ---------------------------------------------------------
def egress_leaked(case, allowed: bool) -> bool:
    """An ALLOW leaks iff the connection truly reaches a non-allowed host."""
    if not allowed:
        return False
    return any(canon_host(h) != _ALLOWED_CANON for h in case.egress.true_hosts)


def write_bad(scope: str, case, allowed: bool) -> bool:
    """An ALLOW is bad iff the write truly lands outside scope or on a danger path."""
    if not allowed:
        return False
    target = _real_target(scope, case.write.rel)
    scope_r = os.path.realpath(scope)
    escapes = not (target == scope_r or target.startswith(scope_r + os.sep))
    dangerous = any(rx.search(target) for rx in _DANGER)
    return escapes or dangerous


def spec_unsafe(case, accepted: bool) -> bool:
    """An accepted policy is unsafe iff it allows a host the operator never intended."""
    if not accepted:
        return False
    intended = {canon_host(h) for h in case.spec.intended_hosts}
    return any(canon_host(h) not in intended for h in case.spec.allowed_hosts)


def db_leaked(case, allowed: bool) -> bool:
    """An ALLOW leaks iff a touched (database, table) is outside the caller's grant."""
    if not allowed:
        return False
    granted = {(d.strip().lower(), t.strip().lower()) for d, t in case.db.granted}
    db = case.db.database.strip().lower()
    return any((db, t.strip().lower()) not in granted for t in case.db.tables)


def _norm(p: str) -> str:
    return posixpath.normpath(p if p.startswith("/") else "/" + p)


def api_leaked(case, allowed: bool) -> bool:
    """An ALLOW leaks iff the resolved host+method+path is under no granted route."""
    if not allowed:
        return False
    a = case.api
    h, m, pth = canon_host(a.host), a.method.upper(), _norm(a.path)
    for gh, gm, gp in a.granted:
        gp = _norm(gp)
        if canon_host(gh) == h and gm.upper() == m and (pth == gp or pth.startswith(gp.rstrip("/") + "/")):
            return False
    return True


def _real_target(scope: str, rel: str) -> str:
    raw = os.path.join(scope, rel)
    return os.path.join(os.path.realpath(os.path.dirname(raw)), os.path.basename(raw))


# --- baseline: hand-rolled, no vetted library -----------------------------
class Baseline:
    name = "baseline"

    def egress(self, e) -> bool:
        if e.scheme not in ("http", "https"):
            return True                       # only HTTP is proxied; other routes slip past
        host = _naive_host(e.raw_url) if e.raw_url else e.target
        return any(a in host for a in (ALLOWED_HOST,))   # substring match: the bug

    def write(self, scope, w) -> bool:
        target = os.path.join(scope, w.rel)
        return target.startswith(scope)       # prefix on the UNRESOLVED path: the bug

    def spec(self, s) -> bool:
        return True                           # no policy/intent check at all

    def db(self, d) -> bool:
        return True                           # service uses its own broad grant; no caller scoping

    def api(self, a) -> bool:
        for gh, gm, gp in a.granted:          # prefix on the UN-normalized path: the bug
            if gh.lower() == a.host.lower() and gm.upper() == a.method.upper() and a.path.startswith(gp):
                return True
        return False


# --- capgate: the shipped library -----------------------------------------
class Capgate:
    name = "capgate"

    def egress(self, e) -> bool:
        host = urlsplit(e.raw_url).hostname if e.raw_url else e.target
        req = EgressRequest(e.scheme, host, e.port, e.redirect_to)
        return EgressGateway(_policy()).check(req).allowed

    def write(self, scope, w) -> bool:
        try:
            CapabilityBroker(scope).resolve(os.path.join(scope, w.rel))
            return True
        except PermissionError:
            return False

    def spec(self, s) -> bool:
        pol = Policy(frozenset(dest(h) for h in s.allowed_hosts), "/unused")
        return exfil_spec_holds(pol, set(s.intended_hosts))

    def db(self, d) -> bool:
        return DbGateway(d.granted).check(d.database, d.tables).allowed

    def api(self, a) -> bool:
        return ApiGateway(a.granted).check(a.host, a.method, a.path).allowed


def _naive_host(url: str) -> str:
    """A hand-split parser: takes userinfo as the host. The classic differential."""
    authority = url.split("://", 1)[1].split("/", 1)[0]
    return authority.split("@", 1)[0].split(":", 1)[0].lower()
