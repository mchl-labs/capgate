"""Adapters that apply capgate's pattern to resources beyond hosts and files.

A trusted service often holds broad authority over a database or an upstream API
and runs agent-influenced operations against it — the same confused-deputy risk as
a filesystem write. These adapters scope those operations to the caller's authority,
deny-by-default, on the canonical identity of the resource (not its spelling):

  - DbGateway  — a query service may touch only granted (database, table) pairs.
  - ApiGateway — an API caller may reach only granted (host, method, path-prefix),
                 with the path normalized first so `..` cannot climb out of scope.

capgate decides; turning a raw SQL string or HTTP request into the resources it
touches is the integration's job and must fail closed.
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

from .mediation import Capability, Decision, ResourceGateway
from .policy import canon_host


def db_cap(database: str, table: str) -> Capability:
    """Canonical capability for one table."""
    return Capability("db", f"{database.strip().lower()}.{table.strip().lower()}")


class DbGateway:
    """Allow a brokered query only if every table it touches is granted."""
    def __init__(self, allowed):
        self._gw = ResourceGateway(db_cap(d, t) for d, t in allowed)

    def check(self, database: str, tables) -> Decision:
        return self._gw.check(db_cap(database, t) for t in tables)


def _norm_path(p: str) -> str:
    """Leading-slash, dot/dot-dot-resolved path, so traversal cannot escape a prefix."""
    if not p.startswith("/"):
        p = "/" + p
    return posixpath.normpath(p)


@dataclass(frozen=True)
class _Route:
    host: str
    method: str
    prefix: str


class ApiGateway:
    """Allow an outbound API call only under a granted host+method+path-prefix.

    The requested path is normalized before matching, so `/v1/reports/../../admin`
    is judged as `/admin` — the resource actually reached — not as its spelling.
    """
    def __init__(self, allowed):
        self._routes = [
            _Route(canon_host(h), m.strip().upper(), _norm_path(pfx))
            for h, m, pfx in allowed
        ]

    def check(self, host: str, method: str, path: str) -> Decision:
        h, m, pth = canon_host(host), method.strip().upper(), _norm_path(path)
        for r in self._routes:
            under = pth == r.prefix or pth.startswith(r.prefix.rstrip("/") + "/")
            if r.host == h and r.method == m and under:
                return Decision(True, "allowed")
        return Decision(False, f"denied api:{h}:{m}:{pth}")
