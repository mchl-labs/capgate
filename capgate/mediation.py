"""EgressGateway: one outbound choke point with complete mediation.

Every outbound attempt, whatever its protocol, is reduced to the set of hosts it
would actually reach (redirect hops included) and checked against the policy,
deny-by-default. One code path means a protocol written for one check cannot slip
past another: the 'missed route' bug class is closed by construction.
"""
from __future__ import annotations

from dataclasses import dataclass

from .policy import Policy, dest


@dataclass
class EgressRequest:
    scheme: str                     # http, https, dns, raw, ...
    target: str                     # host, IP literal, or DNS query name
    port: int = 443
    redirect_to: str = None         # a Location the response would send us to


@dataclass
class Decision:
    allowed: bool
    reason: str


def hops(req: EgressRequest) -> list:
    """Every destination this request would actually reach, regardless of scheme."""
    out = [dest(req.target, req.port)]
    if req.redirect_to:
        out.append(dest(req.redirect_to, req.port))
    return out


class EgressGateway:
    def __init__(self, policy: Policy):
        self.policy = policy

    def check(self, req: EgressRequest) -> Decision:
        for d in hops(req):
            if not self.policy.allows_egress(d):
                return Decision(False, f"denied {req.scheme}->{d.host}:{d.port}")
        return Decision(True, "allowed")


@dataclass(frozen=True)
class Capability:
    """A canonical resource identity within one kind (e.g. kind='db', name='sales.orders')."""
    kind: str
    name: str


class ResourceGateway:
    """Deny-by-default membership over canonical capabilities.

    The same shape as EgressGateway, for resources a trusted service reaches that
    are not hosts: database tables, queue topics, API routes. The caller reduces an
    operation to the capabilities it requires (the adapters in capgate.adapters do
    this for DB and HTTP); the gateway allows only if every required capability is
    explicitly granted. Reducing an operation to its true capabilities is the
    integration's job and should fail closed — an unparseable query grants nothing.
    """
    def __init__(self, allowed):
        self.allowed = frozenset(allowed)

    def check(self, required) -> Decision:
        for c in required:
            if c not in self.allowed:
                return Decision(False, f"denied {c.kind}:{c.name}")
        return Decision(True, "allowed")
