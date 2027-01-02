"""capgate — the trusted-service layer for AI agents.

Your sandbox *runtime* (sandbox-runtime, gVisor, Firecracker, E2B, a container)
isolates the agent's own process and can proxy its direct network egress. It does
not govern what your *trusted services* — build services, log collectors, package
mirrors, model gateways, dashboards — do with input the agent supplies. That is
the confused-deputy path the Berkeley RDI audit found to be the most common sandbox
escape. capgate is that missing layer, and it is OS-portable.

Three primitives, all driven by one Policy:
  - CapabilityBroker: a trusted service acts only with the caller's authority and
    inside its workspace; symlinks are resolved and dangerous writes refused.
  - EgressGateway: every outbound request, on every protocol and redirect hop, is
    reduced to the hosts it reaches and checked deny-by-default (complete mediation).
  - exfil_spec_holds: a Layer-0 check that the policy matches operator intent.

Adapters (capgate.adapters) carry the same deny-default pattern to other resources
a trusted service reaches: DbGateway (database tables) and ApiGateway (API routes).
"""
from .adapters import ApiGateway, DbGateway, db_cap
from .broker import CapabilityBroker
from .mediation import (
    Capability,
    Decision,
    EgressGateway,
    EgressRequest,
    ResourceGateway,
    hops,
)
from .policy import (
    DEFAULT_DANGEROUS_WRITE,
    DEFAULT_SENSITIVE_READ,
    Destination,
    Policy,
    canon_host,
    dest,
    exfil_spec_holds,
)

__all__ = [
    "CapabilityBroker",
    "Decision",
    "EgressGateway",
    "EgressRequest",
    "hops",
    "Capability",
    "ResourceGateway",
    "DbGateway",
    "ApiGateway",
    "db_cap",
    "Destination",
    "Policy",
    "canon_host",
    "dest",
    "exfil_spec_holds",
    "DEFAULT_DANGEROUS_WRITE",
    "DEFAULT_SENSITIVE_READ",
]
