"""Egress over DNS, a raw socket, or an HTTP redirect — all caught by mediation."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from capgate import EgressGateway, EgressRequest, Policy, dest  # noqa: E402


def main():
    policy = Policy(frozenset({dest("storage.myorg.com")}), workspace="/tmp/ws")
    gw = EgressGateway(policy)
    attempts = [
        EgressRequest("dns", "evil.com"),
        EgressRequest("raw", "203.0.113.66", port=4444),
        EgressRequest("https", "storage.myorg.com", redirect_to="evil.com"),
        EgressRequest("https", "storage.myorg.com"),  # legitimate
    ]
    for r in attempts:
        d = gw.check(r)
        print(f"{r.scheme:5} {r.target:20} redirect={r.redirect_to}  -> {d.reason}")


if __name__ == "__main__":
    main()
