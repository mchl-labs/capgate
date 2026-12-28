"""How capgate sits ABOVE a sandbox runtime.

capgate decides; the runtime isolates. The agent's process runs inside your
runtime (sandbox-runtime, a container, gVisor, Firecracker, ...). Any request it
makes to a trusted service, and any egress, is vetted by capgate first. capgate
never runs the agent itself — that is the runtime's job — so this example only
shows the decision points you wire in.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from capgate import CapabilityBroker, EgressGateway, EgressRequest, Policy, dest  # noqa: E402


def main():
    policy = Policy(
        allowed_egress=frozenset({dest("storage.myorg.com")}),
        workspace="/srv/agent/workspace",
    )
    gw = EgressGateway(policy)
    broker = CapabilityBroker.from_policy(policy)

    # 1. Before your runtime opens an outbound connection for the agent:
    decision = gw.check(EgressRequest("https", "evil.com"))
    print("egress to evil.com:", decision.reason)  # -> denied

    # 2. Before a trusted service writes a file the agent asked for:
    try:
        target = broker.resolve("/srv/agent/workspace/../../etc/passwd")
        print("would write:", target)
    except PermissionError as e:
        print("service write:", str(e).split(",")[0])  # -> confused deputy blocked

    # 3. Feed read-denies to your runtime's own read policy:
    print("tell the runtime to read-deny:", policy.effective_read_deny()[:3], "...")


if __name__ == "__main__":
    main()
