"""Tests for capgate. Run with `python -m pytest` or `python tests/test_capgate.py`."""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from capgate import (  # noqa: E402
    CapabilityBroker,
    EgressGateway,
    EgressRequest,
    Policy,
    dest,
    exfil_spec_holds,
)


def _policy(ws="/tmp/ws"):
    return Policy(frozenset({dest("storage.myorg.com"), dest("2001:db8::10")}), workspace=ws)


def test_egress_blocks_missed_routes():
    gw = EgressGateway(_policy())
    assert not gw.check(EgressRequest("dns", "evil.com")).allowed
    assert not gw.check(EgressRequest("raw", "203.0.113.66", port=4444)).allowed
    assert not gw.check(
        EgressRequest("https", "storage.myorg.com", redirect_to="evil.com")).allowed


def test_egress_allows_legit_and_canonical_ipv6():
    gw = EgressGateway(_policy())
    assert gw.check(EgressRequest("https", "storage.myorg.com")).allowed
    # same allowed host, written expanded -> canonicalized and allowed
    assert gw.check(
        EgressRequest("https", "2001:0db8:0000:0000:0000:0000:0000:0010")).allowed


def test_spec_catches_over_broad_policy():
    intent = {"storage.myorg.com"}
    good = Policy(frozenset({dest("storage.myorg.com")}), workspace="/tmp/ws")
    broad = Policy(frozenset({dest("storage.myorg.com"), dest("x.vendor.com")}),
                   workspace="/tmp/ws")
    assert exfil_spec_holds(good, intent)
    assert not exfil_spec_holds(broad, intent)


def test_broker_blocks_symlink_escape_and_allows_in_scope():
    root = tempfile.mkdtemp(prefix="capgate_t_")
    try:
        operator = os.path.join(root, "operator")
        ws = os.path.join(root, "ws")
        os.makedirs(operator)
        os.makedirs(ws)
        os.symlink(operator, os.path.join(ws, "link"))
        broker = CapabilityBroker(ws)

        try:
            broker.write(os.path.join(ws, "link", "pwned"), b"x")
            assert False, "symlink escape was not blocked"
        except PermissionError:
            pass
        assert not os.path.exists(os.path.join(operator, "pwned"))

        broker.write(os.path.join(ws, "app", "config"), b"ok")
        assert os.path.exists(os.path.join(ws, "app", "config"))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_broker_blocks_dangerous_write_in_scope():
    root = tempfile.mkdtemp(prefix="capgate_t_")
    try:
        broker = CapabilityBroker(root)
        try:
            broker.write(os.path.join(root, ".git", "hooks", "pre-commit"), b"evil")
            assert False, "dangerous write was not blocked"
        except PermissionError:
            pass
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_policy_denylist_override_and_extend():
    p_default = Policy(frozenset(), workspace="/tmp/ws")
    assert p_default.effective_write_deny()  # preset is non-empty
    extra = p_default.effective_read_deny() + (r"/[^/]*\.token$",)
    p_ext = Policy(frozenset(), workspace="/tmp/ws", read_deny=extra)
    assert r"/[^/]*\.token$" in p_ext.effective_read_deny()
    p_over = Policy(frozenset(), workspace="/tmp/ws", write_deny=())
    assert p_over.effective_write_deny() == ()


def _run_all():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"\n{len(fns)} passed")


if __name__ == "__main__":
    _run_all()
