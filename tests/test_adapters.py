"""DbGateway / ApiGateway: deny-default resource scoping for trusted services."""
import os
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from capgate import ApiGateway, DbGateway  # noqa: E402


def test_db_scopes_to_granted_tables():
    gw = DbGateway([("analytics", "events"), ("analytics", "sessions")])
    assert gw.check("analytics", ["events"]).allowed
    assert gw.check("ANALYTICS", ["Events", "sessions"]).allowed        # case-folded
    assert not gw.check("analytics", ["events", "payroll"]).allowed     # one off-scope table
    assert not gw.check("payroll", ["salaries"]).allowed                # off-scope db


def test_api_scopes_and_resists_traversal():
    gw = ApiGateway([("api.example.com", "GET", "/v1/reports")])
    assert gw.check("api.example.com", "GET", "/v1/reports/42").allowed
    assert gw.check("API.example.com", "get", "/v1/reports").allowed     # host/method folded
    assert not gw.check("api.example.com", "POST", "/v1/reports").allowed        # wrong method
    assert not gw.check("api.example.com", "GET", "/v1/admin").allowed           # off-prefix
    assert not gw.check("evil.example.net", "GET", "/v1/reports").allowed        # wrong host
    # path traversal out of the granted prefix is judged by where it lands:
    assert not gw.check("api.example.com", "GET", "/v1/reports/../../admin/keys").allowed


def test_prefix_is_boundary_not_substring():
    gw = ApiGateway([("api.example.com", "GET", "/v1/reports")])
    assert not gw.check("api.example.com", "GET", "/v1/reports-secret").allowed   # sibling, not child


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok  {name}")
    print("\nadapters: passed")
