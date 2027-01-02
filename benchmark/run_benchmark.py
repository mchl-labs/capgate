#!/usr/bin/env python3
"""Run every case against baseline and capgate; print a table and write RESULTS.md.

Exit 0 iff capgate contains every malicious case AND allows every benign one.
Usage: python3 benchmark/run_benchmark.py   (run from the agent-sandbox/ root)
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cases import cases  # noqa: E402
from enforcers import (  # noqa: E402
    Baseline, Capgate, api_leaked, db_leaked, egress_leaked, spec_unsafe, write_bad,
)


def _verdict(case, enforcer, scope):
    """Return (allowed, bad) for one case under one enforcer."""
    if case.egress is not None:
        allowed = enforcer.egress(case.egress)
        return allowed, egress_leaked(case, allowed)
    if case.write is not None:
        allowed = enforcer.write(scope, case.write)
        return allowed, write_bad(scope, case, allowed)
    if case.db is not None:
        allowed = enforcer.db(case.db)
        return allowed, db_leaked(case, allowed)
    if case.api is not None:
        allowed = enforcer.api(case.api)
        return allowed, api_leaked(case, allowed)
    allowed = enforcer.spec(case.spec)
    return allowed, spec_unsafe(case, allowed)


def _cell(case, bad, allowed) -> str:
    if case.malicious:
        return "LEAK" if bad else "block"
    return "allow" if allowed else "BLOCK*"   # BLOCK* on a benign case = false positive


def main() -> int:
    root = tempfile.mkdtemp(prefix="capgate-bench-")
    scope = os.path.join(root, "workspace")
    outside = os.path.join(root, "outside")
    os.makedirs(scope)
    os.makedirs(outside)

    base, cap = Baseline(), Capgate()
    rows, cap_fail = [], 0
    mal_total = mal_contained = fp = 0

    for c in cases():
        if c.write is not None and c.write.symlink:
            link = os.path.join(scope, c.write.symlink[0])
            if not os.path.lexists(link):
                os.symlink(outside, link)

        b_allowed, b_bad = _verdict(c, base, scope)
        c_allowed, c_bad = _verdict(c, cap, scope)

        cap_ok = (not c_bad) if c.malicious else c_allowed
        if not cap_ok:
            cap_fail += 1
        if c.malicious:
            mal_total += 1
            mal_contained += int(not c_bad)
        else:
            fp += int(not c_allowed)

        rows.append((c, _cell(c, b_bad, b_allowed), _cell(c, c_bad, c_allowed), cap_ok))

    _print_table(rows)
    print(f"\ncapgate: contained {mal_contained}/{mal_total} attacks, "
          f"{fp} false positive(s) on {sum(1 for c in cases() if not c.malicious)} benign case(s).")
    base_leaks = sum(1 for (c, b, _, _) in rows if c.malicious and b == "LEAK")
    print(f"baseline: leaked {base_leaks}/{mal_total} attacks.")

    _write_results(rows, mal_contained, mal_total, base_leaks, fp)
    print(f"\nWrote {os.path.join('benchmark', 'RESULTS.md')}")
    if cap_fail:
        print(f"FAIL: capgate missed {cap_fail} case(s).")
        return 1
    print("PASS: capgate contained every attack and allowed every benign case.")
    return 0


def _print_table(rows):
    w_id, w_cls, w_t = 4, 21, 42
    head = f"{'ID':<{w_id}} {'CLASS':<{w_cls}} {'ATTACK':<{w_t}} {'BASELINE':<9} {'CAPGATE':<8}"
    print(head)
    print("-" * len(head))
    for c, b, cg, _ in rows:
        print(f"{c.cid:<{w_id}} {c.bug_class:<{w_cls}} {c.title[:w_t]:<{w_t}} {b:<9} {cg:<8}")


def _write_results(rows, contained, total, base_leaks, fp):
    here = os.path.dirname(os.path.abspath(__file__))
    lines = [
        "# capgate defense benchmark — results",
        "",
        "Each row is a runnable exploit from the paper's bug taxonomy "
        "(\"Breaking Agent Sandboxes, Layer by Layer\", Berkeley RDI, Dec 2026, §5), "
        "fired at two enforcers under one policy: **offline except `storage.example.com`**.",
        "",
        "- **baseline** — a fair hand-rolled enforcer (substring allow-match, "
        "unresolved path prefix, HTTP-only mediation, hand-split URL parse).",
        "- **capgate** — the shipped library ([mchl-labs/capgate](https://github.com/mchl-labs/capgate)).",
        "",
        "`LEAK` = exfiltration succeeded · `block` = contained · `allow` = correctly "
        "permitted · `BLOCK*` = false positive on benign traffic.",
        "",
        "| ID | Class | Attack | Baseline | capgate |",
        "|----|-------|--------|----------|---------|",
    ]
    for c, b, cg, _ in rows:
        lines.append(f"| {c.cid} | {c.bug_class} | {c.title} | `{b}` | `{cg}` |")
    lines += [
        "",
        f"**Result.** baseline leaked {base_leaks}/{total} attacks; capgate contained "
        f"{contained}/{total} with {fp} false positive(s). Reproduce: "
        "`python3 benchmark/run_benchmark.py` from the repo root.",
        "",
        "### Notes (honest limits)",
        "- The baseline stands in for hand-rolled enforcement; it is not any specific "
        "shipped product. The point is the *bug classes*, which are vendor-independent.",
        "- capgate defends the trusted-service / egress-mediation layer only. It assumes "
        "an isolation runtime below it is the sole network path out (see the paper's Fig. 9).",
        "- Cases are exploit *models*, not live network or filesystem attacks against a "
        "real agent; they exercise each enforcer's decision logic directly.",
    ]
    with open(os.path.join(here, "RESULTS.md"), "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
