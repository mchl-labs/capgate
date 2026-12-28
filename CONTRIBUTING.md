# Contributing

Thanks for looking. capgate is small on purpose — the goal is a layer you can read
in one sitting and trust.

## Develop

```bash
pip install -e .
python -m pytest        # or: python tests/test_capgate.py
python examples/confused_deputy.py   # the demos double as live checks
```

No runtime dependencies, and please keep it that way — standard library only.
Target Python 3.9+.

## Scope

In scope: the trusted-service / egress layer that sits above a sandbox runtime —
new trusted-service adapters (network, database, API authority), tighter mediation,
more exploit demos that a change must keep defeating.

Out of scope: process/VM isolation (that's the runtime's job), prompt-injection
classification, and anything that adds a dependency for a few lines.

## Pull requests

- Add or update a test for any behavior change; a security fix needs a test that
  fails before it and passes after.
- Keep the diff the smallest thing that fully solves the problem.
- Explain *why* in the PR, not just what.

## Security issues

Please report suspected vulnerabilities privately (open a GitHub security advisory)
rather than in a public issue, so a fix can land before details are public.
