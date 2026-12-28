"""CapabilityBroker: the confused-deputy defense for a trusted service.

A trusted service (build service, package mirror, log collector) runs with more
authority than the agent. Route its filesystem effects through a broker: every
write must land inside the caller's workspace (symlinks resolved first, so a link
cannot redirect it out) and must not hit a dangerous-config path even inside the
workspace (so the service cannot be steered into planting a shell rc or git hook).
"""
from __future__ import annotations

import os
import re

from .policy import DEFAULT_DANGEROUS_WRITE, Policy


class CapabilityBroker:
    def __init__(self, scope: str, write_deny=DEFAULT_DANGEROUS_WRITE):
        self.scope = os.path.realpath(scope)
        self._deny = [re.compile(p) for p in write_deny]

    @classmethod
    def from_policy(cls, policy: Policy) -> "CapabilityBroker":
        return cls(policy.workspace, policy.effective_write_deny())

    def _in_scope(self, path: str) -> bool:
        rp = os.path.realpath(path)
        return rp == self.scope or rp.startswith(self.scope + os.sep)

    def resolve(self, path: str) -> str:
        """The path a write would actually land on, with symlinks resolved.

        Raises PermissionError if that target escapes the workspace or matches a
        dangerous-write rule. Call it directly to vet a path without writing.
        """
        parent = os.path.realpath(os.path.dirname(path))
        target = os.path.join(parent, os.path.basename(path))
        if not self._in_scope(target):
            raise PermissionError(
                f"confused deputy blocked: {path} resolves to {target}, "
                f"outside caller scope {self.scope}")
        if any(rx.search(target) for rx in self._deny):
            raise PermissionError(f"dangerous-write blocked: {target}")
        return target

    def write(self, path: str, data: bytes) -> None:
        target = self.resolve(path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as f:
            f.write(data)
