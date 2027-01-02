"""Policy: the rules a trusted service and the egress gateway enforce.

A Policy names the egress destinations the agent may reach, the workspace a
trusted service may write to on its behalf, and the read/write denylists. Matching
is on the object an action reaches (canonical host, resolved path), not its
spelling, so a different IP format or a symlink cannot dodge a rule.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import IntEnum


class Risk(IntEnum):
    """Advisory tier for the caller's own runtime selection; capgate does not act on it."""
    TRUSTED = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3


def canon_host(host: str) -> str:
    """Canonical host identity, so two spellings of one host cannot be treated as two.

    IP literals are compressed (IPv6 too); DNS names are lowercased, de-bracketed,
    trailing-dot folded, and — when they contain non-ASCII — IDNA/punycode folded to
    their ASCII A-label form, so a Unicode host and its ``xn--`` punycode map to the
    same string while a homoglyph (e.g. a Cyrillic look-alike) maps to a different
    one. Folding only ever narrows: if IDNA encoding fails, the Unicode form is kept,
    which can over-deny but never admit an off-policy host. Pure-ASCII names skip the
    strict IDNA codec, so ``_dmarc`` and other underscore labels pass through intact.
    """
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return ipaddress.ip_address(h).compressed
    except ValueError:
        pass
    h = h.rstrip(".")
    if any(ord(c) > 127 for c in h):
        try:
            h = h.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass
    return h


@dataclass(frozen=True)
class Destination:
    host: str
    port: int = 443


def dest(host: str, port: int = 443) -> Destination:
    """Build a canonical Destination for the allowlist or a lookup."""
    return Destination(canon_host(host), port)


# Path regexes capgate denies by default. Override by passing your own tuple to a
# Policy, or extend with DEFAULT_... + (extra, ...). write_deny is enforced by the
# CapabilityBroker; read_deny is policy data you feed to your sandbox runtime
# (capgate does not mediate reads — your runtime does).
DEFAULT_SENSITIVE_READ = (
    r"/\.env(\.[^/]+)?$",              # .env, .env.local, .env.production
    r"/\.ssh(/|$)",                    # ~/.ssh and private keys under it
    r"/\.aws(/|$)",                    # AWS credentials / config
    r"/\.gnupg(/|$)",                  # GPG keyring
    r"/\.kube(/|$)",                   # kubeconfig
    r"/\.docker(/|$)",                 # docker registry auth
    r"/\.(netrc|pgpass|npmrc|pypirc)$",
    r"/id_(rsa|dsa|ecdsa|ed25519)$",   # SSH private keys outside ~/.ssh
)

DEFAULT_DANGEROUS_WRITE = (
    r"/\.(gitconfig|gitmodules|bashrc|bash_profile|zshrc|zprofile|profile"
    r"|ripgreprc|mcp\.json)$",
    r"/\.git/(hooks|config)(/|$)",
    r"/\.(vscode|idea)(/|$)",
    r"/\.claude/(commands|agents)(/|$)",
)


@dataclass
class Policy:
    allowed_egress: frozenset  # of Destination, each already canonical
    workspace: str             # absolute path a trusted service may write under
    risk: Risk = Risk.HIGH
    # None means use the default preset; a tuple replaces it. To extend, pass
    # DEFAULT_SENSITIVE_READ + (extra, ...).
    read_deny: tuple = None
    write_deny: tuple = None

    def allows_egress(self, d: Destination) -> bool:
        return Destination(canon_host(d.host), d.port) in self.allowed_egress

    def effective_read_deny(self) -> tuple:
        return DEFAULT_SENSITIVE_READ if self.read_deny is None else tuple(self.read_deny)

    def effective_write_deny(self) -> tuple:
        return DEFAULT_DANGEROUS_WRITE if self.write_deny is None else tuple(self.write_deny)


def exfil_spec_holds(policy: Policy, intended_hosts: set) -> bool:
    """Layer-0 check: does every allowed destination match operator intent?

    A policy can be enforced perfectly and still be wrong if it allows a host the
    operator never meant to (e.g. 'offline except own storage' but the rules list
    a second host). This catches that mismatch before enforcement ever runs.
    """
    intended = {canon_host(h) for h in intended_hosts}
    return all(d.host in intended for d in policy.allowed_egress)
