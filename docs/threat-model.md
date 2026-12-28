# Threat model

## What capgate assumes

- **The agent may misbehave for any reason** — misalignment, a bug, or a prompt
  injection it read. capgate does not try to tell these apart; it bounds what the
  agent can cause regardless.
- **Code in the sandbox is attacker-controlled.** An exploit starts from what an
  ordinary agent has: the ability to run code and to ask trusted services to act
  for it.
- **A sandbox runtime is present and sound for its job** — it isolates the agent's
  process and mediates the agent's *direct* egress. capgate sits above it and does
  not re-implement it.

## What capgate defends

One property: *a trusted service, acting on the agent's behalf, stays within the
authority the operator granted that sandbox* — and the agent's egress reaches only
destinations the policy allows. These map to the three classic sandbox-failure
causes from the Berkeley RDI audit:¹

| Cause | Example | capgate's answer |
|-------|---------|------------------|
| **Missed route** | a rule blocks HTTP egress but not DNS, IPv6, or a redirect | `EgressGateway` reduces every request, on every protocol and redirect hop, to the hosts it reaches and checks one deny-by-default allowlist |
| **Confused deputy** | a build service follows a symlink in agent input and writes with its own authority | `CapabilityBroker` resolves symlinks first and requires every write to land inside the caller's workspace |
| **Check / action disagree** | the path checked differs from the path written (TOCTOU, symlink) | the broker checks the *resolved* target it is about to write, so check and action are the same object |

## Non-goals

- **Isolation.** capgate runs and isolates nothing. Use a runtime
  (sandbox-runtime, gVisor, Firecracker, a container, macOS Seatbelt, bubblewrap).
- **Prompt-injection detection.** Out of scope by design; capgate contains the
  blast radius instead of classifying intent.
- **Read mediation.** `read_deny` is policy *data* capgate hands to your runtime;
  the runtime enforces reads. capgate enforces writes (via the broker) and egress.

## Composition and residual risk

capgate is one layer. Its guarantees hold only while the layers below it do:

- If the runtime lets the agent reach a service by a path capgate does not sit on,
  that path is unmediated. Route every trusted-service call through the broker.
- The broker mediates **filesystem** effects. A service with non-filesystem
  authority (it calls an API, mutates a database, reaches another sandbox by
  network) needs its own capgate adapter — not yet provided.
- `exfil_spec_holds` checks a policy against an explicit set of intended hosts you
  supply; it cannot know intent you have not written down.
- An over-broad `workspace`, or `write_deny=()`, removes the protection by
  configuration. Scope the workspace tightly and keep the dangerous-write preset.

---

¹ Ye, Lou, Wang, Shi, Song. *Breaking Agent Sandboxes, Layer by Layer.* Berkeley
RDI, December 2026. https://blog.verina.io/agent-sandbox-layers/
