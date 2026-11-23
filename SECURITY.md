# Security Policy

AgentShield is a security tool — it must be held to the standard it enforces.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security problems.**

Use GitHub's **private vulnerability reporting** instead:
*Repo → Security → "Report a vulnerability"*
(enabled on `Kowsalyajikkigari/AgentShield_`).

Please include:

1. Affected component (`proxy`, `detection`, `policy`, `redaction`, `recorder`)
2. A minimal reproduction (trace file / payload / malicious-server shape)
3. Impact: which threat-model class it breaks (`docs/THREAT_MODEL.md` §5 or §8)
4. Suggested fix, if any

You can expect an acknowledgement within a few days (solo maintainer, best
effort). If a report is accepted, a fix and a release note will land before any
public disclosure, and we will credit you unless you prefer otherwise.

## Scope

**In scope:** the `agentshield` package and its behavior as a proxy — detection
bypasses, policy circumvention, redaction failures, trace-integrity issues,
proxy crashes (protocol-level DoS), and privilege problems in enforcement.

**Out of scope:**

- The deliberately malicious servers in `labs/` — their payloads are *by
  design* attacks. If one evades the shield, that is a **valid detection
  report** (in scope!), not a vulnerability of the lab.
- Anything listed as out-of-scope in `docs/THREAT_MODEL.md` §7 (host
  compromise, HTTP transport, OAuth flows, supply-chain vetting).
- Attacks requiring control of the host, the proxy binary, or the policy file
  (explicitly trusted — THREAT_MODEL §4).

## Safe harbor

Good-faith research on your own local instances, with your own lab servers, is
welcome and encouraged. Use the labs as templates: fake domains, fake
credentials, local machines only.

## Supported versions

| Version | Supported |
|---|---|
| `main` (pre-release dev) | ✅ |
| `v0.1.0` (first tag) | ✅ on release |
| anything else | ❌ |

## Disclosure timeline (target)

1. Report acknowledged
2. Triage against the threat model (accepted / duplicate / out of scope)
3. Fix + regression test on `main`
4. Tagged release + advisory; reporter credited

No fixed deadlines during pre-1.0 — coordinated disclosure, common sense, and
goodwill on both sides.
