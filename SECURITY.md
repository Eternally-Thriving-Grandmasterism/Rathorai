# Security Policy — Rathor.ai (formerly Ra-Thor)

<strong>Mercy strikes first — security is sacred.</strong>

Rathor.ai (formerly Ra-Thor) v1 is local, offline-first governance and audit software. The command-line tools, MCP server and Rust crates in this repository run locally. `workers/api/` is undeployed sandbox server code and is not a live service.

## Reporting a Vulnerability

We take all security reports seriously.

**Single official contact for all security, general inquiries, commercial licensing, and stewardship matters:**  
**info@Rathor.ai**

Alternative secure channel:  
GitHub Security Advisories: https://github.com/Eternally-Thriving-Grandmasterism/Rathorai/security/advisories/new

<strong>What to include</strong>:
- Description of the vulnerability
- Steps to reproduce
- Potential impact (especially an admission-gate or audit-bundle verification bypass)
- Suggested fix or mitigation (if known)

We will respond within 48 hours and aim to fix critical issues within 7 days.

## Supported Versions

Only the latest commit on main is supported.  
Older forks / historical commits are not patched — update to latest for security.

## Security Practices

- Local, offline-first command-line tools, stdio MCP server, and Rust crates
- `workers/api/` is undeployed sandbox code, not a live `api.rathor.ai` service
- CI runs the Rust workspace tests and clippy, the zero-dependency Node tool and kit tests, the sandbox Worker Vitest suite, and a claim-discipline and secrets grep
- Mercy gates block dangerous operations on low/projected valence

## Remediation Process

1. Detection — a report to info@Rathor.ai or a Rathorai security advisory, or a failing local or CI check
2. Triage — confirm impact on the admission gate, audit bundle, or sandbox worker
3. Patch Application — update the affected code and review the mercy gate
4. Verification — Rust tests and clippy, Node tool and kit tests, Worker Vitest, and the claim/secrets sweep
5. Release — land the fix on main

## Current Known Issues

None recorded for this Rathorai v1 tree.

Report responsibly — we thrive together.

For questions: open an issue or contact info@Rathor.ai.
