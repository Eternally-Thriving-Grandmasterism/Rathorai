# DRAFT — Skeptical Reviewer Q&A (Technical, Security & Procurement)

**Status:** DRAFT — Pre-pilot evidence sheet for technical and procurement due diligence.  
**Date:** 2026-12-26  
**Owner:** `© 2026 Autonomicity Games Inc.` | **Author:** Sherif (AlphaProMega) Botros  
**Contact:** `info@Rathor.ai`  
**Motto:** *"Right is Live, Left is Noise!"*

> **Honesty Line:** RATHOR.AI™ in this repository is a **local reference implementation** running on **synthetic data** with **no live Foundry/AIP connection**. `workers/api/` is an **undeployed sandbox**. No third-party partnership, endorsement, or compliance certification (SOC 2, ISO/IEC 42001, EU AI Act conformity) is claimed.

---

### Q1. What actually runs today vs. what is roadmap?
**Runs today, 100% offline from a cold clone:**
- **Rust Layer-0 admission shell & prefix scoring** (`crates/mercy-security`, `crates/lattice-conductor-v14`, `crates/mercy-demo-harness`, `crates/mercy_tolc_operator_algebra`, `crates/sovereign-recovery` — 354 passing workspace tests).
- **Zero-dependency Governance Adapter & Audit Bundle Verifier** (`tools/foundry-adapter/`) with deterministic `ALLOW` / `REVIEW` / `DENY` evaluation, declarative JSON policy packs, SHA-256 hash-chained JSONL ledgers, and optional caller-held Ed25519 signatures.
- **Demo 4 Unified Cross-Engine Trail** bridging Rust `mercy-security` `DecisionRecord`s and `mercy-demo-harness` steps into the same SHA-256 hash-chained, Ed25519-signable audit bundle with line-level tamper detection.
- **Zero-dependency Stdio MCP Server & Drop-In Kits** (`tools/rathor-mcp/`, `kits/claude/`, `kits/cursor/`).
- **Undeployed Sandbox API Worker** (`workers/api/`, 346 Vitest checks locally).

**Requires a scoped pilot or future wave:** live customer Foundry/AIP tenant connector, customer KMS/HSM key rotation, closing the documented tool-use function-call scanner gap (Wave B), and external third-party audits.

### Q2. Is there any live Palantir Foundry or AIP integration in this repo?
**No.** Everything in `tools/foundry-adapter/` and `docs/integrations/` is a local, offline reference implementation using synthetic Canadian infrastructure fixtures. Palantir, Foundry, and AIP are trademarks of their respective owners; no partnership or endorsement exists or is claimed.

### Q3. How do we verify determinism and tamper evidence without trusting your word?
Run `./scripts/demo-all.sh` (or `node tools/foundry-adapter/cli.js replay` and `node tools/foundry-adapter/cli.js demo4`) on any air-gapped machine with Node.js 20+ and Rust 1.85+. Both commands:
1. Build the SHA-256 hash-chained bundle twice and prove byte-identical `head_hash`.
2. Verify the bundle (and Ed25519 signature) offline.
3. Mutate a single decision field in `events.jsonl` and prove the verifier rejects the bundle and prints the exact mutated line number and broken hash fields.

### Q4. Who holds the Ed25519 signing keys?
**The operator / customer.** `tools/foundry-adapter/` accepts a caller-supplied PEM private key (`--sign-key`, rejecting loose Unix permissions `chmod 600` required) and verifies with a separate public key (`--verify-key`). Key material is never written into the bundle or logged. Signing proves cryptographic integrity and key-holder attestation, not regulatory certification.

### Q5. Does any tool make outbound network calls or phone home?
**No.** The Rust crates, `tools/foundry-adapter/`, `tools/rathor-mcp/`, and `scripts/demo-all.sh` make zero outbound network calls and require zero API keys. The adapter's optional HTTP mode (`cli.js serve`) binds strictly to loopback `127.0.0.1`.

### Q6. What are the known security / scanner limitations today?
We document them openly rather than hiding them:
- `mercy-security` is a deterministic defense-in-depth pattern/normalization admission gate, not a full malware detector or AV engine.
- Step 08 of `mercy-demo-harness` (tool-use function-call class) currently admits and is explicitly flagged as a known gap in `crates/mercy-demo-harness/README.md` (scheduled for Wave B).
- `workers/api/` is undeployed sandbox code and has not undergone external penetration testing.

### Q7. Is AG-SML v1.2 OSI open source?
**No.** `LICENSE` (AG-SML v1.2) is **source-available** with commercial licensing requirements for production/revenue use (see `COMMERCIAL_LICENSE.md` and `LICENSE_CLARIFICATION.md`). Never describe it as OSI-approved open source.

### Q8. How does CI prevent accidental overclaiming or leaked secrets?
`.github/workflows/ci.yml` runs 4 automated jobs on every push and PR: Rust workspace `--locked` tests + Clippy, Node tools + Demo 4 + MCP + kits tests, Sandbox Worker Vitest, and `scripts/claim-and-secrets-sweep.js` (unit-tested in `tests/claim-and-secrets-sweep-1.test.js` to reject prohibited slogans, overclaims even on lines containing `"not"`, and secret patterns outside allowlisted scanner fixtures).

### Q9. What happens if a customer wants to evaluate this under NDA?
Clone the repo offline (or build a checksummed archive via `./scripts/build-offline-demo-bundle.sh`), run `./scripts/demo-all.sh` and `./scripts/verify.sh`, inspect the recorded captures in `docs/demo-captures/`, and review the DRAFT pilot scope in `docs/compliance/procurement/PILOT-SOW-AND-LIMITS-MEMO-2026-09-19.md`.

### Q10. Who owns the IP and who is the single point of contact?
**Autonomicity Games Inc.** (`© 2026 Autonomicity Games Inc.`), founded by **Sherif (AlphaProMega) Botros**. Single official contact for security, licensing, and pilot inquiries: **`info@Rathor.ai`**.
