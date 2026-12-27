# DRAFT — Example Foundry / AIP Ontology Field Mapping

**Status:** DRAFT (pre-pilot architecture reference; requires a target customer Foundry tenant & Ontology mapping).  
**Owner:** `© 2026 Autonomicity Games Inc.` | **Author:** Sherif (AlphaProMega) Botros  
**Motto:** *"Right is Live, Left is Noise!"*

> **Honesty & Non-Endorsement Notice:** This is a **local reference implementation using synthetic data only**. There is **no live Palantir Foundry / AIP connection**, no tenant credentials, and no Foundry SDK in this repository. Palantir, Foundry, and AIP are trademarks of their respective owners. No partnership, endorsement, sponsorship, or certification is claimed.

---

## 1. Purpose

When an organization evaluates RATHOR.AI™ as an offline-verifiable governance sidecar in front of Foundry / AIP Actions, a thin tenant-specific mapper translates a proposed Ontology Action into the deterministic JSON request expected by `tools/foundry-adapter/`, and stores the resulting SHA-256 hash-chained audit receipt (`events.jsonl` + `manifest.json` + optional customer-keyed `signature.json`).

---

## 2. Example Field Mapping (Synthetic)

| Foundry / AIP Concept (Customer Tenant) | RATHOR.AI™ Adapter Request Field | Example Synthetic Value | Governance Role |
|---|---|---|---|
| Action Execution / Proposal ID | `request_id` | `SYN-FOUNDRY-CA-0102` | Correlates receipt to proposed Action |
| Calling AIP Agent / Service Principal | `actor` | `aip-agent:dispatch-coordinator` | Recorded in decision trace & ledger |
| Mapped ActionType semantic verb | `action` | `rebalance_feeder_load_schedule` | Checked against `prohibited_actions` (fail-closed `DENY`) |
| Target Ontology Object RID | `resource` | `ri.ontology.main.object.feeder-qc-east-12` | Immutable target binding inside `input_sha256` |
| Tenant / Workload Residency Tag | `jurisdiction` | `CA-QC` | Checked against `residency.allowed_jurisdictions` |
| Impact Tier + Change Ticket | `policy_checks.impact`, `policy_checks.approval_ref` | `"high"`, `"CAB-SYN-2026-0412"` | Enforces `approval_threshold` (`REVIEW` if missing) |
| Action Parameters / Object Keys | `payload` | `{ "object_type": "FeederSchedule", ... }` | Bound into `input_sha256` without leaking secrets |

---

## 3. Audit Receipt Mapping Back to Customer Evidence Store

| RATHOR.AI™ Audit Bundle Artifact | Field | Recommended Customer Retention Role |
|---|---|---|
| `events.jsonl` (one JSON object per line) | `seq`, `prev_hash`, `event_hash`, `source` | Append-only hash-chained ledger; supports unified Demo 4 cross-engine trails (`foundry-adapter`, `mercy-security`, `mercy-demo-harness`) |
| `events.jsonl` | `decision`, `decision_sha256`, `decision_record.trace` | Deterministic `ALLOW` / `REVIEW` / `DENY` outcome + rule-by-rule trace |
| `manifest.json` | `record_count`, `genesis_hash`, `head_hash`, `events_sha256`, `policy_version` | Bundle integrity anchor for offline verification (`cli.js verify`) |
| `signature.json` (optional) | `algorithm` (`ed25519`), `public_key_sha256`, `signature_base64` | Customer-held Ed25519 attestation (cryptographic integrity, not compliance certification) |

---

## 4. Try the Synthetic Fixtures Offline

```bash
# Evaluate all 6 synthetic Foundry/AIP-shaped requests under the default policy
node tools/foundry-adapter/cli.js evaluate docs/integrations/foundry-aip-synthetic-fixtures.json

# Re-evaluate under the strict Canadian residency pack (US-VA flips from REVIEW to DENY)
node tools/foundry-adapter/cli.js evaluate docs/integrations/foundry-aip-synthetic-fixtures.json --policy canadian-residency
```
