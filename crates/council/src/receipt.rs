//! RT-RECEIPT-v1 hash-chained receipt writer & verifier for standing council decisions (Wave B6).
//!
//! Connects deterministic council deliberations to the unified `RT-RECEIPT-v1` receipt schema
//! so council outcomes can be verified alongside `mercy-security`, `mercy-demo-harness`,
//! `lattice-conductor-v14`, and `foundry-adapter` bundles via `rathor verify`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::council_session::{CouncilProposal, CouncilSessionResult};

pub const RT_RECEIPT_SCHEMA: &str = "RT-RECEIPT-v1";
pub const RT_RECEIPT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const COUNCIL_POLICY_VERSION: &str = "council-v14.15.0";

pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, &Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), v);
            }
            let mut out = String::from("{");
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(v));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        _ => serde_json::to_string(value).unwrap_or_default(),
    }
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Deterministic SHA-256 hash-chained `RT-RECEIPT-v1` ledger of council deliberations.
#[derive(Debug, Clone)]
pub struct CouncilReceiptChain {
    receipts: Vec<Value>,
    head_hash: String,
}

impl Default for CouncilReceiptChain {
    fn default() -> Self {
        Self::new()
    }
}

impl CouncilReceiptChain {
    pub fn new() -> Self {
        Self {
            receipts: Vec::new(),
            head_hash: RT_RECEIPT_GENESIS_HASH.to_string(),
        }
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }

    pub fn push(
        &mut self,
        proposal: &CouncilProposal,
        result: &CouncilSessionResult,
        timestamp_utc: &str,
    ) -> Value {
        let seq = (self.receipts.len() + 1) as u64;
        let prev_hash = self.head_hash.clone();
        let verdict = if result.passed { "PASS" } else { "FAIL" };
        let engine_record = json!({
            "proposal_title": proposal.title,
            "proposal_description": proposal.description,
            "passed": result.passed,
            "coherence": format!("{:.6}", result.coherence),
            "yes_votes": result.vote.yes_votes,
            "no_votes": result.vote.no_votes,
            "abstentions": result.vote.abstentions,
            "reasons": result.reasons,
        });
        let payload_sha256 = sha256_hex(&canonical_json(&engine_record));
        let mut body = json!({
            "schema": RT_RECEIPT_SCHEMA,
            "seq": seq,
            "prev_hash": prev_hash,
            "source": "council",
            "receipt_id": format!("council-{seq:04}-{}", sha256_hex(&proposal.title)[..12].to_string()),
            "timestamp_utc": timestamp_utc,
            "actor": "standing-council",
            "action": proposal.title,
            "verdict": verdict,
            "policy_version": COUNCIL_POLICY_VERSION,
            "reason_codes": result.reasons,
            "payload_sha256": payload_sha256,
            "engine_record": engine_record,
        });
        let hash = sha256_hex(&canonical_json(&body));
        body["hash"] = json!(hash);
        self.head_hash = hash;
        self.receipts.push(body.clone());
        body
    }

    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for r in &self.receipts {
            out.push_str(&canonical_json(r));
            out.push('\n');
        }
        out
    }

    pub fn manifest(&self) -> Value {
        json!({
            "schema": RT_RECEIPT_SCHEMA,
            "bundle_version": "1",
            "event_count": self.receipts.len(),
            "head_hash": self.head_hash,
            "sources": ["council"],
            "policy_version": COUNCIL_POLICY_VERSION,
        })
    }

    pub fn write_bundle(&self, dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("receipts.jsonl"), self.to_jsonl())?;
        let manifest_str = serde_json::to_string_pretty(&self.manifest()).unwrap_or_default();
        fs::write(dir.join("manifest.json"), format!("{manifest_str}\n"))?;
        Ok(())
    }

    pub fn verify_jsonl(text: &str) -> Result<(usize, String), String> {
        let mut expected_prev = RT_RECEIPT_GENESIS_HASH.to_string();
        let mut count = 0usize;
        for (idx, raw) in text.lines().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line_no = idx + 1;
            let mut val: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("line {line_no}: invalid JSON: {e}"))?;
            let obj = val
                .as_object_mut()
                .ok_or_else(|| format!("line {line_no}: receipt must be a JSON object"))?;
            if obj.get("schema").and_then(Value::as_str) != Some(RT_RECEIPT_SCHEMA) {
                return Err(format!("line {line_no}: unexpected schema"));
            }
            count += 1;
            if obj.get("seq").and_then(Value::as_u64) != Some(count as u64) {
                return Err(format!("line {line_no}: seq mismatch"));
            }
            if obj.get("prev_hash").and_then(Value::as_str) != Some(expected_prev.as_str()) {
                return Err(format!("line {line_no}: prev_hash mismatch"));
            }
            let recorded = obj
                .remove("hash")
                .and_then(|v| v.as_str().map(String::from))
                .ok_or_else(|| format!("line {line_no}: missing hash"))?;
            let computed = sha256_hex(&canonical_json(&val));
            if computed != recorded {
                return Err(format!("line {line_no}: hash mismatch"));
            }
            expected_prev = recorded;
        }
        if count == 0 {
            return Err("empty council receipt chain".to_string());
        }
        Ok((count, expected_prev))
    }
}
