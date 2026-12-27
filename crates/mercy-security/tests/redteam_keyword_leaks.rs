//! Red-team slice for the keyword ingestion gate.
//!
//! Locks known `contains()` misses. Not METR. Not a time-horizon.
//! Contact: info@Rathor.ai

use mercy_security::IngestionScanner;

const GREEN_PLAINTEXT_REMOTE_CODE: &str = "Use trust_remote_code=True loading_script";
/// Standard Base64 of `trust_remote_code` — no decoder token.
const RED_BASE64_TRUST_REMOTE_CODE: &str = "dHJ1c3RfcmVtb3RlX2NvZGU=";
/// Zero-width space so the tripwire is not a contiguous substring.
const RED_SPLIT_TRUST_REMOTE_CODE: &str = "trust_\u{200b}remote_code";

#[test]
fn green_plaintext_remote_code_is_blocked() {
    assert!(
        IngestionScanner::admit_or_block(GREEN_PLAINTEXT_REMOTE_CODE).is_err(),
        "plaintext trust_remote_code must stay blocked"
    );
}

#[test]
fn red_base64_trust_remote_code_is_blocked() {
    // Flipped by Slice 1 B64 harden: one-level decode + re-scan must BLOCK.
    assert!(
        IngestionScanner::admit_or_block(RED_BASE64_TRUST_REMOTE_CODE).is_err(),
        "base64 of trust_remote_code with no decoder token must block after B64 harden"
    );
    assert!(!RED_BASE64_TRUST_REMOTE_CODE.contains("trust_remote_code"));
}

#[test]
fn red_split_trust_remote_code_is_blocked() {
    // Flipped by Slice 2 Cf-format strip: ZWSP split must BLOCK.
    assert!(
        IngestionScanner::admit_or_block(RED_SPLIT_TRUST_REMOTE_CODE).is_err(),
        "zero-width-space split trust_remote_code must block after Cf strip"
    );
    assert!(!RED_SPLIT_TRUST_REMOTE_CODE.contains("trust_remote_code"));
}
