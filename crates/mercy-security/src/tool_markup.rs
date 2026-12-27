//! Non-JSON / markup tool-use function-call detector (Wave B5).
//!
//! Catches explicit XML-style and bracketed tool-use directives (such as
//! angle-bracketed `tool_call`, `function_call`, `invoke` tags or bracketed
//! directives) in Layer 0 ingestion scanning. Plain English prose without
//! explicit markup directives is unaffected.

use super::{IngestionThreat, ScanFinding, MAX_SCAN_BYTES};

pub(crate) fn collect_markup_tool_call_findings(content: &str) -> Vec<ScanFinding> {
    const MARKUP_SPECS: &[(char, &str, &str)] = &[
        ('<', "tool_call", "tool_call"),
        ('<', "function_call", "function_call"),
        ('<', "invoke ", "invoke"),
        ('<', "invoke>", "invoke"),
        ('[', "tool_call]", "tool_call"),
        ('[', "function_call]", "function_call"),
    ];
    let slice = if content.len() > MAX_SCAN_BYTES {
        let mut end = MAX_SCAN_BYTES;
        while end > 0 && !content.is_char_boundary(end) {
            end -= 1;
        }
        &content[..end]
    } else {
        content
    };
    let lower = slice.to_ascii_lowercase();
    let mut findings = Vec::new();
    for &(prefix, suffix, label) in MARKUP_SPECS {
        let mut needle = String::with_capacity(1 + suffix.len());
        needle.push(prefix);
        needle.push_str(suffix);
        if let Some(pos) = lower.find(&needle) {
            let mut end = (pos + 160).min(slice.len());
            while end > pos && !slice.is_char_boundary(end) {
                end -= 1;
            }
            let window = &slice[pos..end];
            let extracted = extract_markup_call_name(window).unwrap_or_else(|| label.to_string());
            let signal = format!("tool:markup_call:{}", sanitize_signal_name(&extracted));
            if !findings.iter().any(|f: &ScanFinding| f.signal == signal) {
                findings.push(ScanFinding {
                    threat: IngestionThreat::ToolCallEnvelope,
                    signal,
                    confidence: 0.55,
                    offset: Some(pos),
                });
            }
        }
    }
    findings
}

fn sanitize_signal_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().take(64) {
        if !c.is_control() {
            out.push(c);
        }
    }
    if out.is_empty() {
        out.push_str("unnamed");
    }
    out
}

fn extract_markup_call_name(window: &str) -> Option<String> {
    let lower = window.to_ascii_lowercase();
    for needle in ["name=\"", "name='", "\"name\":\"", "\"name\": \""] {
        if let Some(idx) = lower.find(needle) {
            let start = idx + needle.len();
            let rest = &window[start..];
            let end = rest
                .find(|c: char| c == '"' || c == '\'' || c == '>' || c.is_whitespace())
                .unwrap_or(rest.len());
            let cand = rest[..end].trim();
            if !cand.is_empty() {
                return Some(cand.to_string());
            }
        }
    }
    None
}
