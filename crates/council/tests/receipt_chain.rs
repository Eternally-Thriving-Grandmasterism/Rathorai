use council::{
    example_disable_loop, example_record_note, CouncilReceiptChain, CouncilSession,
};

#[test]
fn council_receipt_chain_is_deterministic_and_verifiable() {
    let p1 = example_record_note();
    let p2 = example_disable_loop();
    let r1 = CouncilSession::deliberate(p1.clone());
    let r2 = CouncilSession::deliberate(p2.clone());

    let mut c1 = CouncilReceiptChain::new();
    c1.push(&p1, &r1, "2026-12-26T00:00:00Z");
    c1.push(&p2, &r2, "2026-12-26T00:00:01Z");

    let mut c2 = CouncilReceiptChain::new();
    c2.push(&p1, &r1, "2026-12-26T00:00:00Z");
    c2.push(&p2, &r2, "2026-12-26T00:00:01Z");

    assert_eq!(c1.head_hash(), c2.head_hash());
    let jsonl = c1.to_jsonl();
    let (count, head) = CouncilReceiptChain::verify_jsonl(&jsonl).expect("valid chain");
    assert_eq!(count, 2);
    assert_eq!(head, c1.head_hash());

    let tampered = jsonl.replace("\"verdict\":\"FAIL\"", "\"verdict\":\"PASS\"");
    let err = CouncilReceiptChain::verify_jsonl(&tampered).unwrap_err();
    assert!(err.contains("line 2"), "expected line 2 tamper error, got: {err}");
}
