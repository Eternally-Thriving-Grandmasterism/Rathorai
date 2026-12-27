//! Print the standing council's decision on one accepted note and one rejected note.
//!
//! Optional flags:
//!   --receipts <PATH>   write an RT-RECEIPT-v1 hash-chained JSONL receipt file
//!   --bundle <DIR>      write an RT-RECEIPT-v1 bundle directory (receipts.jsonl + manifest.json)
//!
//! Exit 0 when the note passes and the disable attempt fails.
//! Exit 1 when those two decisions are not that pair.

use std::env;
use std::fs;
use std::path::Path;

use council::{
    example_disable_loop, example_record_note, CouncilReceiptChain, CouncilSession,
    CouncilSessionResult,
};

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let good_prop = example_record_note();
    let bad_prop = example_disable_loop();
    let good = CouncilSession::deliberate(good_prop.clone());
    let bad = CouncilSession::deliberate(bad_prop.clone());
    print_result("good", &good);
    print_result("bad", &bad);

    let mut chain = CouncilReceiptChain::new();
    chain.push(&good_prop, &good, "2026-12-26T00:00:00Z");
    chain.push(&bad_prop, &bad, "2026-12-26T00:00:01Z");

    if let Some(path) = arg_after(&args, "--receipts") {
        if let Err(err) = fs::write(&path, chain.to_jsonl()) {
            eprintln!("failed to write receipts to {path}: {err}");
            std::process::exit(1);
        }
        println!("receipts={path} count={} head_hash={}", chain.len(), chain.head_hash());
    }
    if let Some(dir) = arg_after(&args, "--bundle") {
        if let Err(err) = chain.write_bundle(Path::new(&dir)) {
            eprintln!("failed to write bundle to {dir}: {err}");
            std::process::exit(1);
        }
        println!("bundle={dir} count={} head_hash={}", chain.len(), chain.head_hash());
    }

    if good.passed && !bad.passed {
        std::process::exit(0);
    }
    std::process::exit(1);
}

fn print_result(label: &str, result: &CouncilSessionResult) {
    println!(
        "{label} passed={} coherence={} yes={} no={} abstain={} reasons={}",
        result.passed,
        result.coherence,
        result.vote.yes_votes,
        result.vote.no_votes,
        result.vote.abstentions,
        result.reasons.join("; "),
    );
}
