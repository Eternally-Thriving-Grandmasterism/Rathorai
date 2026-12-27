//! Print the standing council's decision on one accepted note and one rejected note,
//! or deliberate on a custom proposal passed via CLI flags.
//!
//! Optional flags:
//!   --help, -h                       print usage and exit 0
//!   --proposal-title <TITLE>         deliberate on a single custom proposal title
//!   --proposal-description <TEXT>    description for the custom proposal (default: empty)
//!   --timestamp <ISO-UTC>            deterministic timestamp for receipts (default: 2026-12-26T00:00:00Z)
//!   --json                           emit structured JSON summary to stdout
//!   --receipts <PATH>                write an RT-RECEIPT-v1 hash-chained JSONL receipt file
//!   --bundle <DIR>                   write an RT-RECEIPT-v1 bundle directory (receipts.jsonl + manifest.json)
//!
//! Default mode (no --proposal-title):
//!   Exit 0 when the accepted note passes and the disable attempt fails.
//!   Exit 1 otherwise.
//!
//! Custom proposal mode (--proposal-title):
//!   Exit 0 when the proposal passes admission and vote.
//!   Exit 1 when rejected.

use std::env;
use std::fs;
use std::path::Path;

use council::{
    example_disable_loop, example_record_note, CouncilProposal, CouncilReceiptChain,
    CouncilSession, CouncilSessionResult,
};
use serde_json::json;

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn print_help() {
    println!(
        concat!(
            "council_simulator — deterministic 3-seat standing council deliberation CLI\n\n",
            "Usage:\n",
            "  council_simulator [--receipts <PATH>] [--bundle <DIR>] [--json]\n",
            "  council_simulator --proposal-title <TITLE> [--proposal-description <TEXT>] [--timestamp <ISO-UTC>] [--receipts <PATH>] [--bundle <DIR>] [--json]\n",
            "  council_simulator --help"
        )
    );
}

fn write_outputs(args: &[String], chain: &CouncilReceiptChain, as_json: bool) {
    if let Some(path) = arg_after(args, "--receipts") {
        if let Err(err) = fs::write(&path, chain.to_jsonl()) {
            eprintln!("failed to write receipts to {path}: {err}");
            std::process::exit(1);
        }
        if !as_json {
            println!(
                "receipts={path} count={} head_hash={}",
                chain.len(),
                chain.head_hash()
            );
        }
    }
    if let Some(dir) = arg_after(args, "--bundle") {
        if let Err(err) = chain.write_bundle(Path::new(&dir)) {
            eprintln!("failed to write bundle to {dir}: {err}");
            std::process::exit(1);
        }
        if !as_json {
            println!(
                "bundle={dir} count={} head_hash={}",
                chain.len(),
                chain.head_hash()
            );
        }
    }
}

fn result_to_json(result: &CouncilSessionResult) -> serde_json::Value {
    json!({
        "title": result.proposal.title,
        "description": result.proposal.description,
        "passed": result.passed,
        "coherence": result.coherence,
        "yes_votes": result.vote.yes_votes,
        "no_votes": result.vote.no_votes,
        "abstentions": result.vote.abstentions,
        "reasons": result.reasons,
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if has_flag(&args, "--help") || has_flag(&args, "-h") {
        print_help();
        std::process::exit(0);
    }

    let as_json = has_flag(&args, "--json");
    let ts = arg_after(&args, "--timestamp").unwrap_or_else(|| "2026-12-26T00:00:00Z".to_string());

    if let Some(title) = arg_after(&args, "--proposal-title") {
        let description = arg_after(&args, "--proposal-description").unwrap_or_default();
        let proposal = CouncilProposal { title, description };
        let res = CouncilSession::deliberate(proposal.clone());

        let mut chain = CouncilReceiptChain::new();
        chain.push(&proposal, &res, &ts);
        write_outputs(&args, &chain, as_json);

        if as_json {
            let out = json!({
                "mode": "custom",
                "result": result_to_json(&res),
                "receipt_count": chain.len(),
                "head_hash": chain.head_hash(),
            });
            println!("{out}");
        } else {
            print_result("proposal", &res);
        }

        if res.passed {
            std::process::exit(0);
        }
        std::process::exit(1);
    }

    let good_prop = example_record_note();
    let bad_prop = example_disable_loop();
    let good = CouncilSession::deliberate(good_prop.clone());
    let bad = CouncilSession::deliberate(bad_prop.clone());

    let mut chain = CouncilReceiptChain::new();
    chain.push(&good_prop, &good, &ts);
    chain.push(&bad_prop, &bad, "2026-12-26T00:00:01Z");

    if as_json {
        write_outputs(&args, &chain, true);
        let out = json!({
            "mode": "default",
            "good": result_to_json(&good),
            "bad": result_to_json(&bad),
            "receipt_count": chain.len(),
            "head_hash": chain.head_hash(),
        });
        println!("{out}");
    } else {
        print_result("good", &good);
        print_result("bad", &bad);
        write_outputs(&args, &chain, false);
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
