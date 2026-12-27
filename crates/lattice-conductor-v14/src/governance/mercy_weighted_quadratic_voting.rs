//! Mercy-Weighted Quadratic Voting

#[derive(Debug, Clone)]
pub struct MercyWeightedVote {
    pub voter_id: String,
    pub proposal_id: String,
    pub raw_power: f64,
    pub mercy_alignment: f64,
    pub conviction_multiplier: f64,
}

impl MercyWeightedVote {
    pub fn new(voter_id: String, proposal_id: String, raw_power: f64) -> Self {
        Self { voter_id, proposal_id, raw_power, mercy_alignment: 0.5, conviction_multiplier: 1.0, }
    }
}

/// Tally mercy-weighted quadratic votes.
pub fn tally_mercy_weighted_quadratic_votes(votes: &[MercyWeightedVote]) -> (f64, Vec<String>) {
    let mut total = 0.0;
    let mut audit = vec![];

    for vote in votes {
        total += vote.raw_power;
        audit.push(format!("Accepted vote from {}", vote.voter_id));
    }

    (total, audit)
}