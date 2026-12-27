//! Self-Evolution Proposal — governance evaluation (v14.8.2)

use crate::lipschitz_gate::Theta;

#[derive(Debug, Clone)]
pub struct SelfEvolutionProposal {
    pub id: String,
    pub title: String,
    pub description: String,
    pub proposed_by: String,
    pub mercy_alignment: f64,
    /// Optional parameter-like encoding. When present, the Lipschitz gate must run.
    pub theta: Option<Theta>,
}

impl SelfEvolutionProposal {
    pub fn new(id: String, title: String, description: String, proposed_by: String) -> Self {
        Self {
            id,
            title,
            description,
            proposed_by,
            mercy_alignment: 0.5,
            theta: None,
        }
    }

    /// Governance evaluation scores mercy alignment against the threshold.
    pub fn evaluate_governance(&self, threshold: f64) -> (bool, Vec<String>, f64) {
        let mut audit = vec![];

        let final_score = self.mercy_alignment * 10.0;
        let passes = final_score > threshold;

        audit.push(format!("Governance passes: {}", passes));
        (passes, audit, final_score)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aligned_proposal_passes_governance() {
        let mut proposal = SelfEvolutionProposal::new(
            "prop-1".into(),
            "Cosmic Loop Hardening".into(),
            "Strengthen shared flag".into(),
            "sherif".into(),
        );
        proposal.mercy_alignment = 0.95;

        let (passes, audit, score) = proposal.evaluate_governance(5.0);
        assert!(passes, "audit={:?} score={}", audit, score);
        assert!(score > 5.0);
    }
}
