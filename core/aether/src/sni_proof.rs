//! When a name has earned being saved.
//!
//! A handshake, or even a short burst of return traffic, is not enough: an edge
//! can accept the tunnel and then stop answering, and the tunnel dies a
//! keepalive later. This tracks the two facts that make a name worth keeping —
//! traffic came back through it, and the edge answered a keepalive after that —
//! so the save happens on evidence instead of on hope.
//!
//! Plain struct with no dependencies, so it can be compiled on its own and
//! tested without the rest of the engine.

/// Proof gathered for the one name currently carrying the tunnel.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct NameProof {
    in_use: bool,
    returned: bool,
    answered: bool,
}

impl NameProof {
    /// A new attempt started with a name.
    pub(crate) fn begin(&mut self) {
        self.in_use = true;
        self.returned = false;
        self.answered = false;
    }

    /// Bytes came back from the far side while this name carried the tunnel.
    pub(crate) fn returned(&mut self) {
        if self.in_use {
            self.returned = true;
        }
    }

    /// The edge answered a keepalive. Returns whether the name is now proven,
    /// because both facts are in.
    pub(crate) fn answered(&mut self) -> bool {
        if self.in_use {
            self.answered = true;
        }
        self.proven()
    }

    /// Both facts are in.
    pub(crate) fn proven(&self) -> bool {
        self.in_use && self.returned && self.answered
    }

    /// The keepalive went unanswered. Returns whether this name was still on
    /// trial, which is what makes the failure the name's fault and not the
    /// gateway's.
    pub(crate) fn stalled(&mut self) -> bool {
        let on_trial = self.in_use && !self.proven();
        self.in_use = false;
        on_trial
    }

    /// The attempt ended without ever being on trial (no tunnel came up).
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_proven_before_a_name_is_in_use() {
        let mut proof = NameProof::default();
        proof.returned();
        assert!(!proof.answered());
        assert!(!proof.proven());
        assert!(!proof.stalled());
    }

    #[test]
    fn an_answer_without_return_traffic_is_not_proof() {
        let mut proof = NameProof::default();
        proof.begin();
        assert!(!proof.answered());
        assert!(!proof.proven());
    }

    #[test]
    fn return_traffic_without_an_answer_is_not_proof() {
        let mut proof = NameProof::default();
        proof.begin();
        proof.returned();
        assert!(!proof.proven());
    }

    #[test]
    fn both_facts_in_either_order_prove_the_name() {
        let mut traffic_first = NameProof::default();
        traffic_first.begin();
        traffic_first.returned();
        assert!(traffic_first.answered());

        let mut answer_first = NameProof::default();
        answer_first.begin();
        answer_first.answered();
        assert!(!answer_first.proven());
        answer_first.returned();
        assert!(answer_first.proven());
    }

    #[test]
    fn a_name_that_never_answered_was_on_trial() {
        let mut proof = NameProof::default();
        proof.begin();
        proof.returned();
        assert!(proof.stalled());
        assert!(!proof.proven());
        // And once it stalled it is no longer on trial.
        assert!(!proof.stalled());
    }

    #[test]
    fn a_proven_name_is_not_on_trial_when_it_ends_later() {
        let mut proof = NameProof::default();
        proof.begin();
        proof.returned();
        assert!(proof.answered());
        assert!(!proof.stalled());
    }

    #[test]
    fn a_new_attempt_forgets_the_last_one() {
        let mut proof = NameProof::default();
        proof.begin();
        proof.returned();
        proof.answered();
        proof.begin();
        assert!(!proof.proven());
        proof.returned();
        assert!(proof.answered());
    }
}
