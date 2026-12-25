//! The pure core: an action in, a verdict out.

use crate::Action;
use crate::effects::{Context, Effect, effects_of};
use crate::rules::{Rules, Verdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    /// Every effect that was objected to, strictest first.
    pub reasons: Vec<(Verdict, Effect)>,
}

pub fn decide(action: &Action, ctx: &Context, rules: &Rules) -> Decision {
    judge(&effects_of(action, ctx), rules)
}

/// Apply rules to effects already worked out. The strictest one wins.
pub fn judge(effects: &[Effect], rules: &Rules) -> Decision {
    let mut reasons: Vec<_> = effects
        .iter()
        .map(|e| (rules.verdict(e), e.clone()))
        .filter(|(v, _)| *v != Verdict::Silent)
        .collect();
    reasons.sort_by_key(|(v, _)| std::cmp::Reverse(*v));
    Decision { verdict: reasons.first().map_or(Verdict::Silent, |(v, _)| *v), reasons }
}
