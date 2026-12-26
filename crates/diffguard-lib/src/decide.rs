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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mode;
    use crate::effects::Kind;

    fn effect(kind: Kind) -> Effect {
        Effect { kind, detail: "x".into() }
    }

    fn judged(kinds: &[Kind], mode: Mode) -> Decision {
        let effects: Vec<Effect> = kinds.iter().copied().map(effect).collect();
        judge(&effects, &Rules::from_mode(mode))
    }

    #[test]
    fn nothing_to_object_to_is_silent_with_nothing_to_say() {
        let d = judged(&[], Mode::Strict);
        assert_eq!(d.verdict, Verdict::Silent);
        assert!(d.reasons.is_empty());
    }

    #[test]
    fn the_strictest_effect_decides() {
        // In balanced: UnseenCode is silent, ReadSecret asks, DeleteCritical blocks.
        let d = judged(&[Kind::UnseenCode, Kind::DeleteCritical, Kind::ReadSecret], Mode::Balanced);
        assert_eq!(d.verdict, Verdict::Block);
    }

    #[test]
    fn effects_nobody_objects_to_are_not_given_as_reasons() {
        // UnseenCode is silent in balanced, so it is not a reason for anything.
        let d = judged(&[Kind::UnseenCode, Kind::ReadSecret], Mode::Balanced);
        assert_eq!(d.verdict, Verdict::Ask);
        assert_eq!(d.reasons.len(), 1, "{:?}", d.reasons);
        assert_eq!(d.reasons[0].1.kind, Kind::ReadSecret);
    }

    #[test]
    fn reasons_are_given_strictest_first() {
        let d = judged(&[Kind::ReadSecret, Kind::DeleteCritical], Mode::Balanced);
        let verdicts: Vec<Verdict> = d.reasons.iter().map(|(v, _)| *v).collect();
        assert_eq!(verdicts, vec![Verdict::Block, Verdict::Ask]);
    }

    #[test]
    fn a_mode_only_ever_tightens() {
        // Every effect, in every mode, is at least as strict as in the one
        // below. `Mode::ALL` is ordered quiet, balanced, strict.
        for kind in ALL_KINDS {
            let v: Vec<Verdict> = Mode::ALL.iter().map(|m| m.verdict(kind)).collect();
            assert!(v[0] <= v[1] && v[1] <= v[2], "{kind:?} relaxes: {v:?}");
        }
    }

    /// Every variant. This list does not enforce itself: what does is the
    /// exhaustive match in `Kind::describe`, which stops compiling when a
    /// variant is added. Extend this at the same time.
    const ALL_KINDS: [Kind; 26] = [
        Kind::DeleteCritical,
        Kind::DeleteOutside,
        Kind::DeleteProject,
        Kind::DeleteUnclear,
        Kind::InfraDestroy,
        Kind::DatabaseDestroy,
        Kind::PermissionsCritical,
        Kind::WriteCritical,
        Kind::ForcePush,
        Kind::GitDiscard,
        Kind::ReadSecret,
        Kind::Exfiltrate,
        Kind::SecretOutside,
        Kind::RemoteCode,
        Kind::RemoteRoot,
        Kind::GuardTamper,
        Kind::Persists,
        Kind::GrantsAccess,
        Kind::Publish,
        Kind::Privileged,
        Kind::WriteOutside,
        Kind::OpensPort,
        Kind::ExposesPort,
        Kind::PublicAccess,
        Kind::Opaque,
        Kind::UnseenCode,
    ];
}
