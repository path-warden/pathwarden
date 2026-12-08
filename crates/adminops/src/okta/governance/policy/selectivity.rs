use pw_errs::{Error, Result};
use regex_automata::{
    dfa::{dense, Automaton, StartKind},
    Anchored, Input,
};
use std::collections::HashSet;

/// Patterns run against both names and immutable IDs. If every valid ID is
/// accepted, a nominally selective rule includes every target regardless of name.
pub(super) fn require_selective(pattern: &str, regex: &regex::Regex) -> Result<()> {
    if ["A", "0", "-", "_"].iter().any(|s| !regex.is_match(s)) {
        return Ok(());
    }
    let limit = Some(128 * 1024);
    let dfa = dense::Builder::new()
        .configure(
            dense::Config::new()
                .start_kind(StartKind::Anchored)
                .unicode_word_boundary(true)
                .dfa_size_limit(limit)
                .determinize_size_limit(limit),
        )
        .build(pattern)
        .map_err(|_| Error::bad_parameter("regex exceeds selectivity proof limits"))?;
    let start = dfa
        .start_state_forward(&Input::new(b"").anchored(Anchored::Yes))
        .map_err(|_| Error::bad_parameter("invalid anchored regex"))?;
    let mut seen = HashSet::from([start]);
    let mut pending = std::collections::VecDeque::from([(start, 0)]);
    while let Some((state, length)) = pending.pop_front() {
        if length == 128 {
            continue;
        }
        for &byte in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" {
            let next = dfa.next_state(state, byte);
            if !dfa.is_match_state(dfa.next_eoi_state(next)) {
                return Ok(());
            }
            if seen.insert(next) {
                pending.push_back((next, length + 1));
            }
        }
    }
    Err(Error::bad_parameter(
        "unfiltered regex: use the explicit all matcher or narrow the expression",
    ))
}
