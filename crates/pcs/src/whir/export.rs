//! What a stacked WHIR verification hands out for an export of its proof.
//! Verification depends on none of it.
//!
//! - With `ZIREN_WHIR_EXPORT_DIR` set, each Keccak-transcript verification
//!   that reaches the WHIR opening writes `whir-input.json` into that
//!   directory. A failed write is logged.
//! - [`with_query_indices`] returns the query indices a verification sampled.

use std::{any::Any, cell::RefCell, path::Path};

use crate::shrink::{CompactChallenger, Keccak256Suite};

const EXPORT_DIR_ENV: &str = "ZIREN_WHIR_EXPORT_DIR";
const CAPTURE_FILE: &str = "whir-input.json";

fn hex(bytes: &[u8]) -> String {
    let body: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{body}")
}

/// Writes the capture for a verification run on `challenger`.
///
/// `inputs` runs only when the capture is enabled. Challengers other than the
/// Keccak transcript are skipped.
pub fn capture<Challenger: 'static>(
    challenger: &Challenger,
    inputs: impl FnOnce() -> serde_json::Value,
) {
    let Some(dir) = std::env::var_os(EXPORT_DIR_ENV) else {
        return;
    };
    let Some(keccak) = (challenger as &dyn Any).downcast_ref::<CompactChallenger<Keccak256Suite>>()
    else {
        return;
    };
    let state = keccak.export_state();
    let mut record = inputs();
    record["entry"] = serde_json::json!({
        "digest": hex(&state.digest),
        "buffered": hex(&state.buffered),
        "wordsLeft": state.words_left,
    });
    let dir = Path::new(&dir);
    let written =
        serde_json::to_vec_pretty(&record).map_err(std::io::Error::other).and_then(|bytes| {
            std::fs::create_dir_all(dir)?;
            std::fs::write(dir.join(CAPTURE_FILE), bytes)
        });
    if let Err(err) = written {
        tracing::warn!("WHIR export not written to {}: {err}", dir.display());
    }
}

thread_local! {
    static QUERY_INDICES: RefCell<Option<Vec<Vec<usize>>>> = const { RefCell::new(None) };
}

/// Puts back the recording that was running before this one, also when the
/// verification panics: a thread left recording would keep every index of
/// every later verification.
struct Recording(Option<Vec<Vec<usize>>>);

impl Recording {
    fn start() -> Self {
        Self(QUERY_INDICES.with(|cell| cell.replace(Some(Vec::new()))))
    }

    fn finish(mut self) -> Vec<Vec<usize>> {
        let noted = QUERY_INDICES.with(|cell| cell.replace(self.0.take()));
        core::mem::forget(self);
        noted.unwrap_or_default()
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        QUERY_INDICES.with(|cell| cell.replace(self.0.take()));
    }
}

/// Runs `verify` and returns, next to its result, the query indices the
/// stacked WHIR verifier sampled on this thread meanwhile: one list per query
/// round, in the order of the proof's `round_query_openings`. The commitments
/// of the first round are queried at the same indices and share its list.
///
/// The indices are the verifier's own, drawn from its transcript, so an
/// encoding of the proof that depends on them (a Merkle multiproof per
/// oracle) can be written without replaying the transcript elsewhere.
///
/// - A verification on another thread is not seen: the list is empty when
///   none ran on this one.
/// - The lists of several verifications follow one another with nothing
///   between them, so run one at a time to tell them apart.
/// - A verification that fails leaves the lists of the rounds it reached.
pub fn with_query_indices<R>(verify: impl FnOnce() -> R) -> (R, Vec<Vec<usize>>) {
    let recording = Recording::start();
    let result = verify();
    (result, recording.finish())
}

/// Notes the indices of one query round for [`with_query_indices`].
pub(crate) fn note_query_indices(indices: &[usize]) {
    QUERY_INDICES.with(|cell| {
        if let Some(noted) = cell.borrow_mut().as_mut() {
            noted.push(indices.to_vec());
        }
    });
}

#[cfg(test)]
mod tests {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use super::*;

    #[test]
    fn indices_are_noted_only_inside_a_recording_and_per_round() {
        note_query_indices(&[9]);
        let ((), outer) = with_query_indices(|| {
            note_query_indices(&[1, 2]);
            let ((), inner) = with_query_indices(|| note_query_indices(&[7]));
            assert_eq!(inner, vec![vec![7]]);
            note_query_indices(&[3, 4]);
        });
        assert_eq!(outer, vec![vec![1, 2], vec![3, 4]]);
        assert!(with_query_indices(|| ()).1.is_empty());
    }

    #[test]
    fn a_verification_that_panics_ends_its_recording() {
        let ((), outer) = with_query_indices(|| {
            note_query_indices(&[1]);
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                with_query_indices(|| {
                    note_query_indices(&[7]);
                    panic!("verification");
                })
            }));
            assert!(panicked.is_err());
            note_query_indices(&[2]);
        });
        assert_eq!(outer, vec![vec![1], vec![2]]);

        let _ = catch_unwind(|| with_query_indices(|| panic!("verification")));
        note_query_indices(&[9]);
        assert!(with_query_indices(|| ()).1.is_empty());
    }
}
