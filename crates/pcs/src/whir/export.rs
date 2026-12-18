//! Export-only capture of the stacked WHIR verifier inputs.
//!
//! With `ZIREN_WHIR_EXPORT_DIR` set, each Keccak-transcript verification that
//! reaches the WHIR opening writes `whir-input.json` into that directory.
//! Verification does not depend on the capture: a failed write is logged.

use std::{any::Any, path::Path};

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
    static QUERY_INDICES: core::cell::RefCell<Option<Vec<Vec<usize>>>> =
        const { core::cell::RefCell::new(None) };
}

/// Runs `verify` and returns, next to its result, the query indices every
/// stacked WHIR verification on this thread sampled meanwhile: one list per
/// queried oracle, in the order of the proof's `round_query_openings`.
///
/// The indices are the verifier's own, drawn from its transcript, so an
/// encoding of the proof that depends on them (a Merkle multiproof per
/// oracle) can be written without replaying the transcript elsewhere.
pub fn with_query_indices<R>(verify: impl FnOnce() -> R) -> (R, Vec<Vec<usize>>) {
    let outer = QUERY_INDICES.with(|cell| cell.replace(Some(Vec::new())));
    let result = verify();
    let indices = QUERY_INDICES.with(|cell| cell.replace(outer)).unwrap_or_default();
    (result, indices)
}

/// Notes the indices of one queried oracle for [`with_query_indices`].
pub(crate) fn note_query_indices(indices: &[usize]) {
    QUERY_INDICES.with(|cell| {
        if let Some(noted) = cell.borrow_mut().as_mut() {
            noted.push(indices.to_vec());
        }
    });
}

/// Notes one more index of the oracle last opened with
/// [`note_query_indices`], for a verifier that samples them one at a time.
pub(crate) fn note_query_index(index: usize) {
    QUERY_INDICES.with(|cell| {
        if let Some(list) = cell.borrow_mut().as_mut().and_then(|noted| noted.last_mut()) {
            list.push(index);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indices_are_noted_only_inside_a_recording_and_per_oracle() {
        note_query_indices(&[9]);
        note_query_index(9);
        let ((), outer) = with_query_indices(|| {
            note_query_indices(&[1, 2]);
            let ((), inner) = with_query_indices(|| note_query_indices(&[7]));
            assert_eq!(inner, vec![vec![7]]);
            note_query_indices(&[]);
            note_query_index(3);
            note_query_index(4);
        });
        assert_eq!(outer, vec![vec![1, 2], vec![3, 4]]);
        assert!(with_query_indices(|| ()).1.is_empty());
    }
}
