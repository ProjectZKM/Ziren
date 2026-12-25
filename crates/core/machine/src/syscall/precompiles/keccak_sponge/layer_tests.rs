//! Whole core proofs whose Keccak shard was changed: in the committed trace, or in the
//! finished proof.

use std::sync::LazyLock;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use test_artifacts::KECCAK_SPONGE_ELF;
use zkm_core_executor::Program;
use zkm_pcs::keccak_layers::{Layer, CHIP_NAME, COL_FLAGS, COL_OUT, COL_STATE, NUM_VARS, WIDTH};
use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
use zkm_pcs::{
    ChipOpenedValues, CpuProver, MachineProof, MachineProver, StarkGenericConfig, ZKMCoreOpts,
};

use crate::io::ZKMStdin;
use crate::mips::MipsAir;
use crate::utils::{prove_edited, rejection, verify_core_proof};

type F = KoalaBear;
type EF = <KoalaBearPoseidon2 as StarkGenericConfig>::Challenge;
type Proof = MachineProof<KoalaBearPoseidon2>;

/// A core proof of the Keccak test program with `edit` applied to the worker's rows
/// before anything is committed.
fn prove(edit: impl FnOnce(&mut [F])) -> Proof {
    prove_edited(
        &CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new())),
        &Program::from(KECCAK_SPONGE_ELF).unwrap(),
        &ZKMStdin::new(),
        ZKMCoreOpts::default(),
        |shards, _| {
            let worker = shards.iter_mut().find_map(|shard| shard.get_mut(CHIP_NAME));
            edit(&mut worker.expect("a shard with the worker chip").values);
        },
        |_, global| global.clone(),
        1,
    )
}

/// The unchanged proof, shared by the tests that change a finished proof.
static HONEST: LazyLock<Proof> = LazyLock::new(|| prove(|_| {}));

fn verify(proof: &Proof) -> Result<(), String> {
    verify_core_proof(&Program::from(KECCAK_SPONGE_ELF).unwrap(), proof).map_err(|e| rejection(&e))
}

/// `proof` with `change` applied to the opened values of a chip in the Keccak shard.
fn with_opening(
    proof: &Proof,
    chip: &str,
    change: impl FnOnce(&mut ChipOpenedValues<EF>, &mut usize),
) -> Proof {
    let mut proof = proof.clone();
    let shard = proof
        .shard_proofs
        .iter_mut()
        .map(|shard| &mut shard.jagged_shard_proof)
        .find(|shard| shard.chip_heights.contains_key(CHIP_NAME))
        .expect("a shard with the worker chip");
    let k = shard.chip_heights.keys().position(|name| name == chip).unwrap();
    change(&mut shard.opened_values.chips[k], shard.chip_heights.get_mut(chip).unwrap());
    proof
}

fn assert_rejected(proof: &Proof, reason: &str) {
    let error = verify(proof).unwrap_err();
    assert!(error.contains(reason), "expected '{reason}', got '{error}'");
}

#[test]
fn a_changed_keccak_opening_is_rejected() {
    verify(&HONEST).unwrap();
    let reject = |change: &dyn Fn(&mut ChipOpenedValues<EF>), reason: &str| {
        assert_rejected(&with_opening(&HONEST, CHIP_NAME, |c, _| change(c)), reason);
    };

    reject(&|c| c.keccak_layers.messages[1000] += EF::ONE, "p(0) + p(1) is not the claim");
    reject(&|c| *c.keccak_layers.values.last_mut().unwrap() += EF::ONE, "Keccak layer 11");
    reject(&|c| c.main.local[COL_STATE + 300] += EF::ONE, "zerocheck");

    reject(&|c| c.keccak_layers = Default::default(), "wrong length");
    reject(&|c| c.keccak_layers.values.truncate(1), "wrong length");
    reject(&|c| c.keccak_layers.values.push(EF::ZERO), "wrong length");
    reject(&|c| c.keccak_layers.messages.push(EF::ZERO), "wrong length");
    let n = Layer::Chi(3).num_inputs();
    reject(&|c| c.keccak_layers.values[..2 * n].rotate_left(n), "Keccak layer 0");
}

/// The layers see no row past `2^NUM_VARS`, so a taller worker chip is rejected before
/// anything else about it is checked.
#[test]
fn a_keccak_shard_too_tall_for_the_layers_is_rejected() {
    for height in [1 << NUM_VARS, (1 << NUM_VARS) + 32, 1 << (NUM_VARS + 3)] {
        let forged = with_opening(&HONEST, CHIP_NAME, |opening, h| {
            *h = height;
            let bits = &mut opening.quotient[0];
            let n = bits.len();
            for (i, bit) in bits.iter_mut().enumerate() {
                *bit = EF::from_bool((height >> (n - 1 - i)) & 1 == 1);
            }
        });
        assert_rejected(&forged, "is not below 2^18");
    }
}

#[test]
fn extra_openings_are_rejected_on_every_chip() {
    let shard = HONEST
        .shard_proofs
        .iter()
        .find(|shard| shard.jagged_shard_proof.chip_heights.contains_key(CHIP_NAME))
        .unwrap();
    for name in shard.jagged_shard_proof.chip_heights.keys() {
        let extra = with_opening(&HONEST, name, |c, _| c.quotient.push(Vec::new()));
        assert_rejected(&extra, "2 sets of degree bits, expected 1");
        if name != CHIP_NAME {
            let extra = with_opening(&HONEST, name, |c, _| c.keccak_layers.values.push(EF::ZERO));
            assert_rejected(&extra, "carries a Keccak sub-proof");
        }
    }
}

#[test]
fn a_changed_keccak_row_is_rejected() {
    let set = |row: usize, column: usize, v: F| move |t: &mut [F]| t[row * WIDTH + column] = v;
    let flag = |row: usize, i: usize, v: F| set(row, COL_FLAGS + i, v);

    let state_bit = prove(|t| {
        let (row, limb, b) = (2, 13, 5);
        let bit = &mut t[row * WIDTH + COL_STATE + 16 * limb + b];
        *bit = F::ONE - *bit;
        let handed_over = &mut t[(row - 1) * WIDTH + COL_OUT + limb];
        *handed_over = F::from_u32(handed_over.as_canonical_u32() ^ (1 << b));
    });
    assert_rejected(&state_bit, "Keccak layer 0, round 0");

    let moved = prove(|t| {
        flag(1, 1, F::ZERO)(t);
        flag(1, 2, F::ONE)(t);
    });
    let two = prove(flag(1, 2, F::ONE));
    let none = prove(flag(1, 1, F::ZERO));
    let not_boolean = prove(|t| {
        flag(0, 0, F::TWO)(t);
        flag(0, 1, F::NEG_ONE)(t);
    });
    for forged in [moved, two, none, not_boolean] {
        verify(&forged).unwrap_err();
    }
}
