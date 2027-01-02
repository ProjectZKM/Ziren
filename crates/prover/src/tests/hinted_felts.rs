use super::*;
use crate::shapes::{ZKMCompressProgramShape, ZKMProofShape};

/// Every hinted felt that a recursion program reads is read as a single felt
/// by some instruction, which holds it to the base field
/// ([`RecursionProgram::hinted_felts_read_as_blocks_only`]).
///
/// One program of each kind and arity, both shrinks and the wrap, built from
/// shapes alone: the kinds share their verifiers, so a hinted felt that only
/// extension arithmetic reads shows in one of them. The normalize programs
/// are those of the largest core shard and of a Keccak shard.
#[test]
#[serial]
fn every_hinted_felt_of_the_recursion_programs_is_read_as_a_felt() {
    // The instructions of the vk membership check, without the vk map, which
    // is stale while the keys wait for their regeneration.
    let mut prover = ZKMProver::<DefaultProverComponents>::uninitialized_with(Some(false));
    prover.vk_verification = true;
    let config = prover.compress_shape_config.as_ref().expect("the recursion shape config");
    let shapes: Vec<ZKMProofShape> =
        ZKMProofShape::generate_all(config, REDUCE_BATCH_SIZE, prover.core_prover.machine())
            .collect();

    let first = |kind: &dyn Fn(&ZKMProofShape) -> bool| {
        shapes.iter().find(|shape| kind(shape)).expect("a shape of every kind").clone()
    };
    let mut picked = vec![
        first(&|s| matches!(s, ZKMProofShape::CompressRoot(_))),
        first(&|s| matches!(s, ZKMProofShape::Shrink(_))),
    ];
    for arity in 1..=REDUCE_BATCH_SIZE {
        picked.push(first(&|s| matches!(s, ZKMProofShape::Compress(v) if v.len() == arity)));
        picked.push(first(&|s| matches!(s, ZKMProofShape::Deferred(v) if v.len() == arity)));
    }
    let rounds = |s: &ZKMProofShape| match s {
        ZKMProofShape::GlobalRound(shape) => Some(shape.rounds),
        _ => None,
    };
    picked.extend(shapes.iter().filter(|s| rounds(s).is_some()).max_by_key(|s| rounds(s)).cloned());
    let chips = |s: &ZKMProofShape, name: &str| match s {
        ZKMProofShape::Normalize(shape) if shape.inner.iter().any(|(n, _)| n.contains(name)) => {
            Some(shape.inner.len())
        }
        _ => None,
    };
    for name in ["AddSub", "Keccak"] {
        let shape = shapes.iter().filter(|s| chips(s, name).is_some());
        picked.push(shape.max_by_key(|s| chips(s, name)).expect("a core shard").clone());
    }

    let check = |what: &str, program: &RecursionProgram<KoalaBear>| {
        assert!(!program.hinted_felts.is_empty(), "{what}: the program hints no felt");
        let blocks_only = program.hinted_felts_read_as_blocks_only();
        assert!(
            blocks_only.is_empty(),
            "{what}: {} of {} hinted felts are read only as blocks, which leaves their upper \
             coordinates to the prover: {:?}",
            blocks_only.len(),
            program.hinted_felts.len(),
            &blocks_only[..blocks_only.len().min(8)],
        );
    };
    for shape in picked {
        let what = format!("{shape:?}");
        check(
            &what,
            &prover.program_from_shape(ZKMCompressProgramShape::from_proof_shape(
                shape,
                VK_MERKLE_TREE_HEIGHT,
            )),
        );
    }
    check("compact shrink", &prover.dummy_compact_shrink_program().unwrap());
    check("wrap", &prover.wrap_program(&prover.dummy_wrap_input()));
}
