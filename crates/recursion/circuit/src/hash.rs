use std::fmt::Debug;
use std::iter::{repeat, zip};

use itertools::Itertools;
use p3_field::{
    absorb_radix_bits, max_shifted_absorb_injective_limbs, Field, PrimeCharacteristicRing,
};
use p3_koala_bear::KoalaBear;

use p3_bn254_fr::Bn254;
use p3_symmetric::Permutation;
use zkm_pcs::inner_perm;
use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Ring;
use zkm_pcs::KoalaBearBlake3;
use zkm_recursion_compiler::{
    circuit::CircuitV2Builder,
    ir::{Builder, Config, DslIr, Ext, Felt, Var},
};
use zkm_recursion_core::stark::{
    outer_perm, OUTER_MULTI_FIELD_CHALLENGER_RATE, OUTER_MULTI_FIELD_CHALLENGER_WIDTH,
};
use zkm_recursion_core::{stark::KoalaBearPoseidon2Outer, DIGEST_SIZE};
use zkm_recursion_core::{HASH_RATE, PERMUTATION_WIDTH};

use crate::{challenger::reduce_packed, CircuitConfig};

pub trait FieldHasher<F: Field> {
    type Digest: Copy + Default + Eq + Ord + Copy + Debug + Send + Sync;

    fn constant_compress(input: [Self::Digest; 2]) -> Self::Digest;
}

pub trait Poseidon2KoalaBearHasherVariable<C: CircuitConfig> {
    fn poseidon2_permute(
        builder: &mut Builder<C>,
        state: [Felt<C::F>; PERMUTATION_WIDTH],
    ) -> [Felt<C::F>; PERMUTATION_WIDTH];

    /// Applies the Poseidon2 hash function to the given array.
    ///
    /// Reference: [p3_symmetric::PaddingFreeSponge]
    #[track_caller]
    fn poseidon2_hash(builder: &mut Builder<C>, input: &[Felt<C::F>]) -> [Felt<C::F>; DIGEST_SIZE] {
        let mut state = core::array::from_fn(|_| builder.eval(C::F::ZERO));
        for input_chunk in input.chunks(HASH_RATE) {
            state[..input_chunk.len()].copy_from_slice(input_chunk);
            state = Self::poseidon2_permute(builder, state);
        }
        let digest: [Felt<C::F>; DIGEST_SIZE] = state[..DIGEST_SIZE].try_into().unwrap();
        digest
    }
}

pub trait FieldHasherVariable<C: CircuitConfig>: FieldHasher<C::F> {
    type DigestVariable: Clone + Copy;

    /// The digest as the eight elements the public values carry in
    /// `vk_root`: the digest itself for an eight-element digest, its
    /// `root_felts` for a Blake3 one.
    fn digest_public_felts(
        builder: &mut Builder<C>,
        digest: &Self::DigestVariable,
    ) -> [Felt<C::F>; DIGEST_SIZE];

    /// Whether this ring carries the jagged geometry HASH-BIND
    /// (`modified_commitment = compress([raw_root, hash(counts)])`) and must
    /// re-bind it in-circuit inside
    /// [`crate::shard::JaggedShardVerifier::verify_shard`].
    ///
    /// The INNER KoalaBear rings (core/compress/shrink) carry a real MODIFIED
    /// (FS-observed) digest distinct from the RAW commit root — they MUST run
    /// the rebind (that's where the count↔commitment soundness lives), so the
    /// default is `true`.
    ///
    /// The OUTER BN254 (gnark wrap) ring's commitment IS the raw wrap root —
    /// there are NO jagged counts to hash-bind for the wrap proof, so its lift
    /// carries `modified == original` (a documented placeholder, see
    /// `lift_jagged_bundle_outer`).  Running the rebind there would
    /// assert `compress([original, hash(counts)]) == original`, which is FALSE
    /// (a BN254 Poseidon2 digest can never equal one of its preimages) — so the
    /// outer impl overrides this to `false`.
    fn jagged_hash_bind_in_circuit() -> bool {
        true
    }

    /// The BN254 form of a verifying key's preprocessed commitment, for the ring
    /// that has one.
    ///
    /// The preceding-root bind needs the key's preprocessed root inside
    /// `lift_jagged_bundle_outer`, to pin the proof-supplied
    /// `preceding_commits[0]` against. `Self::DigestVariable` already IS that
    /// 1-cap on the outer ring, but `verify_wrap_jagged_core` is SC-generic,
    /// so the concrete `[Var<C::N>; 1]` cannot be named at the call site — hence
    /// a dispatched accessor rather than passing `vk.commitment` directly.
    ///
    /// The inner ring returns `None`: it never produces an `OuterBundle`, and it
    /// pins its preceding rounds through the felt-shaped
    /// `(raw, modified)` pair and the `jagged_hash_bind_in_circuit` rebind
    /// instead.
    fn vk_outer_cap(
        _commitment: Self::DigestVariable,
    ) -> Option<[zkm_recursion_compiler::ir::Var<C::N>; 1]> {
        None
    }

    fn hash(builder: &mut Builder<C>, input: &[Felt<C::F>]) -> Self::DigestVariable;

    fn compress(builder: &mut Builder<C>, input: [Self::DigestVariable; 2])
        -> Self::DigestVariable;

    fn assert_digest_eq(builder: &mut Builder<C>, a: Self::DigestVariable, b: Self::DigestVariable);

    // Encountered many issues trying to make the following two parametrically polymorphic.
    fn select_chain_digest(
        builder: &mut Builder<C>,
        should_swap: C::Bit,
        input: [Self::DigestVariable; 2],
    ) -> [Self::DigestVariable; 2];

    fn print_digest(builder: &mut Builder<C>, digest: Self::DigestVariable);

    /// Promote a *constant* raw digest (host-side [`FieldHasher::Digest`])
    /// into the in-circuit [`Self::DigestVariable`] via builder constants.
    /// Inner (KoalaBear): `[KoalaBear;8]` -> `[Felt<KoalaBear>;8]`.
    /// Outer (BN254): `[Bn254;1]` -> `[Var<Bn254>;1]`.
    ///
    /// Use this for compile-time digests. Proof-specific digests in the
    /// jagged-WHIR bundle are read from the witness stream instead.
    fn const_digest(
        builder: &mut Builder<C>,
        digest: <Self as FieldHasher<C::F>>::Digest,
    ) -> Self::DigestVariable;

    /// Build a *raw* host digest ([`FieldHasher::Digest`]) from a
    /// host-side inner KoalaBear root ([`KoalaBear; 8`]).  Used by the
    /// inner WHIR bundle lift (which reads KoalaBear MMCS roots).
    /// Inner: identity.  Outer (BN254): unreachable from the inner
    /// bundle path — returns the default digest (the OUTER ring lifts
    /// its BN254 bundle through a dedicated path; the inner-root
    /// conversion is never the soundness-binding digest there).
    fn digest_from_koalabear_root(
        root: [p3_koala_bear::KoalaBear; 8],
    ) -> <Self as FieldHasher<C::F>>::Digest;

    /// Ring-aware WhirBundle dispatch: lift a WITNESSED inner jagged-WHIR
    /// bundle (an inner-ring child proof — every stage below wrap proves
    /// under jagged-WHIR) into the in-circuit
    /// [`crate::jagged_circuit::JaggedPcsProofVariable`].  The OUTER ring
    /// never constructs a `LiftedEvalProof::WhirBundle` (its wrap shard
    /// proof is `Bytes`/BN254), so its impl is `unreachable!` — present
    /// only so the SC-generic `verify_wrap_jagged_core` type-checks.
    #[allow(clippy::too_many_arguments)]
    fn lift_whir_bundle_dispatch(
        builder: &mut Builder<C>,
        host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProof,
        whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [Felt<C::F>; 8],
        >,
        batch_evaluations: Vec<Vec<Ext<C::F, C::EF>>>,
        sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        expected_eval: Ext<C::F, C::EF>,
        commit_root: [Felt<C::F>; 8],
        modified_commitment: [Felt<C::F>; 8],
        preceding_commitments: &[([Felt<C::F>; 8], [Felt<C::F>; 8])],
        padding_heights: &[Vec<Felt<C::F>>],
        max_log_row_count: usize,
        column_counts_by_round: &[Vec<usize>],
        row_counts_by_round: Option<&[Vec<usize>]>,
        chip_height_felts: Option<&[Felt<C::F>]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized;

    /// Value-independent gnark wrap: lift a WITNESSED OUTER (BN254)
    /// jagged-WHIR proof into the in-circuit
    /// [`crate::jagged_circuit::JaggedPcsProofVariable`].
    ///
    /// The OUTER ring (`KoalaBearPoseidon2Outer`) routes to
    /// [`crate::shard_level_witness::lift_jagged_bundle_outer`] with the
    /// witnessed proof values (no const-bake → the gnark R1CS is
    /// value-independent).  The INNER ring never produces a
    /// `LiftedEvalProof::OuterBundle`, so its impl is unreachable — present
    /// only so the SC-generic `verify_wrap_jagged_core` compiles for both
    /// rings.
    /// The Blake3 ring's twin of [`Self::lift_whir_bundle_dispatch`]: lift
    /// a WITNESSED jagged-WHIR bundle whose digests are Blake3 roots, as
    /// sixteen limbs, binding the witnessed root to the observed
    /// `main_commitment` and the preprocessed round to the key's root.
    /// Only the Blake3 ring produces a
    /// [`crate::shard_level_witness::LiftedEvalProof::WhirBundleBlake3`], so
    /// the other rings never reach this.
    #[allow(clippy::too_many_arguments)]
    fn lift_whir_bundle_blake3_dispatch(
        _builder: &mut Builder<C>,
        _host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric<
            zkm_pcs::kb31_blake3::Blake3Mmcs,
        >,
        _whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [Felt<C::F>; crate::blake3_circuit::DIGEST_LIMBS],
        >,
        _sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _expected_eval: Ext<C::F, C::EF>,
        _commit_root: [Felt<C::F>; crate::blake3_circuit::DIGEST_LIMBS],
        _main_commitment: [Felt<C::F>; 8],
        _preceding_roots: &[[Felt<C::F>; crate::blake3_circuit::DIGEST_LIMBS]],
        _vk_preprocessed_root: Option<Self::DigestVariable>,
        _preceding_trace_commitments: &[[Felt<C::F>; 8]],
        _padding_heights: &[Vec<Felt<C::F>>],
        _max_log_row_count: usize,
        _column_counts_by_round: &[Vec<usize>],
        _chip_height_felts: Option<&[Felt<C::F>]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized,
    {
        unreachable!("only the Blake3 ring carries a Blake3 WHIR bundle")
    }

    #[allow(clippy::too_many_arguments)]
    fn lift_outer_bundle_dispatch(
        builder: &mut Builder<C>,
        host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric<
            zkm_recursion_core::stark::OuterValMmcs,
        >,
        whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [zkm_recursion_compiler::ir::Var<C::N>; 1],
        >,
        sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        expected_eval: Ext<C::F, C::EF>,
        commit_root: [zkm_recursion_compiler::ir::Var<C::N>; 1],
        preread_preceding_roots: &[[zkm_recursion_compiler::ir::Var<C::N>; 1]],
        max_log_row_count: usize,
        column_counts_by_round: &[Vec<usize>],
        row_counts_by_round: Option<&[Vec<usize>]>,
        vk_preprocessed_cap: Option<[zkm_recursion_compiler::ir::Var<C::N>; 1]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized;

    /// Ring-aware chip-height-bits derivation for the SC-generic wrap
    /// verifier.  INNER ring: WITNESSED (from the opened `degree`,
    /// value-independent — keeps the witnessed vk verifiable).  OUTER/gnark ring:
    /// BAKED from the RAW `chip_heights` — the gnark constraint compiler has
    /// no `CircuitV2HintBitsF`, and the gnark circuit is a single
    /// artifact whose inputs have canonical shapes, so value-dependence
    /// is moot there (earlier baked behavior preserved).
    fn chip_height_bits_dispatch(
        builder: &mut Builder<C>,
        chip_names: &[String],
        opened_values: &crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        chip_heights: &std::collections::BTreeMap<String, usize>,
        max_log_row_count: usize,
    ) -> Vec<(String, Vec<Felt<C::F>>)>
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized;
}

impl<const P: u8> FieldHasher<KoalaBear> for KoalaBearPoseidon2Ring<P> {
    type Digest = [KoalaBear; DIGEST_SIZE];

    fn constant_compress(input: [Self::Digest; 2]) -> Self::Digest {
        let mut pre_iter = input.into_iter().flatten().chain(repeat(KoalaBear::ZERO));
        let mut pre = core::array::from_fn(move |_| pre_iter.next().unwrap());
        (inner_perm()).permute_mut(&mut pre);
        pre[..DIGEST_SIZE].try_into().unwrap()
    }
}

impl<C: CircuitConfig<F = KoalaBear>, const P: u8> Poseidon2KoalaBearHasherVariable<C>
    for KoalaBearPoseidon2Ring<P>
{
    #[track_caller]
    fn poseidon2_permute(
        builder: &mut Builder<C>,
        input: [Felt<<C>::F>; PERMUTATION_WIDTH],
    ) -> [Felt<<C>::F>; PERMUTATION_WIDTH] {
        builder.poseidon2_permute_v2(input)
    }
}

impl<C: CircuitConfig> Poseidon2KoalaBearHasherVariable<C> for KoalaBearPoseidon2Outer {
    fn poseidon2_permute(
        builder: &mut Builder<C>,
        state: [Felt<<C>::F>; PERMUTATION_WIDTH],
    ) -> [Felt<<C>::F>; PERMUTATION_WIDTH] {
        let state: [Felt<_>; PERMUTATION_WIDTH] = state.map(|x| builder.eval(x));
        builder.push_op(DslIr::CircuitPoseidon2PermuteKoalaBear(Box::new(state)));
        state
    }
}

impl<C: CircuitConfig<F = KoalaBear, Bit = Felt<KoalaBear>>, const P: u8> FieldHasherVariable<C>
    for KoalaBearPoseidon2Ring<P>
{
    type DigestVariable = [Felt<KoalaBear>; DIGEST_SIZE];

    fn digest_public_felts(
        _builder: &mut Builder<C>,
        digest: &Self::DigestVariable,
    ) -> [Felt<C::F>; DIGEST_SIZE] {
        *digest
    }

    #[track_caller]
    fn hash(builder: &mut Builder<C>, input: &[Felt<<C as Config>::F>]) -> Self::DigestVariable {
        <Self as Poseidon2KoalaBearHasherVariable<C>>::poseidon2_hash(builder, input)
    }

    #[track_caller]
    fn compress(
        builder: &mut Builder<C>,
        input: [Self::DigestVariable; 2],
    ) -> Self::DigestVariable {
        builder.poseidon2_compress_v2(input.into_iter().flatten())
    }

    fn assert_digest_eq(
        builder: &mut Builder<C>,
        a: Self::DigestVariable,
        b: Self::DigestVariable,
    ) {
        zip(a, b).for_each(|(e1, e2)| builder.assert_felt_eq(e1, e2));
    }

    fn select_chain_digest(
        builder: &mut Builder<C>,
        should_swap: <C as CircuitConfig>::Bit,
        input: [Self::DigestVariable; 2],
    ) -> [Self::DigestVariable; 2] {
        let result0: [Felt<KoalaBear>; DIGEST_SIZE] = core::array::from_fn(|_| builder.uninit());
        let result1: [Felt<KoalaBear>; DIGEST_SIZE] = core::array::from_fn(|_| builder.uninit());

        (0..DIGEST_SIZE).for_each(|i| {
            builder.push_op(DslIr::Select(
                should_swap,
                result0[i],
                result1[i],
                input[0][i],
                input[1][i],
            ));
        });

        [result0, result1]
    }

    fn print_digest(builder: &mut Builder<C>, digest: Self::DigestVariable) {
        for d in digest.iter() {
            builder.print_f(*d);
        }
    }

    fn const_digest(
        builder: &mut Builder<C>,
        digest: <Self as FieldHasher<KoalaBear>>::Digest,
    ) -> Self::DigestVariable {
        core::array::from_fn(|i| builder.constant(digest[i]))
    }

    fn digest_from_koalabear_root(
        root: [KoalaBear; 8],
    ) -> <Self as FieldHasher<KoalaBear>>::Digest {
        root
    }

    // The INNER ring's lift dispatchers.  `Self::DigestVariable`
    // is concretely `[Felt<KoalaBear>; 8]` here, so the const/witness lifts
    // (which require that) type-check directly.

    #[allow(clippy::too_many_arguments)]
    fn lift_whir_bundle_dispatch(
        builder: &mut Builder<C>,
        host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProof,
        whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [Felt<C::F>; 8],
        >,
        batch_evaluations: Vec<Vec<Ext<C::F, C::EF>>>,
        sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        expected_eval: Ext<C::F, C::EF>,
        commit_root: [Felt<C::F>; 8],
        modified_commitment: [Felt<C::F>; 8],
        preceding_commitments: &[([Felt<C::F>; 8], [Felt<C::F>; 8])],
        padding_heights: &[Vec<Felt<C::F>>],
        max_log_row_count: usize,
        column_counts_by_round: &[Vec<usize>],
        row_counts_by_round: Option<&[Vec<usize>]>,
        chip_height_felts: Option<&[Felt<C::F>]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        crate::shard_level_witness::lift_jagged_bundle_generic::<C, Self, _, _>(
            builder,
            host,
            whir_proof,
            batch_evaluations,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            modified_commitment,
            preceding_commitments,
            padding_heights,
            max_log_row_count,
            column_counts_by_round,
            row_counts_by_round,
            chip_height_felts,
        )
    }

    /// The inner ring never carries a `LiftedEvalProof::OuterBundle`, so this
    /// arm is dead — present only so the SC-generic `verify_wrap_jagged_core`
    /// type-checks for the inner ring.
    #[allow(clippy::too_many_arguments)]
    fn lift_outer_bundle_dispatch(
        _builder: &mut Builder<C>,
        _host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric<
            zkm_recursion_core::stark::OuterValMmcs,
        >,
        _whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [zkm_recursion_compiler::ir::Var<C::N>; 1],
        >,
        _sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _expected_eval: Ext<C::F, C::EF>,
        _commit_root: [zkm_recursion_compiler::ir::Var<C::N>; 1],
        _preread_preceding_roots: &[[zkm_recursion_compiler::ir::Var<C::N>; 1]],
        _max_log_row_count: usize,
        _column_counts_by_round: &[Vec<usize>],
        _row_counts_by_round: Option<&[Vec<usize>]>,
        _vk_preprocessed_cap: Option<[zkm_recursion_compiler::ir::Var<C::N>; 1]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized,
    {
        unreachable!("the INNER ring never carries an outer jagged-WHIR bundle")
    }

    fn chip_height_bits_dispatch(
        builder: &mut Builder<C>,
        chip_names: &[String],
        opened_values: &crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        _chip_heights: &std::collections::BTreeMap<String, usize>,
        max_log_row_count: usize,
    ) -> Vec<(String, Vec<Felt<C::F>>)>
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        crate::shard_proof_variable_lift::chip_height_bits_from_opened_degrees::<C>(
            builder,
            chip_names,
            opened_values,
            max_log_row_count,
        )
    }
}

/// The Blake3 ring hashes over 16-bit limbs: a digest is sixteen of them.
impl FieldHasher<KoalaBear> for KoalaBearBlake3 {
    type Digest = [KoalaBear; crate::blake3_circuit::DIGEST_LIMBS];

    fn constant_compress(input: [Self::Digest; 2]) -> Self::Digest {
        use p3_symmetric::CryptographicHasher;
        let left = crate::blake3_circuit::limbs_digest(&input[0]);
        let right = crate::blake3_circuit::limbs_digest(&input[1]);
        let digest: [u8; 32] =
            p3_blake3::Blake3.hash_iter(left.iter().copied().chain(right.iter().copied()));
        crate::blake3_circuit::digest_limbs(&digest)
    }
}

/// The ring's eight-element hash, for the public values digests: the
/// observed form of a Blake3 digest.  The ring has no permutation.
impl<C: CircuitConfig<F = KoalaBear>> Poseidon2KoalaBearHasherVariable<C> for KoalaBearBlake3 {
    fn poseidon2_permute(
        _builder: &mut Builder<C>,
        _state: [Felt<C::F>; PERMUTATION_WIDTH],
    ) -> [Felt<C::F>; PERMUTATION_WIDTH] {
        unreachable!("the Blake3 ring has no Poseidon2 permutation")
    }

    fn poseidon2_hash(builder: &mut Builder<C>, input: &[Felt<C::F>]) -> [Felt<C::F>; DIGEST_SIZE] {
        let digest = crate::blake3_circuit::hash_felts(builder, input);
        crate::blake3_circuit::root_felts(builder, &digest)
    }
}

impl<C: CircuitConfig<F = KoalaBear, Bit = Felt<KoalaBear>>> FieldHasherVariable<C>
    for KoalaBearBlake3
{
    type DigestVariable = [Felt<KoalaBear>; crate::blake3_circuit::DIGEST_LIMBS];

    fn digest_public_felts(
        builder: &mut Builder<C>,
        digest: &Self::DigestVariable,
    ) -> [Felt<C::F>; DIGEST_SIZE] {
        crate::blake3_circuit::root_felts(builder, digest)
    }

    /// The ring observes the raw root, as the wrap ring does: there is no
    /// hash-bound digest to rebuild.
    fn jagged_hash_bind_in_circuit() -> bool {
        false
    }

    fn hash(builder: &mut Builder<C>, input: &[Felt<<C as Config>::F>]) -> Self::DigestVariable {
        crate::blake3_circuit::hash_felts(builder, input)
    }

    fn compress(
        builder: &mut Builder<C>,
        input: [Self::DigestVariable; 2],
    ) -> Self::DigestVariable {
        crate::blake3_circuit::compress_digests(builder, input)
    }

    fn assert_digest_eq(
        builder: &mut Builder<C>,
        a: Self::DigestVariable,
        b: Self::DigestVariable,
    ) {
        zip(a, b).for_each(|(e1, e2)| builder.assert_felt_eq(e1, e2));
    }

    fn select_chain_digest(
        builder: &mut Builder<C>,
        should_swap: <C as CircuitConfig>::Bit,
        input: [Self::DigestVariable; 2],
    ) -> [Self::DigestVariable; 2] {
        let result0: Self::DigestVariable = core::array::from_fn(|_| builder.uninit());
        let result1: Self::DigestVariable = core::array::from_fn(|_| builder.uninit());
        for i in 0..crate::blake3_circuit::DIGEST_LIMBS {
            builder.push_op(DslIr::Select(
                should_swap,
                result0[i],
                result1[i],
                input[0][i],
                input[1][i],
            ));
        }
        [result0, result1]
    }

    fn print_digest(builder: &mut Builder<C>, digest: Self::DigestVariable) {
        for d in digest.iter() {
            builder.print_f(*d);
        }
    }

    fn const_digest(
        builder: &mut Builder<C>,
        digest: <Self as FieldHasher<KoalaBear>>::Digest,
    ) -> Self::DigestVariable {
        core::array::from_fn(|i| builder.constant(digest[i]))
    }

    fn digest_from_koalabear_root(
        _root: [KoalaBear; 8],
    ) -> <Self as FieldHasher<KoalaBear>>::Digest {
        unreachable!("the Blake3 ring has no BaseFold roots")
    }

    #[allow(clippy::too_many_arguments)]
    fn lift_whir_bundle_dispatch(
        _builder: &mut Builder<C>,
        _host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProof,
        _whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [Felt<C::F>; 8],
        >,
        _batch_evaluations: Vec<Vec<Ext<C::F, C::EF>>>,
        _sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _expected_eval: Ext<C::F, C::EF>,
        _commit_root: [Felt<C::F>; 8],
        _modified_commitment: [Felt<C::F>; 8],
        _preceding_commitments: &[([Felt<C::F>; 8], [Felt<C::F>; 8])],
        _padding_heights: &[Vec<Felt<C::F>>],
        _max_log_row_count: usize,
        _column_counts_by_round: &[Vec<usize>],
        _row_counts_by_round: Option<&[Vec<usize>]>,
        _chip_height_felts: Option<&[Felt<C::F>]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        unreachable!("the Blake3 ring carries its WHIR bundle with Blake3 roots")
    }

    #[allow(clippy::too_many_arguments)]
    fn lift_whir_bundle_blake3_dispatch(
        builder: &mut Builder<C>,
        host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric<zkm_pcs::kb31_blake3::Blake3Mmcs>,
        whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        expected_eval: Ext<C::F, C::EF>,
        commit_root: Self::DigestVariable,
        main_commitment: [Felt<C::F>; 8],
        preceding_roots: &[Self::DigestVariable],
        vk_preprocessed_root: Option<Self::DigestVariable>,
        preceding_trace_commitments: &[[Felt<C::F>; 8]],
        padding_heights: &[Vec<Felt<C::F>>],
        max_log_row_count: usize,
        column_counts_by_round: &[Vec<usize>],
        chip_height_felts: Option<&[Felt<C::F>]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        let n_prep = usize::from(vk_preprocessed_root.is_some());
        assert_eq!(
            preceding_roots.len(),
            n_prep + preceding_trace_commitments.len(),
            "one Blake3 root per preceding round",
        );
        if let Some(vk_root) = vk_preprocessed_root {
            Self::assert_digest_eq(builder, preceding_roots[0], vk_root);
        }
        for (root, &expected) in preceding_roots[n_prep..].iter().zip(preceding_trace_commitments) {
            let observed = crate::blake3_circuit::root_felts(builder, root);
            for (computed, witnessed) in observed.into_iter().zip(expected) {
                builder.assert_felt_eq(computed, witnessed);
            }
        }
        let observed = crate::blake3_circuit::root_felts(builder, &commit_root);
        for (computed, witnessed) in observed.into_iter().zip(main_commitment) {
            builder.assert_felt_eq(computed, witnessed);
        }
        let preceding: Vec<(Self::DigestVariable, Self::DigestVariable)> =
            preceding_roots.iter().map(|root| (*root, *root)).collect();
        let batch_evaluations = whir_proof.batch_evaluations.clone();
        crate::shard_level_witness::lift_jagged_bundle_generic::<C, Self, _, _>(
            builder,
            host,
            whir_proof,
            batch_evaluations,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            commit_root,
            &preceding,
            padding_heights,
            max_log_row_count,
            column_counts_by_round,
            None,
            chip_height_felts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lift_outer_bundle_dispatch(
        _builder: &mut Builder<C>,
        _host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric<
            zkm_recursion_core::stark::OuterValMmcs,
        >,
        _whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [zkm_recursion_compiler::ir::Var<C::N>; 1],
        >,
        _sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _expected_eval: Ext<C::F, C::EF>,
        _commit_root: [zkm_recursion_compiler::ir::Var<C::N>; 1],
        _preread_preceding_roots: &[[zkm_recursion_compiler::ir::Var<C::N>; 1]],
        _max_log_row_count: usize,
        _column_counts_by_round: &[Vec<usize>],
        _row_counts_by_round: Option<&[Vec<usize>]>,
        _vk_preprocessed_cap: Option<[zkm_recursion_compiler::ir::Var<C::N>; 1]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized,
    {
        unreachable!("the Blake3 ring carries no outer bundle")
    }

    fn chip_height_bits_dispatch(
        builder: &mut Builder<C>,
        chip_names: &[String],
        opened_values: &crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        _chip_heights: &std::collections::BTreeMap<String, usize>,
        max_log_row_count: usize,
    ) -> Vec<(String, Vec<Felt<C::F>>)>
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        crate::shard_proof_variable_lift::chip_height_bits_from_opened_degrees::<C>(
            builder,
            chip_names,
            opened_values,
            max_log_row_count,
        )
    }
}

pub const BN254_DIGEST_SIZE: usize = 1;

impl FieldHasher<KoalaBear> for KoalaBearPoseidon2Outer {
    type Digest = [Bn254; BN254_DIGEST_SIZE];

    fn constant_compress(input: [Self::Digest; 2]) -> Self::Digest {
        let mut state = [input[0][0], input[1][0], Bn254::ZERO];
        outer_perm().permute_mut(&mut state);
        [state[0]; BN254_DIGEST_SIZE]
    }
}

impl<C: CircuitConfig<F = KoalaBear, N = Bn254, Bit = Var<Bn254>>> FieldHasherVariable<C>
    for KoalaBearPoseidon2Outer
{
    type DigestVariable = [Var<Bn254>; BN254_DIGEST_SIZE];

    fn digest_public_felts(
        _builder: &mut Builder<C>,
        _digest: &Self::DigestVariable,
    ) -> [Felt<C::F>; DIGEST_SIZE] {
        unreachable!("the outer ring verifies no key tree, so it binds no vk_root")
    }

    /// OUTER (gnark wrap) ring: the wrap commitment is the RAW BN254 root with
    /// no jagged counts to hash-bind, so the lift carries `modified == original`
    /// and the in-circuit rebind must be skipped (else it would assert
    /// `compress([original, hash]) == original`, the gnark AssertEqV failure).
    fn jagged_hash_bind_in_circuit() -> bool {
        false
    }

    /// OUTER ring: the verifying key's commitment IS the raw BN254 preprocessed
    /// root (the outer config's vk commitment is
    /// `commit.original_commitment`, unmixed), so it is exactly the value the
    /// preceding round's proof-supplied root must equal. No geometry mix to undo.
    fn vk_outer_cap(
        commitment: Self::DigestVariable,
    ) -> Option<[zkm_recursion_compiler::ir::Var<C::N>; 1]> {
        Some(commitment)
    }

    /// Reference: [`p3_symmetric::MultiField32PaddingFreeSponge`]: each block
    /// of `RATE * num_f_elms` felts is packed, shifted, into the rate lanes
    /// it fills and the state is permuted; lanes a short block leaves empty
    /// keep their value.
    fn hash(builder: &mut Builder<C>, input: &[Felt<<C as Config>::F>]) -> Self::DigestVariable {
        assert!(C::N::bits() == p3_bn254_fr::Bn254::bits());
        assert!(C::F::bits() == p3_koala_bear::KoalaBear::bits());
        let num_f_elms = max_shifted_absorb_injective_limbs::<C::F, C::N>();
        let radix_bits = absorb_radix_bits::<C::F>();
        let mut state: [Var<C::N>; OUTER_MULTI_FIELD_CHALLENGER_WIDTH] =
            [builder.eval(C::N::ZERO), builder.eval(C::N::ZERO), builder.eval(C::N::ZERO)];
        for block_chunk in &input.iter().chunks(OUTER_MULTI_FIELD_CHALLENGER_RATE * num_f_elms) {
            for (chunk_id, chunk) in (&block_chunk.chunks(num_f_elms)).into_iter().enumerate() {
                let chunk = chunk.copied().collect::<Vec<_>>();
                state[chunk_id] = reduce_packed(builder, chunk.as_slice(), radix_bits, 1);
            }
            builder.push_op(DslIr::CircuitPoseidon2Permute(state))
        }

        [state[0]; BN254_DIGEST_SIZE]
    }

    fn compress(
        builder: &mut Builder<C>,
        input: [Self::DigestVariable; 2],
    ) -> Self::DigestVariable {
        let state: [Var<C::N>; OUTER_MULTI_FIELD_CHALLENGER_WIDTH] =
            [builder.eval(input[0][0]), builder.eval(input[1][0]), builder.eval(C::N::ZERO)];
        builder.push_op(DslIr::CircuitPoseidon2Permute(state));
        [state[0]; BN254_DIGEST_SIZE]
    }

    fn assert_digest_eq(
        builder: &mut Builder<C>,
        a: Self::DigestVariable,
        b: Self::DigestVariable,
    ) {
        zip(a, b).for_each(|(e1, e2)| builder.assert_var_eq(e1, e2));
    }

    fn select_chain_digest(
        builder: &mut Builder<C>,
        should_swap: <C as CircuitConfig>::Bit,
        input: [Self::DigestVariable; 2],
    ) -> [Self::DigestVariable; 2] {
        let result0: [Var<_>; BN254_DIGEST_SIZE] = core::array::from_fn(|j| {
            let result = builder.uninit();
            builder.push_op(DslIr::CircuitSelectV(should_swap, input[1][j], input[0][j], result));
            result
        });
        let result1: [Var<_>; BN254_DIGEST_SIZE] = core::array::from_fn(|j| {
            let result = builder.uninit();
            builder.push_op(DslIr::CircuitSelectV(should_swap, input[0][j], input[1][j], result));
            result
        });

        [result0, result1]
    }

    fn print_digest(builder: &mut Builder<C>, digest: Self::DigestVariable) {
        for d in digest.iter() {
            builder.print_v(*d);
        }
    }

    fn const_digest(
        builder: &mut Builder<C>,
        digest: <Self as FieldHasher<KoalaBear>>::Digest,
    ) -> Self::DigestVariable {
        core::array::from_fn(|i| builder.constant(digest[i]))
    }

    fn digest_from_koalabear_root(
        _root: [KoalaBear; 8],
    ) -> <Self as FieldHasher<KoalaBear>>::Digest {
        <Self as FieldHasher<KoalaBear>>::Digest::default()
    }

    /// The OUTER ring never carries a `LiftedEvalProof::WhirBundle` (its
    /// wrap shard proof is `Bytes`/BN254), so this arm is dead code for the
    /// outer instantiation — present only for type-checking.
    #[allow(clippy::too_many_arguments)]
    fn lift_whir_bundle_dispatch(
        _builder: &mut Builder<C>,
        _host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProof,
        _whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [Felt<C::F>; 8],
        >,
        _batch_evaluations: Vec<Vec<Ext<C::F, C::EF>>>,
        _sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        _expected_eval: Ext<C::F, C::EF>,
        _commit_root: [Felt<C::F>; 8],
        _modified_commitment: [Felt<C::F>; 8],
        _preceding_commitments: &[([Felt<C::F>; 8], [Felt<C::F>; 8])],
        _padding_heights: &[Vec<Felt<C::F>>],
        _max_log_row_count: usize,
        _column_counts_by_round: &[Vec<usize>],
        _row_counts_by_round: Option<&[Vec<usize>]>,
        _chip_height_felts: Option<&[Felt<C::F>]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        unreachable!("the OUTER ring never carries a jagged-WHIR bundle")
    }

    /// Lift the WITNESSED outer BN254 jagged-WHIR bundle (value-independent
    /// gnark wrap).  Routes to `lift_jagged_bundle_outer` with the witnessed
    /// proof values pre-read from the gnark stream.
    #[allow(clippy::too_many_arguments)]
    fn lift_outer_bundle_dispatch(
        builder: &mut Builder<C>,
        host: &zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric<
            zkm_recursion_core::stark::OuterValMmcs,
        >,
        whir_proof: crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            [zkm_recursion_compiler::ir::Var<C::N>; 1],
        >,
        sumcheck: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        jagged_eval: crate::partial_sumcheck::PartialSumcheckProof<Ext<C::F, C::EF>>,
        expected_eval: Ext<C::F, C::EF>,
        commit_root: [zkm_recursion_compiler::ir::Var<C::N>; 1],
        preread_preceding_roots: &[[zkm_recursion_compiler::ir::Var<C::N>; 1]],
        max_log_row_count: usize,
        column_counts_by_round: &[Vec<usize>],
        row_counts_by_round: Option<&[Vec<usize>]>,
        vk_preprocessed_cap: Option<[zkm_recursion_compiler::ir::Var<C::N>; 1]>,
    ) -> crate::jagged_circuit::JaggedPcsProofVariable<
        crate::whir_circuit::RecursiveStackedWhirProof<
            Felt<C::F>,
            Ext<C::F, C::EF>,
            Self::DigestVariable,
        >,
        Self::DigestVariable,
        C::F,
        C::EF,
    >
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
        Self: Sized,
    {
        let batch_evaluations = whir_proof.batch_evaluations.clone();
        crate::shard_level_witness::lift_jagged_bundle_outer::<C, _>(
            builder,
            host,
            whir_proof,
            batch_evaluations,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            preread_preceding_roots,
            max_log_row_count,
            column_counts_by_round,
            row_counts_by_round,
            vk_preprocessed_cap,
        )
    }

    fn chip_height_bits_dispatch(
        builder: &mut Builder<C>,
        chip_names: &[String],
        _opened_values: &crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        chip_heights: &std::collections::BTreeMap<String, usize>,
        max_log_row_count: usize,
    ) -> Vec<(String, Vec<Felt<C::F>>)>
    where
        C: CircuitConfig<F = KoalaBear, EF = zkm_pcs::InnerChallenge>,
    {
        crate::shard_proof_variable_lift::chip_height_bits_from_heights::<C>(
            builder,
            chip_names,
            chip_heights,
            max_log_row_count,
        )
    }
}
