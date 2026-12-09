use std::collections::BTreeMap;
use std::marker::PhantomData;

use hashbrown::HashMap;

use itertools::Itertools;
use p3_field::{extension::QuinticTrinomialExtendable, PrimeField32};
use serde::{Deserialize, Serialize};
use zkm_pcs::{air::MachineAir, shape::OrderedShape};

use crate::{
    chips::{
        alu_base::BaseAluChip,
        alu_ext::ExtAluChip,
        blake3::Blake3CompressChip,
        byte::{ByteChip, NUM_BYTE_ROWS},
        ext2felt::Ext2FeltChip,
        felt_limbs::FeltLimbsChip,
        mem::{MemoryConstChip, MemoryVarChip},
        poseidon2_wide::Poseidon2WideChip,
        prefix_sum_checks::PrefixSumChecksChip,
        public_values::{PublicValuesChip, PUB_VALUES_LOG_HEIGHT},
        select::SelectChip,
    },
    machine::RecursionAir,
    RecursionProgram,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecursionShape {
    /// Per-chip log2 height.  `BTreeMap` (not `HashMap`) so the
    /// iteration order is deterministic across processes — without
    /// this, the recursion-compiler emits opcodes in a per-process-
    /// random order, the resulting wrap_program's compiled hint
    /// sequence shifts, and the witness writer (which walks the
    /// real proof's deterministic Vec layout) desyncs at runtime.
    /// Symptom: `OodEvaluationMismatch on chip MemoryVar` /
    /// `Poseidon2WideDeg3` flakes ~50% of fresh `cargo test` runs.
    pub(crate) inner: BTreeMap<String, usize>,
    /// The pin class the program commits under
    /// (`zkm_pcs::jagged::RECURSION_PIN_CLASSES`), settled with the rows by
    /// `RecursionShapeConfig::fix_shape_kind`; `None` = the machine's default.
    #[serde(default)]
    pub pins: Option<zkm_pcs::jagged::RecursionPins>,
}

impl RecursionShape {
    pub fn clone_into_hash_map(&self) -> HashMap<String, usize> {
        self.inner.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }
}

impl From<HashMap<String, usize>> for RecursionShape {
    fn from(value: HashMap<String, usize>) -> Self {
        Self { inner: value.into_iter().collect(), pins: None }
    }
}

impl From<BTreeMap<String, usize>> for RecursionShape {
    fn from(value: BTreeMap<String, usize>) -> Self {
        Self { inner: value, pins: None }
    }
}

pub struct RecursionShapeConfig<F, A> {
    allowed_shapes: Vec<HashMap<String, usize>>,
    _marker: PhantomData<(F, A)>,
}

impl<F: PrimeField32 + QuinticTrinomialExtendable, const DEGREE: usize>
    RecursionShapeConfig<F, RecursionAir<F, DEGREE>>
{
    pub fn fix_shape(&self, program: &mut RecursionProgram<F>) {
        self.fix_shape_kind(program, "unknown");
    }

    /// [`Self::fix_shape`], told which recursion stage is asking: the ROOT
    /// (`compose-root`, or `normalize-root` when a single shard is the whole
    /// proof) always takes [`zkm_pcs::jagged::RecursionPins::ROOT_CLASS`], so
    /// the shrink program — and the wrap circuit behind it — sees one root
    /// geometry; every other kind only labels the diagnostic line.
    pub fn fix_shape_kind(&self, program: &mut RecursionProgram<F>, kind: &str) {
        let heights = RecursionAir::<F, DEGREE>::heights(program);
        let shape = Self::organic_shape(&heights);
        let (classes, root) = Self::pin_classes(&shape);
        let own = Self::class_for_rows(&shape).unwrap_or_else(|| {
            panic!("recursion {kind} program: its rows fit no pin class: {shape:?}")
        });
        let class = if kind.ends_with("-root") {
            assert!(
                own <= root,
                "recursion {kind} program needs pin class {own}, past the root class {root}: \
                 {shape:?}"
            );
            root
        } else {
            own
        };
        if zkm_pcs::diagnostics::shape_events_enabled() {
            let (mw, pw) = Self::round_widths();
            let cells: u128 = shape
                .iter()
                .map(|(n, r)| {
                    ((mw.get(n).copied().unwrap_or(0) + pw.get(n).copied().unwrap_or(0)) as u128)
                        * (*r as u128)
                })
                .sum();
            let mut organic: Vec<(String, usize)> =
                heights.iter().map(|(n, h)| (n.clone(), *h)).collect();
            organic.sort();
            let rows: Vec<(String, usize)> = shape.iter().map(|(n, r)| (n.clone(), *r)).collect();
            tracing::debug!(
                target: zkm_pcs::diagnostics::SHAPE_TARGET,
                stage = "fix_shape",
                class,
                kind,
                cells = cells as u64,
                organic = ?organic,
                rows = ?rows,
                "program shape"
            );
        }
        *program.shape_mut() = Some(RecursionShape { inner: shape, pins: Some(classes[class]) });
    }

    /// The per-chip MAIN and PREPROCESSED widths of the recursion machine.
    fn round_widths() -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
        let airs = [
            RecursionAir::<F, DEGREE>::MemoryConst(MemoryConstChip::default()),
            RecursionAir::<F, DEGREE>::MemoryVar(MemoryVarChip::default()),
            RecursionAir::<F, DEGREE>::BaseAlu(BaseAluChip),
            RecursionAir::<F, DEGREE>::ExtAlu(ExtAluChip),
            RecursionAir::<F, DEGREE>::Poseidon2Wide(Poseidon2WideChip::<DEGREE>),
            RecursionAir::<F, DEGREE>::Select(SelectChip),
            RecursionAir::<F, DEGREE>::Ext2Felt(Ext2FeltChip::default()),
            RecursionAir::<F, DEGREE>::PrefixSumChecks(PrefixSumChecksChip),
            RecursionAir::<F, DEGREE>::PublicValues(PublicValuesChip),
            RecursionAir::<F, DEGREE>::Blake3Compress(Blake3CompressChip),
            RecursionAir::<F, DEGREE>::Byte(ByteChip),
            RecursionAir::<F, DEGREE>::FeltLimbs(FeltLimbsChip),
        ];
        let main = airs.iter().map(|a| (a.name(), p3_air::BaseAir::<F>::width(a))).collect();
        let prep =
            airs.iter().map(|a| (a.name(), p3_air::BaseAir::<F>::preprocessed_width(a))).collect();
        (main, prep)
    }

    /// Select the commitment geometry from the program's chip set.
    fn pin_classes(
        rows: &BTreeMap<String, usize>,
    ) -> (&'static [zkm_pcs::jagged::RecursionPins], usize) {
        use zkm_pcs::jagged::{
            RecursionPins, BLAKE3_PIN_CLASSES, BLAKE3_ROOT_CLASS, RECURSION_PIN_CLASSES,
        };
        if rows.contains_key(&RecursionAir::<F, DEGREE>::Blake3Compress(Blake3CompressChip).name())
        {
            (&BLAKE3_PIN_CLASSES, BLAKE3_ROOT_CLASS)
        } else {
            (&RECURSION_PIN_CLASSES, RecursionPins::ROOT_CLASS)
        }
    }

    /// The pin class a program with these ROW counts commits under: the
    /// smallest whose pins hold both rounds' stacking-rounded areas
    /// (`zkm_pcs::jagged::RecursionPins::class_for_committed`).  Mirrors
    /// `StarkMachine::pins_for_rows`.
    pub fn class_for_rows(rows: &BTreeMap<String, usize>) -> Option<usize> {
        let (mw, pw) = Self::round_widths();
        let log_stack = zkm_pcs::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
        let main: usize = rows.iter().map(|(n, r)| r * mw.get(n).copied().unwrap_or(0)).sum();
        let prep: usize = rows.iter().map(|(n, r)| r * pw.get(n).copied().unwrap_or(0)).sum();
        let main = zkm_pcs::jagged::committed_dense_len(main, log_stack);
        let prep = zkm_pcs::jagged::committed_dense_len(prep, log_stack);
        Self::pin_classes(rows)
            .0
            .iter()
            .position(|pins| main <= pins.main.area && prep <= pins.prep.area)
    }

    /// The shape of a recursion program: its own heights, each rounded up to
    /// a multiple of 32 (`next_multiple_of_32_rows`), the public-values chip
    /// at its fixed `2^PUB_VALUES_LOG_HEIGHT` rows.  Nothing is padded to a
    /// common shape: every leaf, compose and deferred proof commits under a
    /// pin class (`zkm_pcs::jagged::RECURSION_PIN_CLASSES`, the smallest its
    /// rows fit), so the program verifying it reads the class's geometry, not
    /// these rows.  The row cube of the recursion machines
    /// (`2^RECURSION_MAX_LOG_ROW_COUNT`) is the only cap; a program past it
    /// cannot be proved at all.
    pub fn organic_shape(heights: &[(String, usize)]) -> BTreeMap<String, usize> {
        let public_values = RecursionAir::<F, DEGREE>::PublicValues(PublicValuesChip).name();
        let cube = 1usize << zkm_pcs::stacked_shapes::types::consts::RECURSION_MAX_LOG_ROW_COUNT;
        heights
            .iter()
            .map(|(name, height)| {
                let rows = if *name == public_values {
                    1 << PUB_VALUES_LOG_HEIGHT
                } else {
                    height.max(&1).next_multiple_of(32)
                };
                assert!(
                    rows <= cube,
                    "recursion chip {name} needs {rows} rows, past the row cube {cube}",
                );
                (name.clone(), rows)
            })
            .collect()
    }

    /// A shape as the [`OrderedShape`] the enumeration and the dummy-proof
    /// path consume.  For RECURSION shapes an `OrderedShape` carries exact
    /// ROW counts (`dummy_vk_and_shard_proof_rows`), so this is the
    /// identity on the values — the shape is not a power of two and must not
    /// be rounded to one.
    pub fn as_ordered_shape(shape: &HashMap<String, usize>) -> OrderedShape {
        shape.iter().map(|(name, rows)| (name.clone(), *rows)).collect()
    }

    pub fn get_all_shape_combinations(
        &self,
        batch_size: usize,
    ) -> impl Iterator<Item = Vec<OrderedShape>> + '_ {
        (0..batch_size)
            .map(|_| self.allowed_shapes.iter().map(Self::as_ordered_shape))
            .multi_cartesian_product()
    }

    pub fn union_config_with_extra_room(&self) -> Self {
        let mut map = HashMap::new();
        for shape in self.allowed_shapes.clone() {
            for key in shape.keys() {
                let current = map.get(key).unwrap_or(&0);
                map.insert(key.clone(), *current.max(shape.get(key).unwrap()));
            }
        }
        map.values_mut().for_each(|x| *x = (*x * 4).next_multiple_of(32));
        map.insert("PublicValues".to_string(), 1 << PUB_VALUES_LOG_HEIGHT);
        Self { allowed_shapes: vec![map], _marker: PhantomData }
    }

    pub fn from_hash_map(hash_map: &HashMap<String, usize>) -> Self {
        Self { allowed_shapes: vec![hash_map.clone()], _marker: PhantomData }
    }

    pub fn first(&self) -> Option<&HashMap<String, usize>> {
        self.allowed_shapes.first()
    }

    /// One DUMMY shape per pin class, in class order: the rows a dummy child
    /// of that class is built at (`ZKMProofShape::generate`, the compose
    /// pre-warm).  The program verifying such a child reads the class's
    /// pinned geometry, so these rows only have to LAND in the class.
    pub fn all_shapes(&self) -> &[HashMap<String, usize>] {
        &self.allowed_shapes
    }

    /// The organic heights of a built program.
    pub fn program_heights(program: &RecursionProgram<F>) -> Vec<(String, usize)> {
        RecursionAir::<F, DEGREE>::heights(program).iter().map(|(n, h)| (n.clone(), *h)).collect()
    }
}

impl<F: PrimeField32 + QuinticTrinomialExtendable, const DEGREE: usize> Default
    for RecursionShapeConfig<F, RecursionAir<F, DEGREE>>
{
    fn default() -> Self {
        let mem_const = RecursionAir::<F, DEGREE>::MemoryConst(MemoryConstChip::default()).name();
        let mem_var = RecursionAir::<F, DEGREE>::MemoryVar(MemoryVarChip::default()).name();
        let base_alu = RecursionAir::<F, DEGREE>::BaseAlu(BaseAluChip).name();
        let ext_alu = RecursionAir::<F, DEGREE>::ExtAlu(ExtAluChip).name();
        let poseidon2_wide =
            RecursionAir::<F, DEGREE>::Poseidon2Wide(Poseidon2WideChip::<DEGREE>).name();
        let select = RecursionAir::<F, DEGREE>::Select(SelectChip).name();
        let public_values = RecursionAir::<F, DEGREE>::PublicValues(PublicValuesChip).name();
        let ext2felt = RecursionAir::<F, DEGREE>::Ext2Felt(Ext2FeltChip::default()).name();
        let prefix_sum_checks =
            RecursionAir::<F, DEGREE>::PrefixSumChecks(PrefixSumChecksChip).name();

        let rows = |n: usize| -> usize {
            assert!(n.is_multiple_of(32), "recursion shape rows must be a multiple of 32: {n}");
            n
        };
        let allowed_shapes = vec![
            HashMap::from([
                (mem_var.clone(), rows(131_072)),
                (select.clone(), rows(73_728)),
                (mem_const.clone(), rows(2_048)),
                (base_alu.clone(), rows(253_536)),
                (ext_alu.clone(), rows(259_136)),
                (poseidon2_wide.clone(), rows(34_816)),
                (ext2felt.clone(), rows(34_272)),
                (prefix_sum_checks.clone(), rows(24_576)),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
            HashMap::from([
                (mem_var.clone(), rows(262_144)),
                (select.clone(), rows(147_456)),
                (mem_const.clone(), rows(4_096)),
                (base_alu.clone(), rows(507_072)),
                (ext_alu.clone(), rows(518_272)),
                (poseidon2_wide.clone(), rows(69_632)),
                (ext2felt.clone(), rows(68_512)),
                (prefix_sum_checks.clone(), rows(163_840)),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
            HashMap::from([
                (mem_var.clone(), rows(524_288)),
                (select.clone(), rows(294_912)),
                (mem_const.clone(), rows(8_192)),
                (base_alu.clone(), rows(1_014_144)),
                (ext_alu.clone(), rows(1_036_544)),
                (poseidon2_wide.clone(), rows(139_264)),
                (ext2felt.clone(), rows(137_024)),
                (prefix_sum_checks.clone(), rows(327_680)),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
        ];
        Self::checked_shapes(allowed_shapes, zkm_pcs::jagged::RECURSION_PIN_CLASSES.len())
    }
}

impl<F: PrimeField32 + QuinticTrinomialExtendable, const DEGREE: usize>
    RecursionShapeConfig<F, RecursionAir<F, DEGREE>>
{
    /// The shapes used to record the Blake3 recursion programs.
    pub fn blake3() -> Self {
        let mem_const = RecursionAir::<F, DEGREE>::MemoryConst(MemoryConstChip::default()).name();
        let mem_var = RecursionAir::<F, DEGREE>::MemoryVar(MemoryVarChip::default()).name();
        let base_alu = RecursionAir::<F, DEGREE>::BaseAlu(BaseAluChip).name();
        let ext_alu = RecursionAir::<F, DEGREE>::ExtAlu(ExtAluChip).name();
        let poseidon2_wide =
            RecursionAir::<F, DEGREE>::Poseidon2Wide(Poseidon2WideChip::<DEGREE>).name();
        let select = RecursionAir::<F, DEGREE>::Select(SelectChip).name();
        let public_values = RecursionAir::<F, DEGREE>::PublicValues(PublicValuesChip).name();
        let ext2felt = RecursionAir::<F, DEGREE>::Ext2Felt(Ext2FeltChip::default()).name();
        let prefix_sum_checks =
            RecursionAir::<F, DEGREE>::PrefixSumChecks(PrefixSumChecksChip).name();
        let blake3_compress = RecursionAir::<F, DEGREE>::Blake3Compress(Blake3CompressChip).name();
        let byte = RecursionAir::<F, DEGREE>::Byte(ByteChip).name();
        let felt_limbs = RecursionAir::<F, DEGREE>::FeltLimbs(FeltLimbsChip).name();

        let rows = |n: usize| -> usize {
            assert!(n.is_multiple_of(32), "recursion shape rows must be a multiple of 32: {n}");
            n
        };
        let allowed_shapes = vec![
            HashMap::from([
                (mem_var.clone(), rows(131_072)),
                (select.clone(), rows(163_840)),
                (mem_const.clone(), rows(2_048)),
                (base_alu.clone(), rows(65_536)),
                (ext_alu.clone(), rows(131_072)),
                (poseidon2_wide.clone(), rows(32)),
                (ext2felt.clone(), rows(32_768)),
                (prefix_sum_checks.clone(), rows(131_072)),
                (blake3_compress.clone(), rows(12_000)),
                (felt_limbs.clone(), rows(131_072)),
                (byte.clone(), NUM_BYTE_ROWS),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
            HashMap::from([
                (mem_var.clone(), rows(262_144)),
                (select.clone(), rows(163_840)),
                (mem_const.clone(), rows(4_096)),
                (base_alu.clone(), rows(262_144)),
                (ext_alu.clone(), rows(393_216)),
                (poseidon2_wide.clone(), rows(32)),
                (ext2felt.clone(), rows(65_536)),
                (prefix_sum_checks.clone(), rows(262_144)),
                (blake3_compress.clone(), rows(24_000)),
                (felt_limbs.clone(), rows(262_144)),
                (byte.clone(), NUM_BYTE_ROWS),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
            HashMap::from([
                (mem_var.clone(), rows(786_432)),
                (select.clone(), rows(524_288)),
                (mem_const.clone(), rows(8_192)),
                (base_alu.clone(), rows(262_144)),
                (ext_alu.clone(), rows(524_288)),
                (poseidon2_wide.clone(), rows(32)),
                (ext2felt.clone(), rows(131_072)),
                (prefix_sum_checks.clone(), rows(786_432)),
                (blake3_compress.clone(), rows(60_000)),
                (felt_limbs.clone(), rows(786_432)),
                (byte.clone(), NUM_BYTE_ROWS),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
            HashMap::from([
                (mem_var.clone(), rows(1_048_576)),
                (select.clone(), rows(786_432)),
                (mem_const.clone(), rows(8_192)),
                (base_alu.clone(), rows(262_144)),
                (ext_alu.clone(), rows(786_432)),
                (poseidon2_wide.clone(), rows(32)),
                (ext2felt.clone(), rows(131_072)),
                (prefix_sum_checks.clone(), rows(1_048_576)),
                (blake3_compress.clone(), rows(120_000)),
                (felt_limbs.clone(), rows(1_048_576)),
                (byte.clone(), NUM_BYTE_ROWS),
                (public_values.clone(), 1 << PUB_VALUES_LOG_HEIGHT),
            ]),
        ];
        Self::checked_shapes(allowed_shapes, zkm_pcs::jagged::BLAKE3_PIN_CLASSES.len())
    }

    /// Check that each dummy program selects the intended commitment class.
    fn checked_shapes(allowed_shapes: Vec<HashMap<String, usize>>, count: usize) -> Self {
        assert_eq!(allowed_shapes.len(), count);
        for (index, shape) in allowed_shapes.iter().enumerate() {
            let rows: BTreeMap<String, usize> =
                shape.iter().map(|(n, r)| (n.clone(), *r)).collect();
            assert_eq!(
                Self::class_for_rows(&rows),
                Some(index),
                "the class-{index} dummy shape must land in class {index}",
            );
        }
        let cube = zkm_pcs::stacked_shapes::types::consts::RECURSION_MAX_LOG_ROW_COUNT;
        for shape in allowed_shapes.iter() {
            for (name, rows) in shape.iter() {
                assert!(
                    *rows <= (1 << cube),
                    "recursion dummy shape {name} = {rows} rows exceeds the row cube 2^{cube}",
                );
            }
        }
        Self { allowed_shapes, _marker: PhantomData }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;
    use zkm_pcs::jagged::{RecursionPins, RECURSION_PIN_CLASSES};

    type Cfg = RecursionShapeConfig<KoalaBear, RecursionAir<KoalaBear, 3>>;

    #[test]
    fn dummy_shapes_match_their_ring_and_pin_class() {
        use zkm_pcs::jagged::{BLAKE3_PIN_CLASSES, BLAKE3_ROOT_CLASS};
        for (cfg, classes, root) in [
            (Cfg::default(), RECURSION_PIN_CLASSES.as_slice(), RecursionPins::ROOT_CLASS),
            (Cfg::blake3(), BLAKE3_PIN_CLASSES.as_slice(), BLAKE3_ROOT_CLASS),
        ] {
            assert_eq!(cfg.all_shapes().len(), classes.len());
            for (index, shape) in cfg.all_shapes().iter().enumerate() {
                let rows = shape.iter().map(|(n, r)| (n.clone(), *r)).collect();
                assert_eq!(Cfg::pin_classes(&rows), (classes, root));
                assert_eq!(Cfg::class_for_rows(&rows), Some(index));
            }
        }
    }

    #[test]
    fn organic_rows_are_multiples_of_32_with_fixed_public_values() {
        let pv = RecursionAir::<KoalaBear, 3>::PublicValues(PublicValuesChip).name();
        let heights = vec![
            ("ExtAlu".to_string(), 33usize),
            (pv.clone(), 1usize),
            ("Select".to_string(), 0usize),
        ];
        let rows = Cfg::organic_shape(&heights);
        assert_eq!(rows["ExtAlu"], 64);
        assert_eq!(rows["Select"], 32);
        assert_eq!(rows[&pv], 1 << PUB_VALUES_LOG_HEIGHT);
        assert_eq!(Cfg::class_for_rows(&rows), Some(0));
    }
}
