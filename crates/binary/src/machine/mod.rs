//! The recursion machine over bits: the tables that prove one execution of
//! a recursion program, under the stage.
//!
//! The tables are those of the recursion VM re-arithmetised over bits, tied
//! together by two channels: every table that computes a cell pushes it
//! once on [`bits::WRITE`], and every operand read pulls it from
//! [`bits::MEMORY`]; the [`ledger::LedgerAir`] bridges the two, one row per
//! read.  The program fixes every address, flag and multiplicity, so those
//! are preprocessed columns, committed in the verifying key.

pub mod alu_base;
pub mod alu_ext;
pub mod bits;
pub mod blake3;
pub mod ext2felts;
pub mod ledger;
pub mod limbs;
pub mod memory;
pub mod mul;
pub mod mul8;
pub mod prefix_sum;
pub mod public_values;
pub mod select;

use p3_air::{Air, BaseAir};
use p3_binary_field::{BinaryField2, Ghash128};
use p3_field::Field;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_multi_stark::config::{MultiStarkConfig, PcsError, PcsProverError};
use p3_multi_stark::{
    prove_on, setup, verify, DeviceBackend, HostProver, ProverBackend, ProverInstance,
    ProverInstances, ProvingError, ProvingKey, ReprBackend, SubfieldBackend, VerificationError,
    VerifierInstance, VerifierInstances, VerifyingKey, ZerocheckDevice,
};
use p3_sumcheck::layout::Table;
use p3_sumcheck::TableShape;
use zkm_recursion_core::{ExecutionRecord, Instruction, RecursionProgram, DIGEST_SIZE};

use self::alu_base::BaseAluAir;
use self::alu_ext::{ExtAluAir, ExtAluKind};
use self::bits::Cell;
use self::blake3::{Blake3IoAir, Blake3RoundAir, Compressions};
use self::ext2felts::Ext2FeltsAir;
use self::ledger::LedgerAir;
use self::limbs::LimbsAir;
use self::memory::{MemoryConstAir, MemoryVarAir};
use self::mul::MulAir;
use self::mul8::Mul8Air;
use self::prefix_sum::PrefixSumAir;
use self::public_values::{public_value, PublicValuesAir};
use self::select::SelectAir;
use crate::config::{MachineConfig, MachineConfigError, MachineProof};
use crate::machine_builder::MachineBuilder;
use crate::{challenger, BinaryBase, BinarySchedule, Challenger, F};

/// Where the stage's proof is computed: the trace commitment, its opening and the bus trees
/// through [`ProverBackend`], and the zerocheck's stages on the device the backend names, or
/// on the host's kernels when it names none.  The tables are built on the host either way.
pub trait StageBackend: ProverBackend<MachineConfig, RecursionAir> {
    /// The device that takes the zerocheck's stages, or `None` for the host.
    fn zerocheck_device(&self) -> Option<&dyn ZerocheckDevice<F, F>>;

    /// A fresh transcript for a proof on this backend, its proof-of-work witnesses searched
    /// where the backend searches them.
    fn challenger(&self) -> Challenger;

    /// Makes the backend's device the calling thread's, before the thread proves on it.
    fn bind(&self) {}
}

impl StageBackend for HostProver {
    fn zerocheck_device(&self) -> Option<&dyn ZerocheckDevice<F, F>> {
        None
    }

    fn challenger(&self) -> Challenger {
        challenger()
    }
}

/// The leaf classes: the least log height of each table, by name, for a
/// leaf of each class.  A leaf takes the first class whose every floor is at
/// least its own table's height, so that the leaves of a class are machines
/// of one shape, which one node program verifies.
///
/// The floors come from the binary tables of 2,343 core shards of thirty
/// mainnet blocks: the first commits `2^33` bits and holds 64% of them, the
/// second `2^34` and 30%, the third `2^35` and the rest, a mean cost within
/// a percent of every leaf at its own height.
pub const LEAF_CLASSES: [&[(&str, usize)]; 3] = [
    &[
        ("Ledger", 22),
        ("MemoryConst", 9),
        ("MemoryVar", 19),
        ("BaseAlu", 18),
        ("ExtAluAdd", 19),
        ("ExtAluMul", 19),
        ("Select", 18),
        ("Ext2Felts", 15),
        ("PrefixSum", 17),
        ("Blake3Io", 15),
        ("Blake3Round", 18),
        ("Limbs", 18),
        ("PublicValues", 6),
        ("Mul", 22),
        ("Mul8", 16),
    ],
    &[
        ("Ledger", 23),
        ("MemoryConst", 9),
        ("MemoryVar", 19),
        ("BaseAlu", 20),
        ("ExtAluAdd", 19),
        ("ExtAluMul", 19),
        ("Select", 18),
        ("Ext2Felts", 16),
        ("PrefixSum", 19),
        ("Blake3Io", 15),
        ("Blake3Round", 18),
        ("Limbs", 19),
        ("PublicValues", 6),
        ("Mul", 23),
        ("Mul8", 16),
    ],
    &[
        ("Ledger", 23),
        ("MemoryConst", 9),
        ("MemoryVar", 20),
        ("BaseAlu", 20),
        ("ExtAluAdd", 20),
        ("ExtAluMul", 20),
        ("Select", 18),
        ("Ext2Felts", 17),
        ("PrefixSum", 20),
        ("Blake3Io", 16),
        ("Blake3Round", 18),
        ("Limbs", 19),
        ("PublicValues", 6),
        ("Mul", 24),
        ("Mul8", 16),
    ],
];

/// The class of a leaf over `program`: the first of [`LEAF_CLASSES`] whose
/// floors cover its tables, or `None` past the last.
///
/// # Errors
/// Returns an error if the program has an instruction the machine has no
/// table for.
pub fn leaf_class(program: &RecursionProgram<KoalaBear>) -> Result<Option<usize>, MachineError> {
    let heights = RecursionMachine::table_heights(program)?;
    Ok(LEAF_CLASSES.iter().position(|floor| {
        heights.iter().all(|&(name, height)| {
            floor.iter().find(|(known, _)| *known == name).is_some_and(|&(_, most)| height <= most)
        })
    }))
}

/// The floor of the class of a leaf over `program`.
///
/// # Errors
/// Returns an error if the program has an instruction the machine has no
/// table for, or if no class covers its tables.
pub fn leaf_floor(
    program: &RecursionProgram<KoalaBear>,
) -> Result<&'static [(&'static str, usize)], MachineError> {
    leaf_class(program)?.map(|class| LEAF_CLASSES[class]).ok_or(MachineError::NoLeafClass)
}

/// One table of the machine.
pub enum RecursionAir {
    Ledger(LedgerAir),
    MemoryConst(MemoryConstAir),
    MemoryVar(MemoryVarAir),
    BaseAlu(BaseAluAir),
    ExtAlu(ExtAluAir),
    Select(SelectAir),
    Ext2Felts(Ext2FeltsAir),
    PrefixSum(PrefixSumAir),
    Blake3Io(Blake3IoAir),
    Blake3Round(Blake3RoundAir),
    Limbs(LimbsAir),
    PublicValues(PublicValuesAir),
    Mul(MulAir),
    Mul8(Mul8Air),
}

impl RecursionAir {
    /// Release the table's preprocessed trace, a byte per bit, once setup
    /// has committed it: the proving key holds the committed table, and
    /// nothing reads the trace again.
    fn release_preprocessed(&mut self) {
        let bits = match self {
            Self::Ledger(air) => &mut air.preprocessed,
            Self::MemoryConst(air) => &mut air.preprocessed,
            Self::MemoryVar(air) => &mut air.preprocessed,
            Self::BaseAlu(air) => &mut air.preprocessed,
            Self::ExtAlu(air) => &mut air.preprocessed,
            Self::Select(air) => &mut air.preprocessed,
            Self::Ext2Felts(air) => &mut air.preprocessed,
            Self::PrefixSum(air) => &mut air.preprocessed,
            Self::Blake3Io(air) => &mut air.preprocessed,
            Self::Blake3Round(air) => &mut air.preprocessed,
            Self::Limbs(air) => &mut air.preprocessed,
            Self::PublicValues(air) => &mut air.preprocessed,
            Self::Mul8(air) => &mut air.preprocessed,
            Self::Mul(_) => return,
        };
        *bits = Vec::new();
    }

    /// Pad the table with zero rows up to `2^log_height`, when it is lower:
    /// a zero row is what every table holds past its program, so the
    /// padded table holds the same program at the height a floor fixes.
    fn raise(&mut self, log_height: usize) {
        let (height, preprocessed) = match self {
            Self::Ledger(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::MemoryConst(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::MemoryVar(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::BaseAlu(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::ExtAlu(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::Select(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::Ext2Felts(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::PrefixSum(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::Blake3Io(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::Blake3Round(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::Limbs(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::PublicValues(air) => (&mut air.log_height, Some(&mut air.preprocessed)),
            Self::Mul(air) => (&mut air.log_height, None),
            Self::Mul8(_) => return,
        };
        if log_height <= *height {
            return;
        }
        if let Some(bits) = preprocessed {
            let width = bits.len() >> *height;
            bits.resize(width << log_height, 0);
        }
        *height = log_height;
    }

    /// The log height of the table.
    #[must_use]
    pub fn log_height(&self) -> usize {
        match self {
            Self::Ledger(air) => air.log_height(),
            Self::MemoryConst(air) => air.log_height(),
            Self::MemoryVar(air) => air.log_height(),
            Self::BaseAlu(air) => air.log_height(),
            Self::ExtAlu(air) => air.log_height(),
            Self::Select(air) => air.log_height(),
            Self::Ext2Felts(air) => air.log_height(),
            Self::PrefixSum(air) => air.log_height(),
            Self::Blake3Io(air) => air.log_height(),
            Self::Blake3Round(air) => air.log_height(),
            Self::Limbs(air) => air.log_height(),
            Self::PublicValues(air) => air.log_height(),
            Self::Mul(air) => air.log_height(),
            Self::Mul8(air) => air.log_height(),
        }
    }

    /// The name of the table.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Ledger(_) => "Ledger",
            Self::MemoryConst(_) => "MemoryConst",
            Self::MemoryVar(_) => "MemoryVar",
            Self::BaseAlu(_) => "BaseAlu",
            Self::ExtAlu(air) => air.name(),
            Self::Select(_) => "Select",
            Self::Ext2Felts(_) => "Ext2Felts",
            Self::PrefixSum(_) => "PrefixSum",
            Self::Blake3Io(_) => "Blake3Io",
            Self::Blake3Round(_) => "Blake3Round",
            Self::Limbs(_) => "Limbs",
            Self::PublicValues(_) => "PublicValues",
            Self::Mul(_) => "Mul",
            Self::Mul8(_) => "Mul8",
        }
    }

    /// The writes `(address, reads)` of the table that are read, in order.
    fn writes(&self) -> Vec<(u32, u32)> {
        match self {
            Self::Ledger(_) => Vec::new(),
            Self::MemoryConst(air) => air.writes().to_vec(),
            Self::MemoryVar(air) => air.writes(),
            Self::BaseAlu(air) => air.writes(),
            Self::ExtAlu(air) => air.writes(),
            Self::Select(air) => air.writes(),
            Self::Ext2Felts(air) => air.writes(),
            Self::PrefixSum(air) => air.writes(),
            Self::Blake3Io(air) => air.writes(),
            Self::Limbs(air) => air.writes(),
            Self::Blake3Round(_) | Self::PublicValues(_) | Self::Mul(_) | Self::Mul8(_) => {
                Vec::new()
            }
        }
    }

    /// How many products the table asks for, fixed by the program.
    fn mul_request_count(&self) -> usize {
        match self {
            Self::BaseAlu(air) => air.mul_request_count(),
            Self::ExtAlu(air) => air.mul_request_count(),
            Self::PrefixSum(air) => air.mul_request_count(),
            _ => 0,
        }
    }

    /// The products the table asks the multiply table for.
    fn mul_requests(&self, record: &ExecutionRecord<KoalaBear>) -> Vec<(u32, u32)> {
        match self {
            Self::BaseAlu(air) => air.mul_requests(record),
            Self::ExtAlu(air) => air.mul_requests(record),
            Self::PrefixSum(air) => air.mul_requests(record),
            _ => Vec::new(),
        }
    }

    /// The values of [`Self::writes`], in order.
    fn written_values(&self, record: &ExecutionRecord<KoalaBear>) -> Vec<Cell> {
        match self {
            Self::Ledger(_) => Vec::new(),
            Self::MemoryConst(air) => air.written_values(),
            Self::MemoryVar(air) => air.written_values(record),
            Self::BaseAlu(air) => air.written_values(record),
            Self::ExtAlu(air) => air.written_values(record),
            Self::Select(air) => air.written_values(record),
            Self::Ext2Felts(air) => air.written_values(record),
            Self::PrefixSum(air) => air.written_values(record),
            Self::Blake3Io(air) => air.written_values(record),
            Self::Limbs(air) => air.written_values(record),
            Self::Blake3Round(_) | Self::PublicValues(_) | Self::Mul(_) | Self::Mul8(_) => {
                Vec::new()
            }
        }
    }

    /// The witness of the table for `record`, the ledger's being the
    /// written values and the multiply table's the products asked for.
    fn main_table(
        &self,
        record: &ExecutionRecord<KoalaBear>,
        written: &[Cell],
        requests: &[(u32, u32)],
    ) -> Table<F> {
        match self {
            Self::Ledger(air) => air.main_table(written),
            Self::MemoryConst(air) => air.main_table(),
            Self::MemoryVar(air) => air.main_table(record),
            Self::BaseAlu(air) => air.main_table(record),
            Self::ExtAlu(air) => air.main_table(record),
            Self::Select(air) => air.main_table(record),
            Self::Ext2Felts(air) => air.main_table(record),
            Self::PrefixSum(air) => air.main_table(record),
            Self::Blake3Io(air) => air.main_table(record),
            Self::Blake3Round(air) => air.main_table(record),
            Self::Limbs(air) => air.main_table(record),
            Self::PublicValues(air) => air.main_table(record),
            Self::Mul(air) => air.main_table(requests),
            Self::Mul8(air) => air.main_table(),
        }
    }
}

impl<X: Field> BaseAir<X> for RecursionAir {
    /// The table's width padded by [`bits::padded_width`].
    fn width(&self) -> usize {
        bits::padded_width(match self {
            Self::Ledger(air) => BaseAir::<X>::width(air),
            Self::MemoryConst(air) => BaseAir::<X>::width(air),
            Self::MemoryVar(air) => BaseAir::<X>::width(air),
            Self::BaseAlu(air) => BaseAir::<X>::width(air),
            Self::ExtAlu(air) => BaseAir::<X>::width(air),
            Self::Select(air) => BaseAir::<X>::width(air),
            Self::Ext2Felts(air) => BaseAir::<X>::width(air),
            Self::PrefixSum(air) => BaseAir::<X>::width(air),
            Self::Blake3Io(air) => BaseAir::<X>::width(air),
            Self::Blake3Round(air) => BaseAir::<X>::width(air),
            Self::Limbs(air) => BaseAir::<X>::width(air),
            Self::PublicValues(air) => BaseAir::<X>::width(air),
            Self::Mul(air) => BaseAir::<X>::width(air),
            Self::Mul8(air) => BaseAir::<X>::width(air),
        })
    }

    /// The table's preprocessed width padded by [`bits::padded_width`].
    fn preprocessed_width(&self) -> usize {
        bits::padded_width(match self {
            Self::Ledger(air) => BaseAir::<X>::preprocessed_width(air),
            Self::MemoryConst(air) => BaseAir::<X>::preprocessed_width(air),
            Self::MemoryVar(air) => BaseAir::<X>::preprocessed_width(air),
            Self::BaseAlu(air) => BaseAir::<X>::preprocessed_width(air),
            Self::ExtAlu(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Select(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Ext2Felts(air) => BaseAir::<X>::preprocessed_width(air),
            Self::PrefixSum(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Blake3Io(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Blake3Round(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Limbs(air) => BaseAir::<X>::preprocessed_width(air),
            Self::PublicValues(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Mul(air) => BaseAir::<X>::preprocessed_width(air),
            Self::Mul8(air) => BaseAir::<X>::preprocessed_width(air),
        })
    }

    fn num_public_values(&self) -> usize {
        match self {
            Self::PublicValues(air) => BaseAir::<X>::num_public_values(air),
            _ => 0,
        }
    }

    /// Only the ledger reads a row ahead; every other table opens its
    /// columns at one point.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Ledger(air) => BaseAir::<X>::main_next_row_columns(air),
            _ => Vec::new(),
        }
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Ledger(air) => BaseAir::<X>::preprocessed_next_row_columns(air),
            _ => Vec::new(),
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<X>> {
        match self {
            Self::Ledger(air) => air.preprocessed_trace(),
            Self::MemoryConst(air) => air.preprocessed_trace(),
            Self::MemoryVar(air) => air.preprocessed_trace(),
            Self::BaseAlu(air) => air.preprocessed_trace(),
            Self::ExtAlu(air) => air.preprocessed_trace(),
            Self::Select(air) => air.preprocessed_trace(),
            Self::Ext2Felts(air) => air.preprocessed_trace(),
            Self::PrefixSum(air) => air.preprocessed_trace(),
            Self::Blake3Io(air) => air.preprocessed_trace(),
            Self::Blake3Round(air) => air.preprocessed_trace(),
            Self::Limbs(air) => air.preprocessed_trace(),
            Self::PublicValues(air) => air.preprocessed_trace(),
            Self::Mul(air) => air.preprocessed_trace(),
            Self::Mul8(air) => air.preprocessed_trace(),
        }
    }
}

impl<AB: MachineBuilder<F: BinaryBase>> Air<AB> for RecursionAir {
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Ledger(air) => air.eval(builder),
            Self::MemoryConst(air) => air.eval(builder),
            Self::MemoryVar(air) => air.eval(builder),
            Self::BaseAlu(air) => air.eval(builder),
            Self::ExtAlu(air) => air.eval(builder),
            Self::Select(air) => air.eval(builder),
            Self::Ext2Felts(air) => air.eval(builder),
            Self::PrefixSum(air) => air.eval(builder),
            Self::Blake3Io(air) => air.eval(builder),
            Self::Blake3Round(air) => air.eval(builder),
            Self::Limbs(air) => air.eval(builder),
            Self::PublicValues(air) => air.eval(builder),
            Self::Mul(air) => air.eval(builder),
            Self::Mul8(air) => air.eval(builder),
        }
    }
}

/// Why a machine cannot be built or run.
#[derive(Debug)]
pub enum MachineError {
    /// The program uses an instruction the machine has no table for.
    Unsupported(&'static str),
    /// The configuration cannot be built.
    Config(MachineConfigError),
    /// The keys cannot be built.
    Setup(ProvingError<PcsProverError<MachineConfig>>),
    /// Proving failed.
    Prove(ProvingError<PcsProverError<MachineConfig>>),
    /// Verification failed.
    Verify(VerificationError<PcsError<MachineConfig>>),
    /// The machine was built to verify, and holds no proving key.
    NoProvingKey,
    /// No leaf class covers the program's tables.
    NoLeafClass,
}

impl core::fmt::Display for MachineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "the binary machine has no table for {what}"),
            Self::Config(error) => write!(f, "machine configuration: {error}"),
            Self::Setup(error) => write!(f, "machine setup: {error:?}"),
            Self::Prove(error) => write!(f, "machine proving: {error:?}"),
            Self::Verify(error) => write!(f, "machine verification: {error:?}"),
            Self::NoProvingKey => write!(f, "the machine was built to verify, not to prove"),
            Self::NoLeafClass => write!(f, "no leaf class covers the program's tables"),
        }
    }
}

impl std::error::Error for MachineError {}

/// The shapes of the main and preprocessed tables of `airs`, in order.
fn shapes(airs: &[RecursionAir]) -> (Vec<TableShape>, Vec<TableShape>) {
    let main = airs
        .iter()
        .map(|air| TableShape::new(air.log_height(), BaseAir::<F>::width(air)))
        .collect();
    let preprocessed = airs
        .iter()
        .filter(|air| BaseAir::<F>::preprocessed_width(*air) > 0)
        .map(|air| TableShape::new(air.log_height(), BaseAir::<F>::preprocessed_width(air)))
        .collect();
    (main, preprocessed)
}

/// A program, the digest it commits to and a proof of one of its
/// executions: what a stage verifying the proof needs.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ProvedProgram {
    pub program: RecursionProgram<KoalaBear>,
    pub digest: [u32; DIGEST_SIZE],
    /// The public values the digest is of, as canonical elements.
    pub public_values: Vec<u32>,
    pub proof: MachineProof,
}

impl ProvedProgram {
    /// The bytes of the triple.
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// The triple of `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// The machine of one program: its tables, their configuration and keys.
pub struct RecursionMachine {
    airs: Vec<RecursionAir>,
    config: MachineConfig,
    /// The proving key, which holds the preprocessed commitment's prover
    /// data; a machine built to verify drops it.
    pk: Option<ProvingKey<MachineConfig>>,
    vk: VerifyingKey<MachineConfig>,
}

impl RecursionMachine {
    /// The machine of `program` under `schedule`, keeping only what a
    /// verifier reads: the tables, the configuration and the verifying key.
    pub fn verifier(
        program: &RecursionProgram<KoalaBear>,
        schedule: &BinarySchedule,
    ) -> Result<Self, MachineError> {
        Self::verifier_with_floor(program, schedule, &[])
    }

    /// [`Self::verifier`] with every table at least as tall as `floor` names.
    pub fn verifier_with_floor(
        program: &RecursionProgram<KoalaBear>,
        schedule: &BinarySchedule,
        floor: &[(&str, usize)],
    ) -> Result<Self, MachineError> {
        let mut machine = Self::new_with_floor(program, schedule, floor)?;
        machine.pk = None;
        Ok(machine)
    }

    /// Drop the proving key, keeping what a verifier reads.
    pub fn drop_proving_key(&mut self) {
        self.pk = None;
    }

    /// The machine of `program` under `schedule`.
    pub fn new(
        program: &RecursionProgram<KoalaBear>,
        schedule: &BinarySchedule,
    ) -> Result<Self, MachineError> {
        Self::new_with_floor(program, schedule, &[])
    }

    /// The log height and committed width of each table of `program`'s
    /// machine, by name, with no key built.
    pub fn table_shapes(
        program: &RecursionProgram<KoalaBear>,
    ) -> Result<Vec<(&'static str, usize, usize)>, MachineError> {
        Ok(Self::tables(program)?
            .iter()
            .map(|air| (air.name(), air.log_height(), BaseAir::<F>::width(air)))
            .collect())
    }

    /// The log height of each table of `program`'s machine, by name, with no
    /// key built.
    pub fn table_heights(
        program: &RecursionProgram<KoalaBear>,
    ) -> Result<Vec<(&'static str, usize)>, MachineError> {
        Ok(Self::tables(program)?.iter().map(|air| (air.name(), air.log_height())).collect())
    }

    /// The machine of `program` under `schedule`, every table at least as
    /// tall as `floor` names it: programs of one shape class then make
    /// machines of one shape, which one verifier program reads.
    pub fn new_with_floor(
        program: &RecursionProgram<KoalaBear>,
        schedule: &BinarySchedule,
        floor: &[(&str, usize)],
    ) -> Result<Self, MachineError> {
        let mut airs = Self::tables(program)?;
        for air in &mut airs {
            if let Some(&(_, log_height)) = floor.iter().find(|(name, _)| *name == air.name()) {
                air.raise(log_height);
            }
        }
        let (main_shapes, preprocessed_shapes) = shapes(&airs);
        let config = MachineConfig::new(&main_shapes, &preprocessed_shapes, schedule)
            .map_err(MachineError::Config)?;
        let refs: Vec<&RecursionAir> = airs.iter().collect();
        let (pk, vk) = setup(&config, &refs, &mut challenger()).map_err(MachineError::Setup)?;
        airs.iter_mut().for_each(RecursionAir::release_preprocessed);
        Ok(Self { airs, config, pk: Some(pk), vk })
    }

    /// The tables of `program`'s machine.
    fn tables(program: &RecursionProgram<KoalaBear>) -> Result<Vec<RecursionAir>, MachineError> {
        for instruction in program.iter_instructions() {
            let unsupported = match instruction {
                Instruction::BaseAlu(_)
                | Instruction::ExtAlu(_)
                | Instruction::Select(_)
                | Instruction::CommitPublicValues(_)
                | Instruction::Mem(_)
                | Instruction::Hint(_)
                | Instruction::HintBits(_)
                | Instruction::HintExt2Felts(_)
                | Instruction::Blake3Compress(_)
                | Instruction::FeltLimbs(_)
                | Instruction::Ext2Felts(_)
                | Instruction::PrefixSumChecks(_)
                | Instruction::Print(_) => continue,
                Instruction::Poseidon2(_) => "Poseidon2",
            };
            return Err(MachineError::Unsupported(unsupported));
        }
        let compressions = std::sync::Arc::new(Compressions::new(program));
        let tables = vec![
            RecursionAir::MemoryConst(MemoryConstAir::new(program)),
            RecursionAir::MemoryVar(MemoryVarAir::new(program)),
            RecursionAir::BaseAlu(BaseAluAir::new(program)),
            RecursionAir::ExtAlu(ExtAluAir::new(program, ExtAluKind::Add)),
            RecursionAir::ExtAlu(ExtAluAir::new(program, ExtAluKind::Mul)),
            RecursionAir::Select(SelectAir::new(program)),
            RecursionAir::Ext2Felts(Ext2FeltsAir::new(program)),
            RecursionAir::PrefixSum(PrefixSumAir::new(program)),
            RecursionAir::Blake3Io(Blake3IoAir::new(compressions.clone())),
            RecursionAir::Blake3Round(Blake3RoundAir::new(compressions)),
            RecursionAir::Limbs(LimbsAir::new(program)),
            RecursionAir::PublicValues(PublicValuesAir::new(program)),
        ];
        let writes: Vec<(u32, u32)> = tables.iter().flat_map(RecursionAir::writes).collect();
        let products = tables.iter().map(RecursionAir::mul_request_count).sum();
        let mut airs = vec![RecursionAir::Ledger(LedgerAir::new(&writes))];
        airs.extend(tables);
        airs.push(RecursionAir::Mul(MulAir::new(products)));
        airs.push(RecursionAir::Mul8(Mul8Air::new()));
        Ok(airs)
    }

    /// The tables of the machine.
    #[must_use]
    pub fn airs(&self) -> &[RecursionAir] {
        &self.airs
    }

    /// The stage's public values of a program committing `digest`.
    pub fn public_values(digest: &[u32; DIGEST_SIZE]) -> [F; DIGEST_SIZE] {
        digest.map(public_value)
    }

    /// The public values of `air` given the program's `public` ones.
    fn public_of<'a>(air: &RecursionAir, public: &'a [F; DIGEST_SIZE]) -> &'a [F] {
        match air {
            RecursionAir::PublicValues(_) => public,
            _ => &[],
        }
    }

    /// Prove `record`, an execution of the machine's program.
    pub fn prove(&self, record: &ExecutionRecord<KoalaBear>) -> Result<MachineProof, MachineError> {
        self.prove_on(record, &HostProver)
    }

    /// [`Self::prove`] on `backend`: the same transcript and the same proof.
    ///
    /// # Errors
    /// As [`Self::prove`].
    pub fn prove_on(
        &self,
        record: &ExecutionRecord<KoalaBear>,
        backend: &dyn StageBackend,
    ) -> Result<MachineProof, MachineError> {
        let pk = self.pk.as_ref().ok_or(MachineError::NoProvingKey)?;
        let started = std::time::Instant::now();
        let (written, requests): (Vec<Cell>, Vec<(u32, u32)>) = join(
            || self.airs.par_iter().flat_map_iter(|air| air.written_values(record)).collect(),
            || self.airs.par_iter().flat_map_iter(|air| air.mul_requests(record)).collect(),
        );
        let public = Self::public_values(&PublicValuesAir::digest(record));
        let tables: Vec<Table<F>> = self
            .airs
            .par_iter()
            .map(|air| {
                let started = std::time::Instant::now();
                let table = air.main_table(record, &written, &requests);
                tracing::debug!(
                    "binary main table {}: {:.2} s",
                    air.name(),
                    started.elapsed().as_secs_f64()
                );
                table
            })
            .collect();
        tracing::info!("binary main tables in {:.1} s", started.elapsed().as_secs_f64());
        let instances = ProverInstances::new(
            self.airs
                .iter()
                .zip(tables)
                .map(|(air, table)| {
                    ProverInstance::new(air, table, pk, Self::public_of(air, &public))
                })
                .collect(),
        );
        backend.bind();
        let proof = if let Some(device) = backend.zerocheck_device() {
            prove_on::<_, _, DeviceBackend<F, F>, _>(
                &self.config,
                instances,
                0,
                &mut backend.challenger(),
                &DeviceBackend(device),
                backend,
            )
        } else if p3_binary_field::poly_basis::HAS_HARDWARE_CLMUL {
            prove_on::<_, _, ReprBackend<BinaryField2, Ghash128, true>, _>(
                &self.config,
                instances,
                0,
                &mut backend.challenger(),
                &ReprBackend::default(),
                backend,
            )
        } else {
            prove_on::<_, _, SubfieldBackend<BinaryField2>, _>(
                &self.config,
                instances,
                0,
                &mut backend.challenger(),
                &SubfieldBackend::default(),
                backend,
            )
        };
        proof.map_err(MachineError::Prove)
    }

    /// The configuration the machine proves under.
    #[must_use]
    pub const fn config(&self) -> &MachineConfig {
        &self.config
    }

    /// The shapes of the machine's main and preprocessed tables, which fix
    /// its configuration.
    #[must_use]
    pub fn shapes(&self) -> (Vec<TableShape>, Vec<TableShape>) {
        shapes(&self.airs)
    }

    /// The machine's verifying key.
    #[must_use]
    pub const fn verifying_key(&self) -> &VerifyingKey<MachineConfig> {
        &self.vk
    }

    /// The verifier's statement under any configuration of the machine: each
    /// table at its height under `vk`, the public values table given `public`.
    #[must_use]
    pub fn verifier_instances<'a, C: MultiStarkConfig>(
        &'a self,
        vk: &'a VerifyingKey<C>,
        public: &'a [C::Val; DIGEST_SIZE],
    ) -> VerifierInstances<'a, C, RecursionAir> {
        VerifierInstances::new(
            self.airs
                .iter()
                .map(|air| {
                    let public_values: &[C::Val] = match air {
                        RecursionAir::PublicValues(_) => public,
                        _ => &[],
                    };
                    VerifierInstance::new(air, vk, air.log_height(), public_values)
                })
                .collect(),
        )
    }

    /// Verify `proof` as a proof of an execution of the machine's program
    /// committing `digest`.
    pub fn verify(
        &self,
        proof: &MachineProof,
        digest: &[u32; DIGEST_SIZE],
    ) -> Result<(), MachineError> {
        let public = Self::public_values(digest);
        let instances = self.verifier_instances(&self.vk, &public);
        verify(&self.config, instances, proof, 0, &mut challenger()).map_err(MachineError::Verify)
    }
}

#[cfg(test)]
mod tests {
    use core::array;
    use core::borrow::Borrow;
    use std::sync::Arc;

    use zkm_recursion_core::air::{RecursionPublicValues, RECURSIVE_PROOF_NUM_PV_ELTS};

    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_field::BasedVectorSpace;
    use p3_field::PrimeCharacteristicRing;
    use p3_field::PrimeField32;
    use p3_koala_bear::Poseidon2InternalLayerKoalaBear;
    use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
    use zkm_pcs::StarkGenericConfig;
    use zkm_recursion_core::runtime::instruction as instr;
    use zkm_recursion_core::{BaseAluOpcode, ExtAluOpcode, MemAccessKind, RawProgram, Runtime};

    use super::*;

    type EF = <KoalaBearPoseidon2 as StarkGenericConfig>::Challenge;
    const _: () = assert!(
        core::mem::size_of::<EF>()
            == core::mem::size_of::<QuinticTrinomialExtensionField<KoalaBear>>()
    );

    /// Deterministic elements below `p`.
    fn elements(n: usize) -> Vec<KoalaBear> {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        (0..n)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                KoalaBear::from_u64(state >> 33)
            })
            .collect()
    }

    /// `n` groups of the four operations on constants, each result checked
    /// against the expected constant.
    fn four_ops_program(n: usize) -> RecursionProgram<KoalaBear> {
        let values = elements(2 * n);
        let mut addr = 0u32;
        let instructions = (0..n)
            .flat_map(|i| {
                let in2 =
                    if values[2 * i + 1].is_zero() { KoalaBear::ONE } else { values[2 * i + 1] };
                let quotient = values[2 * i];
                let in1 = in2 * quotient;
                let a: Vec<u32> = (0..6).map(|x| x + addr).collect();
                addr += 6;
                [
                    instr::mem_single(MemAccessKind::Write, 4, a[0], in1),
                    instr::mem_single(MemAccessKind::Write, 4, a[1], in2),
                    instr::base_alu(BaseAluOpcode::AddF, 1, a[2], a[0], a[1]),
                    instr::mem_single(MemAccessKind::Read, 1, a[2], in1 + in2),
                    instr::base_alu(BaseAluOpcode::SubF, 1, a[3], a[0], a[1]),
                    instr::mem_single(MemAccessKind::Read, 1, a[3], in1 - in2),
                    instr::base_alu(BaseAluOpcode::MulF, 1, a[4], a[0], a[1]),
                    instr::mem_single(MemAccessKind::Read, 1, a[4], in1 * in2),
                    instr::base_alu(BaseAluOpcode::DivF, 1, a[5], a[0], a[1]),
                    instr::mem_single(MemAccessKind::Read, 1, a[5], quotient),
                ]
            })
            .collect::<Vec<_>>();
        let mut instructions = instructions;
        instructions.extend(commit(addr, [KoalaBear::ZERO; DIGEST_SIZE]));
        let mut program =
            RecursionProgram::new(RawProgram::from_linear(instructions), 0, Vec::new(), None);
        program.total_memory = program.computed_total_memory();
        program
    }

    /// `n` compressions of constant limbs, each output limb checked against
    /// the reference.
    fn blake3_program(n: usize) -> RecursionProgram<KoalaBear> {
        blake3_program_committing(n, [KoalaBear::ZERO; DIGEST_SIZE])
    }

    /// [`blake3_program`] committing a nonzero digest.
    fn blake3_program_with_digest(n: usize) -> RecursionProgram<KoalaBear> {
        blake3_program_committing(n, array::from_fn(|i| KoalaBear::from_u32(i as u32 + 1)))
    }

    fn blake3_program_committing(
        n: usize,
        digest: [KoalaBear; DIGEST_SIZE],
    ) -> RecursionProgram<KoalaBear> {
        use zkm_recursion_core::runtime::blake3::{compress, CHUNK_END, CHUNK_START, ROOT};
        let values = elements(24 * n);
        let mut addr = 0u32;
        let mut instructions = Vec::new();
        for i in 0..n {
            let words: [u32; 24] = array::from_fn(|k| values[24 * i + k].as_canonical_u32());
            let cv: [u32; 8] = array::from_fn(|k| words[k]);
            let block: [u32; 16] = array::from_fn(|k| words[8 + k]);
            let (block_len, flags) = (64u32, CHUNK_START | CHUNK_END | ROOT);
            let output = compress(&cv, &block, 0, block_len, flags);
            let limb = |w: u32, h: usize| KoalaBear::from_u32((w >> (16 * h)) & 0xffff);
            let cv_addrs: [u32; 16] = array::from_fn(|k| addr + k as u32);
            let block_addrs: [u32; 32] = array::from_fn(|k| addr + 16 + k as u32);
            let out_addrs: [u32; 16] = array::from_fn(|k| addr + 48 + k as u32);
            addr += 64;
            for k in 0..16 {
                instructions.push(instr::mem_single(
                    MemAccessKind::Write,
                    1,
                    cv_addrs[k],
                    limb(cv[k / 2], k % 2),
                ));
            }
            for k in 0..32 {
                instructions.push(instr::mem_single(
                    MemAccessKind::Write,
                    1,
                    block_addrs[k],
                    limb(block[k / 2], k % 2),
                ));
            }
            instructions.push(instr::blake3_compress(
                [1; 16],
                out_addrs,
                cv_addrs,
                block_addrs,
                0,
                block_len,
                flags,
            ));
            for k in 0..16 {
                instructions.push(instr::mem_single(
                    MemAccessKind::Read,
                    1,
                    out_addrs[k],
                    limb(output[k / 2], k % 2),
                ));
            }
        }
        instructions.extend(commit(addr, digest));
        let mut program =
            RecursionProgram::new(RawProgram::from_linear(instructions), 0, Vec::new(), None);
        program.total_memory = program.computed_total_memory();
        program
    }

    /// Blake3 compressions prove through the real runtime, and a record
    /// with a changed output limb does not.
    #[test]
    fn blake3_proves_and_tampering_fails() {
        let program = Arc::new(blake3_program(3));
        let record = run(&program);
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        for air in machine.airs() {
            println!(
                "{}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                BaseAir::<F>::width(air)
            );
        }
        let started = std::time::Instant::now();
        let proof = machine.prove(&record).expect("the execution proves");
        println!(
            "blake3 x3: {} proof bytes, prove {:.1} s",
            postcard::to_allocvec(&proof).expect("a proof serializes").len(),
            started.elapsed().as_secs_f64()
        );
        print_breakdown(&proof);
        let digest = PublicValuesAir::digest(&record);
        machine.verify(&proof, &digest).expect("the execution verifies");

        let mut wrong_output = record;
        wrong_output.blake3_compress_events[0].io.output[3] += KoalaBear::ONE;
        let rejected = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            machine.prove(&wrong_output)
        })) {
            Err(_) | Ok(Err(_)) => true,
            Ok(Ok(proof)) => machine.verify(&proof, &digest).is_err(),
        };
        assert!(rejected, "a changed output must not verify");
    }

    /// `n` limb decompositions of constants, each limb checked against the
    /// reference.
    fn limbs_program(n: usize) -> RecursionProgram<KoalaBear> {
        let values = elements(n);
        let mut addr = 0u32;
        let mut instructions = Vec::new();
        for value in values {
            let word = value.as_canonical_u32();
            let limbs = [KoalaBear::from_u32(word & 0xffff), KoalaBear::from_u32(word >> 16)];
            let input = addr;
            let outputs = [addr + 1, addr + 2];
            addr += 3;
            instructions.push(instr::mem_single(MemAccessKind::Write, 1, input, value));
            instructions.push(instr::felt_limbs([1, 1], outputs, input));
            for k in 0..2 {
                instructions.push(instr::mem_single(MemAccessKind::Read, 1, outputs[k], limbs[k]));
            }
        }
        instructions.extend(commit(addr, [KoalaBear::ZERO; DIGEST_SIZE]));
        let mut program =
            RecursionProgram::new(RawProgram::from_linear(instructions), 0, Vec::new(), None);
        program.total_memory = program.computed_total_memory();
        program
    }

    /// Limb decompositions prove through the real runtime, and a record
    /// with a changed limb does not.
    #[test]
    fn limbs_prove_and_tampering_fails() {
        let program = Arc::new(limbs_program(50));
        let record = run(&program);
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        let proof = machine.prove(&record).expect("the execution proves");
        let digest = PublicValuesAir::digest(&record);
        machine.verify(&proof, &digest).expect("the execution verifies");

        let mut wrong_limb = record;
        wrong_limb.felt_limbs_events[7].output[1] += KoalaBear::ONE;
        let rejected = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            machine.prove(&wrong_limb)
        })) {
            Err(_) | Ok(Err(_)) => true,
            Ok(Ok(proof)) => machine.verify(&proof, &digest).is_err(),
        };
        assert!(rejected, "a changed limb must not verify");
    }

    fn print_breakdown(proof: &MachineProof) {
        for (label, bytes) in crate::config::proof_breakdown(proof) {
            println!("  {label}: {bytes} bytes");
        }
    }

    /// `n` groups of the four extension operations and a select on each
    /// value of the bit, each result checked against the expected constant.
    fn ext_and_select_program(n: usize) -> RecursionProgram<KoalaBear> {
        let values = elements(10 * n);
        let mut addr = 0u32;
        let instructions = (0..n)
            .flat_map(|i| {
                let coefficients = |offset: usize| -> EF {
                    EF::from_basis_coefficients_fn(|k| values[10 * i + offset + k])
                };
                let quotient = coefficients(0);
                let in2 = {
                    let in2 = coefficients(5);
                    if in2.is_zero() {
                        EF::ONE
                    } else {
                        in2
                    }
                };
                let in1 = in2 * quotient;
                let bit = KoalaBear::from_bool(i % 2 == 1);
                let (f1, f2) = (values[10 * i], values[10 * i + 1]);
                let (o1, o2) = if i % 2 == 1 { (f2, f1) } else { (f1, f2) };
                let a: Vec<u32> = (0..13).map(|x| x + addr).collect();
                addr += 13;
                [
                    instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Write, 4, a[0], in1),
                    instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Write, 4, a[1], in2),
                    instr::ext_alu(ExtAluOpcode::AddE, 1, a[2], a[0], a[1]),
                    instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Read, 1, a[2], in1 + in2),
                    instr::ext_alu(ExtAluOpcode::SubE, 1, a[3], a[0], a[1]),
                    instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Read, 1, a[3], in1 - in2),
                    instr::ext_alu(ExtAluOpcode::MulE, 1, a[4], a[0], a[1]),
                    instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Read, 1, a[4], in1 * in2),
                    instr::ext_alu(ExtAluOpcode::DivE, 1, a[5], a[0], a[1]),
                    instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Read, 1, a[5], quotient),
                    instr::mem_single(MemAccessKind::Write, 1, a[6], bit),
                    instr::mem_single(MemAccessKind::Write, 1, a[7], f1),
                    instr::mem_single(MemAccessKind::Write, 1, a[8], f2),
                    instr::select(1, 1, a[6], a[9], a[10], a[7], a[8]),
                    instr::mem_single(MemAccessKind::Read, 1, a[9], o1),
                    instr::mem_single(MemAccessKind::Read, 1, a[10], o2),
                ]
            })
            .collect::<Vec<_>>();
        let mut instructions = instructions;
        instructions.extend(commit(addr, [KoalaBear::ZERO; DIGEST_SIZE]));
        let mut program =
            RecursionProgram::new(RawProgram::from_linear(instructions), 0, Vec::new(), None);
        program.total_memory = program.computed_total_memory();
        program
    }

    /// The instructions committing public values whose digest is `digest`,
    /// every other public value being zero, from address `base`.
    fn commit(base: u32, digest: [KoalaBear; DIGEST_SIZE]) -> Vec<Instruction<KoalaBear>> {
        let addrs: [u32; RECURSIVE_PROOF_NUM_PV_ELTS] = array::from_fn(|i| base + i as u32);
        let pv_addrs: &RecursionPublicValues<u32> = addrs.as_slice().borrow();
        let digest_addrs = pv_addrs.digest;
        let mut instructions: Vec<Instruction<KoalaBear>> = addrs
            .iter()
            .map(|&addr| {
                let word = digest_addrs.iter().position(|&d| d == addr);
                let value = word.map_or(KoalaBear::ZERO, |w| digest[w]);
                instr::mem_single(MemAccessKind::Write, u32::from(word.is_some()), addr, value)
            })
            .collect();
        instructions.push(instr::commit_public_values(pv_addrs));
        instructions
    }

    /// Print span timings when `RUST_LOG` asks for them.
    fn profile() {
        if std::env::var_os("RUST_LOG").is_some() {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
                .with_target(true)
                .try_init();
        }
    }

    fn run(program: &Arc<RecursionProgram<KoalaBear>>) -> ExecutionRecord<KoalaBear> {
        let mut runtime = Runtime::<KoalaBear, EF, Poseidon2InternalLayerKoalaBear<16>>::new(
            program.clone(),
            KoalaBearPoseidon2::new().perm,
        );
        runtime.run().expect("the program runs");
        runtime.record
    }

    /// The four base operations prove through the real runtime, and a
    /// record with one result or one operand changed does not.
    #[test]
    fn four_ops_prove_and_tampering_fails() {
        let program = Arc::new(four_ops_program(40));
        let record = run(&program);
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        for air in machine.airs() {
            println!(
                "{}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                BaseAir::<F>::width(air)
            );
        }
        let started = std::time::Instant::now();
        let proof = machine.prove(&record).expect("the execution proves");
        println!(
            "four ops x40: {} proof bytes, prove {:.1} s",
            postcard::to_allocvec(&proof).expect("a proof serializes").len(),
            started.elapsed().as_secs_f64()
        );
        let digest = PublicValuesAir::digest(&record);
        machine.verify(&proof, &digest).expect("the execution verifies");

        let mut wrong_result = record.clone();
        wrong_result.base_alu_events[0].out += KoalaBear::ONE;
        let rejected = match machine.prove(&wrong_result) {
            Err(_) => true,
            Ok(proof) => machine.verify(&proof, &digest).is_err(),
        };
        assert!(rejected, "a changed result must not verify");

        let mut wrong_operand = record;
        wrong_operand.base_alu_events[1].in1 += KoalaBear::ONE;
        let rejected = match machine.prove(&wrong_operand) {
            Err(_) => true,
            Ok(proof) => machine.verify(&proof, &digest).is_err(),
        };
        assert!(rejected, "a changed operand must not verify");
    }

    /// The extension operations and select prove through the real runtime,
    /// and a record with a swapped select output or a changed extension
    /// result does not.
    #[test]
    fn ext_and_select_prove_and_tampering_fails() {
        let program = Arc::new(ext_and_select_program(8));
        let record = run(&program);
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        for air in machine.airs() {
            println!(
                "{}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                BaseAir::<F>::width(air)
            );
        }
        let started = std::time::Instant::now();
        let proof = machine.prove(&record).expect("the execution proves");
        println!(
            "ext and select x8: {} proof bytes, prove {:.1} s",
            postcard::to_allocvec(&proof).expect("a proof serializes").len(),
            started.elapsed().as_secs_f64()
        );
        let digest = PublicValuesAir::digest(&record);
        machine.verify(&proof, &digest).expect("the execution verifies");

        let mut swapped = record.clone();
        let event = &mut swapped.select_events[0];
        core::mem::swap(&mut event.out1, &mut event.out2);
        let rejected = match machine.prove(&swapped) {
            Err(_) => true,
            Ok(proof) => machine.verify(&proof, &digest).is_err(),
        };
        assert!(rejected, "a swapped select output must not verify");

        let mut wrong_result = record;
        wrong_result.ext_alu_events[2].out.0[1] += KoalaBear::ONE;
        let rejected = match machine.prove(&wrong_result) {
            Err(_) => true,
            Ok(proof) => machine.verify(&proof, &digest).is_err(),
        };
        assert!(rejected, "a changed extension result must not verify");
    }

    /// `n` prefix-sum chains, `n` extension splits and one hinted split, each
    /// result read back against the host's value.
    fn leaf_ops_program(n: usize) -> RecursionProgram<KoalaBear> {
        use zkm_recursion_core::runtime::instruction::HintExt2FeltsInstr;
        use zkm_recursion_core::Address;

        let values = elements(72 * n + 5);
        let at = |a: u32| Address(KoalaBear::from_u32(a));
        let mut addr = 0u32;
        let mut instructions = Vec::new();
        for c in 0..n {
            let len = 2 + 2 * (c % 4);
            let bits: Vec<KoalaBear> = (0..len)
                .map(|i| KoalaBear::from_bool((values[72 * c + i].as_canonical_u32() & 1) == 1))
                .collect();
            let point: Vec<EF> = (0..len)
                .map(|i| EF::from_basis_coefficients_fn(|k| values[72 * c + 16 + 5 * i + k]))
                .collect();
            let mut acc = EF::ONE;
            let mut felt_acc = KoalaBear::ZERO;
            for (&b, &p) in bits.iter().zip(&point) {
                let prod = p * b;
                acc *= EF::ONE - b - p + prod + prod;
                felt_acc = b + felt_acc * KoalaBear::TWO;
            }
            let l = len as u32;
            let base = addr;
            addr += 4 * l + 2;
            for (i, &b) in bits.iter().enumerate() {
                instructions.push(instr::mem_single(MemAccessKind::Write, 1, base + i as u32, b));
            }
            for (i, &p) in point.iter().enumerate() {
                instructions.push(instr::mem_ext::<KoalaBear, EF>(
                    MemAccessKind::Write,
                    1,
                    base + l + i as u32,
                    p,
                ));
            }
            instructions.push(instr::mem_single(
                MemAccessKind::Write,
                1,
                base + 2 * l,
                KoalaBear::ZERO,
            ));
            instructions.push(instr::mem_ext::<KoalaBear, EF>(
                MemAccessKind::Write,
                1,
                base + 2 * l + 1,
                EF::ONE,
            ));
            let accs: Vec<u32> = (0..l).map(|i| base + 2 * l + 2 + i).collect();
            let faccs: Vec<u32> = (0..l).map(|i| base + 3 * l + 2 + i).collect();
            instructions.push(instr::prefix_sum_checks(
                vec![1u32; len],
                vec![1u32; len],
                (0..l).map(|i| base + i).collect(),
                (0..l).map(|i| base + l + i).collect(),
                base + 2 * l,
                base + 2 * l + 1,
                accs.clone(),
                faccs.clone(),
            ));
            instructions.push(instr::mem_ext::<KoalaBear, EF>(
                MemAccessKind::Read,
                1,
                accs[len - 1],
                acc,
            ));
            instructions.push(instr::mem_single(MemAccessKind::Read, 1, faccs[len - 1], felt_acc));

            let element = EF::from_basis_coefficients_fn(|k| values[72 * c + 56 + k]);
            let split: Vec<u32> = (0..5).map(|k| addr + 1 + k).collect();
            instructions.push(instr::mem_ext::<KoalaBear, EF>(
                MemAccessKind::Write,
                1,
                addr,
                element,
            ));
            instructions.push(Instruction::Ext2Felts(Box::new(HintExt2FeltsInstr {
                output_addrs_mults: array::from_fn(|k| (at(split[k]), KoalaBear::ONE)),
                input_addr: at(addr),
            })));
            for (k, &coefficient) in element.as_basis_coefficients_slice().iter().enumerate() {
                instructions.push(instr::mem_single(MemAccessKind::Read, 1, split[k], coefficient));
            }
            addr += 6;
        }

        let hinted = EF::from_basis_coefficients_fn(|k| values[72 * n + k]);
        let split: Vec<u32> = (0..5).map(|k| addr + 1 + k).collect();
        instructions.push(instr::mem_ext::<KoalaBear, EF>(MemAccessKind::Write, 0, addr, hinted));
        instructions.push(Instruction::HintExt2Felts(Box::new(HintExt2FeltsInstr {
            output_addrs_mults: array::from_fn(|k| (at(split[k]), KoalaBear::ONE)),
            input_addr: at(addr),
        })));
        for (k, &coefficient) in hinted.as_basis_coefficients_slice().iter().enumerate() {
            instructions.push(instr::mem_single(MemAccessKind::Read, 1, split[k], coefficient));
        }
        addr += 6;

        instructions.extend(commit(addr, [KoalaBear::ZERO; DIGEST_SIZE]));
        let mut program =
            RecursionProgram::new(RawProgram::from_linear(instructions), 0, Vec::new(), None);
        program.total_memory = program.computed_total_memory();
        program
    }

    /// Prefix-sum chains, extension splits and a curve hint prove through
    /// the real runtime, and a record with a changed Lagrange product, a
    /// changed Horner sum or a changed split does not.
    #[test]
    fn leaf_ops_prove_and_tampering_fails() {
        let program = Arc::new(leaf_ops_program(12));
        let record = run(&program);
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        let proof = machine.prove(&record).expect("the execution proves");
        let digest = PublicValuesAir::digest(&record);
        machine.verify(&proof, &digest).expect("the execution verifies");

        let rejects = |record: &ExecutionRecord<KoalaBear>| match machine.prove(record) {
            Err(_) => true,
            Ok(proof) => machine.verify(&proof, &digest).is_err(),
        };
        let mut wrong_product = record.clone();
        wrong_product.prefix_sum_checks_events[3].new_acc.0[2] += KoalaBear::ONE;
        assert!(rejects(&wrong_product), "a changed Lagrange product must not verify");
        let mut wrong_sum = record.clone();
        wrong_sum.prefix_sum_checks_events[5].new_field_acc += KoalaBear::ONE;
        assert!(rejects(&wrong_sum), "a changed Horner sum must not verify");
        let mut wrong_split = record;
        wrong_split.ext2felt_events[1].inner.0[3] += KoalaBear::ONE;
        assert!(rejects(&wrong_split), "a changed split must not verify");
    }

    /// Every table's main and preprocessed width, and the aligned column
    /// blocks each costs: one per power of two in the width.
    #[test]
    fn table_widths() {
        let program = Arc::new(leaf_ops_program(2));
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        let blocks = |w: usize| w.count_ones();
        for air in machine.airs() {
            let (main, prep) = (BaseAir::<F>::width(air), BaseAir::<F>::preprocessed_width(air));
            println!(
                "WIDTH {:>12} main {main:>5} ({} blocks) prep {prep:>4} ({} blocks)",
                air.name(),
                blocks(main),
                blocks(prep)
            );
        }
    }

    /// The extension and select program at the scale `ZIREN_BINARY_SCALE`
    /// groups, for measuring the prover; the proof is verified.
    #[test]
    #[ignore]
    fn scale_ext_and_select() {
        profile();
        let n: usize =
            std::env::var("ZIREN_BINARY_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1024);
        let program = Arc::new(ext_and_select_program(n));
        let record = run(&program);
        let started = std::time::Instant::now();
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        println!("machine setup {:.1} s", started.elapsed().as_secs_f64());
        for air in machine.airs() {
            println!(
                "{}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                BaseAir::<F>::width(air)
            );
        }
        let started = std::time::Instant::now();
        let proof = machine.prove(&record).expect("the execution proves");
        println!(
            "scale {n}: {} proof bytes, prove {:.1} s",
            postcard::to_allocvec(&proof).expect("a proof serializes").len(),
            started.elapsed().as_secs_f64()
        );
        print_breakdown(&proof);
        let started = std::time::Instant::now();
        machine.verify(&proof, &PublicValuesAir::digest(&record)).expect("the execution verifies");
        println!("verify {:.3} s", started.elapsed().as_secs_f64());
    }

    /// Compressions and the digest commitment prove through the real
    /// runtime; the proof does not verify against another digest, and a
    /// record with a changed compression output does not prove.
    #[test]
    fn blake3_and_public_values_prove_and_tampering_fails() {
        profile();
        let program = Arc::new(blake3_program_with_digest(3));
        let record = run(&program);
        let machine = RecursionMachine::new(&program, &BinarySchedule::default()).expect("machine");
        for air in machine.airs() {
            println!(
                "{}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                BaseAir::<F>::width(air)
            );
        }
        let started = std::time::Instant::now();
        let proof = machine.prove(&record).expect("the execution proves");
        println!(
            "blake3 with digest x3: {} proof bytes, prove {:.1} s",
            postcard::to_allocvec(&proof).expect("a proof serializes").len(),
            started.elapsed().as_secs_f64()
        );
        print_breakdown(&proof);
        let digest = PublicValuesAir::digest(&record);
        let started = std::time::Instant::now();
        machine.verify(&proof, &digest).expect("the execution verifies");
        println!("verify {:.3} s", started.elapsed().as_secs_f64());

        let mut other = digest;
        other[3] ^= 1;
        assert!(machine.verify(&proof, &other).is_err(), "another digest must not verify");

        let mut wrong_output = record;
        wrong_output.blake3_compress_events[1].io.output[5] += KoalaBear::ONE;
        let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match machine.prove(&wrong_output) {
                Err(_) => true,
                Ok(proof) => machine.verify(&proof, &digest).is_err(),
            }
        }))
        .unwrap_or(true);
        assert!(rejected, "a changed compression output must not verify");
    }
}
