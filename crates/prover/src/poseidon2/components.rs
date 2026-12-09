use zkm_core_machine::mips::MipsAir;
use zkm_pcs::{CpuProver, MachineProver, StarkGenericConfig};

use crate::poseidon2::{
    CompressAir, CompressedSC, CoreSC, InnerSC, OuterSC, ShrinkAir, ShrinkSC, WrapAir,
};

pub trait ZKMProverComponents: Send + Sync {
    /// The prover for making Ziren core proofs.
    type CoreProver: MachineProver<CoreSC, MipsAir<<CoreSC as StarkGenericConfig>::Val>>
        + Send
        + Sync;

    /// The prover for making Ziren recursive proofs.
    type CompressProver: MachineProver<InnerSC, CompressAir<<InnerSC as StarkGenericConfig>::Val>>
        + Send
        + Sync;

    /// The prover for shrinking compressed proofs.
    type ShrinkProver: MachineProver<ShrinkSC, ShrinkAir<<ShrinkSC as StarkGenericConfig>::Val>>
        + Send
        + Sync;

    /// The prover for wrapping compressed proofs into SNARK-friendly field elements.
    type WrapProver: MachineProver<OuterSC, WrapAir<<OuterSC as StarkGenericConfig>::Val>>
        + Send
        + Sync;

    /// The prover of the root: the compress machine under the compress WHIR
    /// schedule ([`CompressedSC`]), used for the closing compose only.
    type RootProver: MachineProver<CompressedSC, CompressAir<<CompressedSC as StarkGenericConfig>::Val>>
        + Send
        + Sync;
}

pub struct DefaultProverComponents;

impl ZKMProverComponents for DefaultProverComponents {
    type CoreProver = CpuProver<CoreSC, MipsAir<<CoreSC as StarkGenericConfig>::Val>>;
    type CompressProver = CpuProver<InnerSC, CompressAir<<InnerSC as StarkGenericConfig>::Val>>;
    type ShrinkProver = CpuProver<ShrinkSC, ShrinkAir<<ShrinkSC as StarkGenericConfig>::Val>>;
    type WrapProver = CpuProver<OuterSC, WrapAir<<OuterSC as StarkGenericConfig>::Val>>;
    type RootProver =
        CpuProver<CompressedSC, CompressAir<<CompressedSC as StarkGenericConfig>::Val>>;
}
