//! Keccak-sponge **worker** AIR: four keccak-f rounds per row.
//!
//! The constraints only make the state bits and the row flags boolean, with at most one
//! flag.  That `out` is `state` after the row's four rounds is proved by the shard's
//! layer sumchecks ([`zkm_pcs::keccak_layers`]), which every verifier of a shard with this
//! chip runs.
//!
//! The rows of a permutation are chained on the `PrecompileChain` bus: row `i` RECEIVEs
//! the state at round `4i` and SENDs the state at round `4i + 4`.  The [`super::control`]
//! chip seeds round 0 (the absorbed block state) and drains round 24 (the permuted state).

use core::borrow::Borrow;

use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use zkm_core_executor::syscalls::SyscallCode;
use zkm_pcs::{
    air::AirLookup, keccak_layers::ROUNDS_PER_ROW, LookupKind, LookupScope, ZKMAirBuilder,
};

use super::{
    columns::{KeccakSpongeCols, NUM_KECCAK_SPONGE_COLS},
    KeccakSpongeChip, BITS_PER_LIMB,
};

/// Bus tag for the keccak round-chain bus (distinguishes it from the block-chain
/// bus, which shares `LookupKind::PrecompileChain`).
pub(crate) const KECCAK_BUS_ROUND: u32 = 0;
/// Bus tag for the keccak block-chain (sponge) bus.
pub(crate) const KECCAK_BUS_BLOCK: u32 = 1;

impl<F> BaseAir<F> for KeccakSpongeChip {
    fn width(&self) -> usize {
        NUM_KECCAK_SPONGE_COLS
    }
}

impl<AB> Air<AB> for KeccakSpongeChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &KeccakSpongeCols<AB::Var> = (*local).borrow();

        for bit in local.state.iter().chain(&local.flags) {
            builder.assert_bool(*bit);
        }
        let is_real: AB::Expr = local.flags.iter().map(|&flag| flag.into()).sum();
        builder.assert_bool(is_real.clone());

        let round: AB::Expr = local
            .flags
            .iter()
            .enumerate()
            .map(|(i, &flag)| AB::Expr::from_u32((ROUNDS_PER_ROW * i) as u32) * flag.into())
            .sum();
        let header = |round: AB::Expr| -> Vec<AB::Expr> {
            vec![
                AB::Expr::from_u32(SyscallCode::KECCAK_SPONGE.syscall_id()),
                AB::Expr::from_u32(KECCAK_BUS_ROUND),
                local.shard.into(),
                local.clk.into(),
                local.block.into(),
                round,
            ]
        };

        let mut recv = header(round.clone());
        recv.extend(local.state.as_chunks::<BITS_PER_LIMB>().0.iter().map(|bits| {
            bits.iter()
                .enumerate()
                .map(|(b, &bit)| AB::Expr::from_u32(1 << b) * bit.into())
                .sum::<AB::Expr>()
        }));
        builder.receive(
            AirLookup::new(recv, is_real.clone(), LookupKind::PrecompileChain),
            LookupScope::Local,
        );

        let mut send = header(round + AB::Expr::from_u32(ROUNDS_PER_ROW as u32));
        send.extend(local.out.iter().map(|&limb| limb.into()));
        builder
            .send(AirLookup::new(send, is_real, LookupKind::PrecompileChain), LookupScope::Local);
    }
}
