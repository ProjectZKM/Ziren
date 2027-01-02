use std::marker::PhantomData;

use num::BigUint;
use typenum::Unsigned;
use zkm_curves::{
    params::NumWords,
    weierstrass::{FieldType, FpOpField},
};

use crate::{
    events::{Fp2MulEvent, PrecompileEvent},
    syscalls::{Syscall, SyscallCode, SyscallContext},
    ExecutionError,
};

pub struct Fp2MulSyscall<P> {
    _marker: PhantomData<P>,
}

impl<P> Fp2MulSyscall<P> {
    pub const fn new() -> Self {
        Self { _marker: PhantomData }
    }
}

impl<P: FpOpField> Syscall for Fp2MulSyscall<P> {
    fn execute(
        &self,
        rt: &mut SyscallContext,
        syscall_code: SyscallCode,
        arg1: u32,
        arg2: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        let clk = rt.clk;
        let x_ptr = arg1;
        let y_ptr = arg2;
        let num_words = <P as NumWords>::WordsCurvePoint::USIZE;
        rt.check_ptr(x_ptr, num_words as u32 * 4)?;
        rt.check_ptr(y_ptr, num_words as u32 * 4)?;

        let x = rt.slice_unsafe(x_ptr, num_words);
        let (y_memory_records, y) = rt.mr_slice(y_ptr, num_words);
        rt.clk += 1;

        let (ac0, ac1) = x.split_at(x.len() / 2);
        let (bc0, bc1) = y.split_at(y.len() / 2);

        let ac0 = &BigUint::from_slice(ac0);
        let ac1 = &BigUint::from_slice(ac1);
        let bc0 = &BigUint::from_slice(bc0);
        let bc1 = &BigUint::from_slice(bc1);
        let modulus = &BigUint::from_bytes_le(P::MODULUS);

        for (a, b) in [(ac0, bc0), (ac1, bc1), (ac0, bc1), (ac1, bc0)] {
            SyscallContext::check_quotient(syscall_code, &(a * b), modulus, num_words * 2)?;
        }

        let ac0_bc0 = (ac0 * bc0) % modulus;
        let ac1_bc1 = (ac1 * bc1) % modulus;
        let ac0_bc1 = (ac0 * bc1) % modulus;
        let ac1_bc0 = (ac1 * bc0) % modulus;

        #[allow(clippy::match_bool)]
        let c0 = match ac0_bc0 < ac1_bc1 {
            true => ((modulus + &ac0_bc0) - &ac1_bc1) % modulus,
            false => (&ac0_bc0 - &ac1_bc1) % modulus,
        };
        let c1 = (&ac0_bc1 + &ac1_bc0) % modulus;

        let mut result = c0.to_u32_digits();
        result.resize(num_words / 2, 0);
        result.extend_from_slice(&c1.to_u32_digits());
        result.resize(num_words, 0);

        let x_memory_records = rt.mw_slice(x_ptr, &result);

        let shard = rt.current_shard();
        let event = Fp2MulEvent {
            shard,
            clk,
            x_ptr,
            x,
            y_ptr,
            y,
            x_memory_records,
            y_memory_records,
            local_mem_access: rt.postprocess(),
        };
        let syscall_event =
            rt.rt.syscall_event(clk, None, rt.next_pc, syscall_code.syscall_id(), arg1, arg2);
        match P::FIELD_TYPE {
            FieldType::Bn254 => rt.add_precompile_event(
                syscall_code,
                syscall_event,
                PrecompileEvent::Bn254Fp2Mul(event),
            ),
            FieldType::Bls12381 => rt.add_precompile_event(
                syscall_code,
                syscall_event,
                PrecompileEvent::Bls12381Fp2Mul(event),
            ),
        };
        Ok(None)
    }

    fn num_extra_cycles(&self) -> u32 {
        1
    }
}
