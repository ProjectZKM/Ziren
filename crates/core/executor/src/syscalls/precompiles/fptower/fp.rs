use num::BigUint;
use std::marker::PhantomData;
use typenum::Unsigned;
use zkm_curves::{
    params::NumWords,
    weierstrass::{FieldType, FpOpField},
};

use crate::{
    events::{FieldOperation, FpOpEvent, PrecompileEvent},
    syscalls::{Syscall, SyscallCode, SyscallContext},
    ExecutionError,
};

pub struct FpOpSyscall<P> {
    op: FieldOperation,
    _marker: PhantomData<P>,
}

impl<P> FpOpSyscall<P> {
    pub const fn new(op: FieldOperation) -> Self {
        Self { op, _marker: PhantomData }
    }
}

impl<P: FpOpField> Syscall for FpOpSyscall<P> {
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
        let num_words = <P as NumWords>::WordsFieldElement::USIZE;
        rt.check_ptr(x_ptr, num_words as u32 * 4)?;
        rt.check_ptr(y_ptr, num_words as u32 * 4)?;

        let x = rt.slice_unsafe(x_ptr, num_words);
        let (y_memory_records, y) = rt.mr_slice(y_ptr, num_words);

        let modulus = &BigUint::from_bytes_le(P::MODULUS);
        if self.op == FieldOperation::Mul {
            // The chip multiplies the operands as they are in memory.
            let product = BigUint::from_slice(&x) * BigUint::from_slice(&y);
            SyscallContext::check_quotient(syscall_code, &product, modulus, num_words * 4)?;
        }
        let a = BigUint::from_slice(&x) % modulus;
        let b = BigUint::from_slice(&y) % modulus;

        let result = match self.op {
            FieldOperation::Add => (a + b) % modulus,
            FieldOperation::Sub => ((a + modulus) - b) % modulus,
            FieldOperation::Mul => (a * b) % modulus,
            _ => panic!("Unsupported operation"),
        };
        let mut result = result.to_u32_digits();
        result.resize(num_words, 0);

        rt.clk += 1;
        let x_memory_records = rt.mw_slice(x_ptr, &result);

        let shard = rt.current_shard();
        let event = FpOpEvent {
            shard,
            clk,
            x_ptr,
            x,
            y_ptr,
            y,
            op: self.op,
            x_memory_records,
            y_memory_records,
            local_mem_access: rt.postprocess(),
        };

        match P::FIELD_TYPE {
            FieldType::Bn254 => {
                let syscall_code_key = match syscall_code {
                    SyscallCode::BN254_FP_ADD
                    | SyscallCode::BN254_FP_SUB
                    | SyscallCode::BN254_FP_MUL => SyscallCode::BN254_FP_ADD,
                    _ => unreachable!(),
                };

                let syscall_event = rt.rt.syscall_event(
                    clk,
                    None,
                    rt.next_pc,
                    syscall_code.syscall_id(),
                    arg1,
                    arg2,
                );
                rt.add_precompile_event(
                    syscall_code_key,
                    syscall_event,
                    PrecompileEvent::Bn254Fp(event),
                );
            }
            FieldType::Bls12381 => {
                let syscall_code_key = match syscall_code {
                    SyscallCode::BLS12381_FP_ADD
                    | SyscallCode::BLS12381_FP_SUB
                    | SyscallCode::BLS12381_FP_MUL => SyscallCode::BLS12381_FP_ADD,
                    _ => unreachable!(),
                };

                let syscall_event = rt.rt.syscall_event(
                    clk,
                    None,
                    rt.next_pc,
                    syscall_code.syscall_id(),
                    arg1,
                    arg2,
                );
                rt.add_precompile_event(
                    syscall_code_key,
                    syscall_event,
                    PrecompileEvent::Bls12381Fp(event),
                );
            }
        }

        Ok(None)
    }

    fn num_extra_cycles(&self) -> u32 {
        1
    }
}
