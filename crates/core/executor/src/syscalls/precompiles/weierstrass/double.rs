use std::marker::PhantomData;

use zkm_curves::{params::FieldParameters, AffinePoint, CurveType, EllipticCurve};

use crate::{
    events::{create_ec_double_event, ec_point_bytes, PrecompileEvent},
    syscalls::{Syscall, SyscallCode, SyscallContext},
    ExecutionError,
};

pub(crate) struct WeierstrassDoubleAssignSyscall<E: EllipticCurve> {
    _phantom: std::marker::PhantomData<E>,
}

impl<E: EllipticCurve> WeierstrassDoubleAssignSyscall<E> {
    /// Create a new instance of the [`WeierstrassDoubleAssignSyscall`].
    pub const fn new() -> Self {
        Self { _phantom: PhantomData }
    }
}

impl<E: EllipticCurve> Syscall for WeierstrassDoubleAssignSyscall<E> {
    fn execute(
        &self,
        rt: &mut SyscallContext,
        syscall_code: SyscallCode,
        arg1: u32,
        arg2: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        let span = ec_point_bytes::<E>();
        rt.check_ptr(arg1, span)?;
        // The chip receives the call with a second argument of zero.
        if arg2 != 0 {
            return Err(ExecutionError::InvalidSyscallArgs());
        }
        let event =
            create_ec_double_event::<E>(rt, arg1, arg2).map_err(ExecutionError::CurveError)?;
        // The chip squares the x-coordinate as it is in memory.
        let x = AffinePoint::<E>::from_words_le(&event.p).x;
        let modulus = E::BaseField::modulus();
        SyscallContext::check_quotient(syscall_code, &(&x * &x), &modulus, span as usize / 2)?;
        let syscall_event =
            rt.rt.syscall_event(event.clk, None, rt.next_pc, syscall_code.syscall_id(), arg1, arg2);
        match E::CURVE_TYPE {
            CurveType::Secp256k1 => {
                rt.add_precompile_event(
                    syscall_code,
                    syscall_event,
                    PrecompileEvent::Secp256k1Double(event),
                );
            }
            CurveType::Secp256r1 => rt.add_precompile_event(
                syscall_code,
                syscall_event,
                PrecompileEvent::Secp256r1Double(event),
            ),
            CurveType::Bn254 => {
                rt.add_precompile_event(
                    syscall_code,
                    syscall_event,
                    PrecompileEvent::Bn254Double(event),
                );
            }
            CurveType::Bls12381 => {
                rt.add_precompile_event(
                    syscall_code,
                    syscall_event,
                    PrecompileEvent::Bls12381Double(event),
                );
            }
            _ => panic!("Unsupported curve"),
        }
        Ok(None)
    }

    fn num_extra_cycles(&self) -> u32 {
        0
    }
}
