use std::marker::PhantomData;

use num::{BigUint, One};
use zkm_curves::{
    edwards::EdwardsParameters, params::FieldParameters, AffinePoint, CurveError, EllipticCurve,
};

use crate::{
    events::{create_ec_add_event, ec_point_bytes, PrecompileEvent},
    syscalls::{Syscall, SyscallCode, SyscallContext},
    ExecutionError,
};

pub(crate) struct EdwardsAddAssignSyscall<E: EllipticCurve + EdwardsParameters> {
    _phantom: PhantomData<E>,
}

impl<E: EllipticCurve + EdwardsParameters> EdwardsAddAssignSyscall<E> {
    /// Create a new instance of the [`EdwardsAddAssignSyscall`].
    pub const fn new() -> Self {
        Self { _phantom: PhantomData }
    }
}

impl<E: EllipticCurve + EdwardsParameters> Syscall for EdwardsAddAssignSyscall<E> {
    fn num_extra_cycles(&self) -> u32 {
        1
    }

    fn execute(
        &self,
        rt: &mut SyscallContext,
        syscall_code: SyscallCode,
        arg1: u32,
        arg2: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        let span = ec_point_bytes::<E>();
        rt.check_ptr(arg1, span)?;
        rt.check_ptr(arg2, span)?;
        let event = create_ec_add_event::<E>(rt, arg1, arg2).map_err(ExecutionError::CurveError)?;
        // The products the chip reduces before any other step.
        let (p, q) =
            (AffinePoint::<E>::from_words_le(&event.p), AffinePoint::<E>::from_words_le(&event.q));
        let modulus = E::BaseField::modulus();
        for product in
            [&p.x * &q.y + &q.x * &p.y, &p.y * &q.y + &p.x * &q.x, &p.x * &p.y, &q.x * &q.y]
        {
            let bytes = span as usize / 2;
            SyscallContext::check_quotient(syscall_code, &product, &modulus, bytes)?;
        }
        // The denominators are 1 + d * x1 * x2 * y1 * y2 and 1 - d * x1 * x2 * y1 * y2.
        let (xy_p, xy_q) = ((&p.x * &p.y) % &modulus, (&q.x * &q.y) % &modulus);
        let product = (E::d_biguint() * ((xy_p * xy_q) % &modulus)) % &modulus;
        if product == BigUint::one() || &product + 1u32 == modulus {
            return Err(ExecutionError::CurveError(CurveError::ZeroDenominator));
        }
        let syscall_event =
            rt.rt.syscall_event(event.clk, None, rt.next_pc, syscall_code.syscall_id(), arg1, arg2);
        rt.add_precompile_event(syscall_code, syscall_event, PrecompileEvent::EdAdd(event));
        Ok(None)
    }
}
