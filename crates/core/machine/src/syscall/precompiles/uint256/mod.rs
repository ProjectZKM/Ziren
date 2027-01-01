mod air;

pub use air::*;

#[cfg(test)]
mod tests {

    use test_artifacts::UINT256_MUL_ELF;
    use zkm_core_executor::{syscalls::SyscallCode, Program};
    use zkm_curves::{params::FieldParameters, uint256::U256Field, utils::biguint_from_limbs};
    use zkm_pcs::CpuProver;

    use crate::{
        io::ZKMStdin,
        programs::tests::two_operand_call_program,
        utils::{self, run_test_io},
    };

    #[test]
    fn test_uint256_mul() {
        utils::setup_logger();
        let program = Program::from(UINT256_MUL_ELF).unwrap();
        run_test_io::<CpuProver<_, _>>(program, ZKMStdin::new()).unwrap();
    }

    /// The modulus 2^256 (given as zero) with the largest operands, two reduced operands, and
    /// one operand that is not.
    #[test]
    fn test_uint256_largest_operands_prove() {
        utils::setup_logger();
        let max = [u32::MAX; 8];
        let mut below = max;
        below[0] -= 1;
        for (x, y, modulus) in [(max, max, [0; 8]), (below, below, max), (max, below, max)] {
            let y = [y, modulus].concat();
            let program = two_operand_call_program(SyscallCode::UINT256_MUL as u32, &x, &y);
            run_test_io::<CpuProver<_, _>>(program, ZKMStdin::new()).unwrap();
        }
    }

    #[test]
    fn test_uint256_modulus() {
        assert_eq!(biguint_from_limbs(U256Field::MODULUS), U256Field::modulus());
    }
}
