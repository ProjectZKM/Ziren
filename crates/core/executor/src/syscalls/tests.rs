//! Calls whose result the interpreter, the native producer, the checkpoint run and the replay
//! of its chunks must agree on, and agree on with the chips.

use std::sync::Arc;

use num::{BigUint, One, Zero};
use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;
use zkm_curves::{
    edwards::{
        ed25519::{Ed25519BaseField, Ed25519Parameters},
        EdwardsParameters,
    },
    params::FieldParameters,
    weierstrass::{
        bls12_381::{Bls12381, Bls12381BaseField},
        bn254::{Bn254, Bn254BaseField},
        secp256k1::{Secp256k1, Secp256k1BaseField},
        secp256r1::{Secp256r1, Secp256r1BaseField},
    },
    AffinePoint, CurveError, EllipticCurve,
};
use zkm_pcs::ZKMCoreOpts;

use super::SyscallCode;
use crate::{
    minimal_trace::MinimalTrace,
    programs::tests::{
        exit_outside_unconstrained_program, pointer_call_program, poseidon2_word_program,
        syscall_in_delay_slot_program, two_operand_call_program, u256x2048_mul_program,
        unconstrained_in_delay_slot_program,
    },
    tracing_vm::drive_tracing_vm_parallel,
    ExecutionError, ExecutionRecord, Executor, ExecutorMode, Program, Register,
};

/// The registers at the end of `program`, the same in every mode of execution, or the error
/// every mode gives.
fn run_in_every_mode(program: &Program) -> Result<[u32; 32], String> {
    let opts = ZKMCoreOpts::default();
    let end = |exec: &mut Executor<'_>, result: Result<(), ExecutionError>| {
        result.map_err(|err| format!("{err:?}"))?;
        Ok(std::array::from_fn(|i| exec.register(Register::from(i as u8))))
    };

    let mut traced = Executor::new(program.clone(), opts);
    let result = traced.run();
    let expected: Result<[u32; 32], String> = end(&mut traced, result);

    // No event, on the native producer where there is one, and on the interpreter.
    for force_interpreter in [false, true] {
        let mut exec = Executor::new(program.clone(), opts);
        exec.force_interpreter = force_interpreter;
        if cfg!(all(target_arch = "x86_64", target_os = "linux")) && !force_interpreter {
            exec.executor_mode = ExecutorMode::Simple;
            exec.flat_mem = Some(Box::new(crate::flat_mem::FlatMem::new().unwrap()));
            exec.minimal_trace_collector = Some(MinimalTrace::default());
            assert!(crate::jit_producer::available(&mut exec), "no native producer");
            exec.flat_mem = None;
            exec.minimal_trace_collector = None;
        }
        let result = exec.run_fast();
        assert_eq!(end(&mut exec, result), expected, "interpreter = {force_interpreter}");
    }

    // The checkpoint run and the run that emits only chunks, then the replay of the chunks.
    for minimal in [false, true] {
        let mut exec = Executor::new(program.clone(), opts);
        exec.minimal_trace_collector = Some(MinimalTrace::default());
        let mut chunks = Vec::new();
        let result = loop {
            let done = if minimal {
                exec.execute_minimal()
            } else {
                exec.execute_state(false).map(|(_, done)| done)
            };
            if matches!(done, Ok(true)) {
                exec.seal_minimal_trace_final_memory();
            }
            chunks.append(&mut exec.drain_sealed_chunks());
            match done {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(err) => break Err(err),
            }
        };
        assert_eq!(end(&mut exec, result), expected, "minimal = {minimal}");
        if expected.is_ok() {
            let trace = MinimalTrace { chunks, ..Default::default() };
            let replayed =
                drive_tracing_vm_parallel(Arc::new(program.clone()), opts, &trace).unwrap();
            assert_eq!(events(&replayed), events(&traced.records), "minimal = {minimal}");
        }
    }
    expected
}

/// Asserts that `program`, which makes a call that writes at `0x2000_0000`, leaves `expected`
/// there, in the trace run, on the native producer and on the interpreter.
fn assert_destination(program: &Program, expected: &[u32]) {
    for (trace, force_interpreter) in [(true, true), (false, false), (false, true)] {
        let mut exec = Executor::new(program.clone(), ZKMCoreOpts::default());
        exec.force_interpreter = force_interpreter;
        let _ = if trace { exec.run() } else { exec.run_fast() };
        let words: Vec<u32> =
            (0..expected.len() as u32).map(|i| exec.word(0x2000_0000 + 4 * i)).collect();
        assert_eq!(words, expected, "trace = {trace}, interpreter = {force_interpreter}");
    }
}

/// [`run_in_every_mode`] for a program that stores `operand` at `0x2000_0000` and makes a call
/// that writes there: a refused call has written nothing.
fn run_and_keep_refused(program: &Program, operand: &[u32]) -> Result<[u32; 32], String> {
    let result = run_in_every_mode(program);
    if result.is_err() {
        assert_destination(program, operand);
    }
    result
}

/// The instruction and syscall events of a run, without the records' order.
fn events(records: &[ExecutionRecord]) -> Vec<Vec<u8>> {
    let mut events: Vec<Vec<u8>> = Vec::new();
    for record in records {
        events.extend(record.cpu_events.iter().map(|e| bincode::serialize(e).unwrap()));
        events.extend(record.syscall_events.iter().map(|e| bincode::serialize(e).unwrap()));
        events.extend(
            record.precompile_events.all_events().map(|(e, _)| bincode::serialize(e).unwrap()),
        );
    }
    events.sort();
    events
}

/// A call in a delay slot continues at the target of the branch or jump, whether or not it has
/// a table or extra cycles.
#[test]
fn a_call_in_a_delay_slot_continues_at_the_target() {
    for (code, a0, v0) in [
        (SyscallCode::SYS_GETTID, 0, 0),
        (SyscallCode::SYS_CLONE, 0, 1),
        (SyscallCode::SHA_EXTEND, 0x2000_0000, SyscallCode::SHA_EXTEND as u32),
        (SyscallCode::POSEIDON2_PERMUTE, 0x2000_0000, SyscallCode::POSEIDON2_PERMUTE as u32),
        (SyscallCode::EXIT_UNCONSTRAINED, 0, SyscallCode::EXIT_UNCONSTRAINED as u32),
    ] {
        for jump in [false, true] {
            let program = syscall_in_delay_slot_program(code as u32, a0, 0, jump);
            let registers = run_in_every_mode(&program).unwrap();
            assert_eq!(registers[2], v0, "{code}, jump = {jump}");
            assert_eq!(registers[8], 0, "{code}, jump = {jump}: the skipped instruction ran");
            assert_eq!(registers[9], 1, "{code}, jump = {jump}: the target did not run");
        }
    }
}

/// An unconstrained block entered in a delay slot starts at the target, and so does the program
/// when the block ends.
#[test]
fn an_unconstrained_block_entered_in_a_delay_slot_returns_to_the_target() {
    let registers = run_in_every_mode(&unconstrained_in_delay_slot_program()).unwrap();
    assert_eq!(registers[2], 0);
    assert_eq!(registers[8], 0, "the skipped instruction ran");
    assert_eq!(registers[9], 0, "the block's registers are kept");
    assert_eq!(registers[11], 1);
}

/// The chip receives `pc + 4` as the next pc of a halt.
#[test]
fn a_halt_in_the_delay_slot_of_a_taken_branch_is_refused() {
    for code in [SyscallCode::HALT, SyscallCode::SYS_EXT_GROUP] {
        for jump in [false, true] {
            let program = syscall_in_delay_slot_program(code as u32, 0, 0, jump);
            let pc = program.pc_base + 4 * 5;
            assert_eq!(
                run_in_every_mode(&program),
                Err(format!("{:?}", ExecutionError::HaltInDelaySlot(pc))),
                "{code}, jump = {jump}"
            );
        }

        // A branch not taken leaves `pc + 4` pending.
        let mut program = syscall_in_delay_slot_program(code as u32, 0, 0, false);
        program.instructions[4].op_a = 10;
        let registers = run_in_every_mode(&program).unwrap();
        assert_eq!((registers[8], registers[9]), (0, 0), "{code}");
    }
}

/// The chip proves every input word of the permutation below the KoalaBear modulus.
#[test]
fn a_poseidon2_input_word_above_the_modulus_is_refused() {
    let modulus = KoalaBear::ORDER_U32;
    for index in 0..16 {
        run_in_every_mode(&poseidon2_word_program(index, modulus - 1)).unwrap();
        for word in [modulus, u32::MAX] {
            let refused =
                ExecutionError::ElementNotCanonical(word.to_string(), modulus.to_string());
            assert_eq!(
                run_in_every_mode(&poseidon2_word_program(index, word)),
                Err(format!("{refused:?}")),
                "word {index} = {word}"
            );
        }
    }
}

/// `EXIT_UNCONSTRAINED` outside an unconstrained block keeps `$v0`, as the chip does.
#[test]
fn exit_unconstrained_outside_a_block_keeps_v0() {
    let registers = run_in_every_mode(&exit_outside_unconstrained_program()).unwrap();
    assert_eq!(registers[2], SyscallCode::EXIT_UNCONSTRAINED as u32);
    assert_eq!(registers[8], SyscallCode::EXIT_UNCONSTRAINED as u32);
}

/// The values as little-endian words, `words` each.
fn to_words(values: &[&BigUint], words: usize) -> Vec<u32> {
    values
        .iter()
        .flat_map(|value| {
            let mut digits = value.to_u32_digits();
            assert!(digits.len() <= words);
            digits.resize(words, 0);
            digits
        })
        .collect()
}

/// The chip holds the quotient of `x * y` by the modulus, 2^256 if that is zero, in 32 bytes.
#[test]
fn a_uint256_product_with_a_quotient_over_256_bits_is_refused() {
    let code = SyscallCode::UINT256_MUL;
    let run = |x: &BigUint, y: &BigUint, modulus: &BigUint| {
        let operands = (to_words(&[x], 8), to_words(&[y, modulus], 8));
        run_in_every_mode(&two_operand_call_program(code as u32, &operands.0, &operands.1))
    };
    let (zero, one) = (BigUint::zero(), BigUint::one());
    let two_256 = &one << 256;
    let max = &two_256 - 1u32;
    let order = Secp256k1BaseField::modulus();

    for (x, y, modulus) in [
        // The modulus 2^256, for any operands.
        (&max, &max, &zero),
        (&max, &one, &zero),
        // Reduced operands, and one reduced operand.
        (&(&order - 1u32), &(&order - 1u32), &order),
        (&max, &(&order - 1u32), &order),
        (&(&order - 1u32), &max, &order),
        // Reduction by a multiplication by one.
        (&max, &one, &BigUint::from(3u32)),
        (&max, &one, &one),
        (&zero, &max, &one),
        // Two operands that are not reduced, with the largest quotient that fits.
        (&max, &max, &max),
    ] {
        let effective = if modulus.is_zero() { &two_256 } else { modulus };
        assert!((x * y) / effective < two_256);
        let registers = run(x, y, modulus).unwrap();
        let expected = to_words(&[&((x * y) % effective)], 8);
        assert_eq!(registers[16..24], expected, "{x} * {y} mod {modulus}");
    }

    let refused = format!("{:?}", ExecutionError::ModularQuotientTooLarge(code, 32));
    for (x, y, modulus) in [
        (&max, &max, &one),
        // The quotient is 2^256.
        (&(&one << 255), &BigUint::from(2u32), &one),
        (&max, &max, &(&max - 1u32)),
    ] {
        assert!((x * y) / modulus >= two_256);
        assert_eq!(run(x, y, modulus), Err(refused.clone()), "{x} * {y} mod {modulus}");
    }
}

/// The Fp2 multiplication, Edwards addition and point doubling chips multiply their operands as
/// they are in memory: two operands over the modulus can have a quotient that does not fit, and
/// one reduced operand never does.
#[test]
fn field_products_with_an_oversized_quotient_are_refused() {
    use SyscallCode::*;
    let run = |code: SyscallCode, x: &[&BigUint], y: &[&BigUint], words: usize| {
        let operands = (to_words(x, words), to_words(y, words));
        let program = two_operand_call_program(code as u32, &operands.0, &operands.1);
        run_and_keep_refused(&program, &operands.0)
    };
    let refused = |code, words| {
        Err::<[u32; 32], _>(format!(
            "{:?}",
            ExecutionError::ModularQuotientTooLarge(code, 4 * words)
        ))
    };

    for (fp2_mul, modulus, words) in [
        (BN254_FP2_MUL, Bn254BaseField::modulus(), 8),
        (BLS12381_FP2_MUL, Bls12381BaseField::modulus(), 12),
    ] {
        let max = (BigUint::one() << (32 * words)) - 1u32;
        let (top, zero) = (&modulus - 1u32, BigUint::zero());
        assert!((&max * &max) / &modulus >= (BigUint::one() << (32 * words)));

        run(fp2_mul, &[&max, &max], &[&top, &top], words).unwrap();
        for (x, y) in [
            ([&max, &zero], [&max, &zero]),
            ([&zero, &max], [&zero, &max]),
            ([&max, &zero], [&zero, &max]),
            ([&zero, &max], [&max, &zero]),
        ] {
            assert_eq!(run(fp2_mul, &x, &y, words), refused(fp2_mul, words));
        }
    }

    let p = Ed25519BaseField::modulus();
    let (top, zero) = (&p - 1u32, BigUint::zero());
    let max = (BigUint::one() << 256) - 1u32;
    run(ED_ADD, &[&top, &top], &[&top, &top], 8).unwrap();
    for (x, y) in [
        ([&max, &zero], [&zero, &max]),
        ([&zero, &max], [&zero, &max]),
        ([&max, &max], [&zero, &zero]),
        ([&zero, &zero], [&max, &max]),
    ] {
        assert_eq!(run(ED_ADD, &x, &y, 8), refused(ED_ADD, 8));
    }

    let one = BigUint::one();
    let point = to_words(&[&max, &one], 8);
    let program = pointer_call_program(BN254_DOUBLE as u32, &point, 0);
    assert!((&max * &max) >> 256 >= Bn254BaseField::modulus());
    assert_eq!(run_and_keep_refused(&program, &point), refused(BN254_DOUBLE, 8));
}

/// Fp add, sub and mul require both operands below the modulus, and Fp2 sub all four components.
/// The largest reduced operands are accepted. The rule for Fp2 sub is stricter than its chip, which
/// also proves some calls with a second operand at or above the modulus.
#[test]
fn field_operands_that_are_not_reduced_are_refused() {
    use SyscallCode::*;
    for (fp, fp2_sub, modulus, words) in [
        ([BN254_FP_ADD, BN254_FP_SUB, BN254_FP_MUL], BN254_FP2_SUB, Bn254BaseField::modulus(), 8),
        (
            [BLS12381_FP_ADD, BLS12381_FP_SUB, BLS12381_FP_MUL],
            BLS12381_FP2_SUB,
            Bls12381BaseField::modulus(),
            12,
        ),
    ] {
        let run = |code: SyscallCode, x: &[&BigUint], y: &[&BigUint]| {
            let (x, y) = (to_words(x, words), to_words(y, words));
            run_and_keep_refused(&two_operand_call_program(code as u32, &x, &y), &x)
        };
        let accepted = |code, x: &[&BigUint], y: &[&BigUint], expected: &[&BigUint]| {
            run(code, x, y).unwrap();
            let program =
                two_operand_call_program(code as u32, &to_words(x, words), &to_words(y, words));
            assert_destination(&program, &to_words(expected, words));
        };
        let (zero, one, top) = (BigUint::zero(), BigUint::one(), &modulus - 1u32);
        let max = (BigUint::one() << (32 * words)) - 1u32;

        for (code, expected) in fp.into_iter().zip([&modulus - 2u32, zero.clone(), one.clone()]) {
            accepted(code, &[&top], &[&top], &[&expected]);
        }
        accepted(fp2_sub, &[&zero, &zero], &[&top, &one], &[&one, &top]);

        for value in [&modulus, &max] {
            let refused =
                ExecutionError::ElementNotCanonical(value.to_string(), modulus.to_string());
            let refused = Err(format!("{refused:?}"));
            for code in fp {
                assert_eq!(run(code, &[value], &[&one]), refused, "{code}");
                assert_eq!(run(code, &[&one], &[value]), refused, "{code}");
            }
            for i in 0..4 {
                let mut operands = [&one; 4];
                operands[i] = value;
                assert_eq!(run(fp2_sub, &operands[..2], &operands[2..]), refused, "component {i}");
            }
        }
    }
}

/// Runs the decompression `code` of `coordinate` with the sign bit `sign`, and gives the first
/// eight words of the coordinate it writes.
fn decompress(
    code: SyscallCode,
    coordinate: &BigUint,
    sign: u32,
    words: usize,
) -> Result<[u32; 8], String> {
    let point = to_words(&[&BigUint::zero(), coordinate], words);
    let registers = run_in_every_mode(&pointer_call_program(code as u32, &point, sign))?;
    Ok(registers[16..24].try_into().unwrap())
}

/// The Ed25519 points with x = 0, whose negative is themselves, and those with y = 0, of order
/// 4: the chip proves both signs of each.
#[test]
fn ed25519_points_of_small_order_are_decompressed() {
    let p = Ed25519BaseField::modulus();
    for y in [BigUint::one(), &p - 1u32] {
        for sign in [0, 1] {
            assert_eq!(decompress(SyscallCode::ED_DECOMPRESS, &y, sign, 8).unwrap(), [0; 8]);
        }
    }
    let [even, odd] = [0, 1].map(|sign| {
        let x = decompress(SyscallCode::ED_DECOMPRESS, &BigUint::zero(), sign, 8).unwrap();
        BigUint::from_slice(&x)
    });
    assert_eq!((&even * &even + 1u32) % &p, BigUint::zero());
    assert_eq!(even + odd, p);
}

/// The chip proves the y-coordinate of a point to decompress below the modulus.
#[test]
fn a_non_canonical_ed25519_y_is_refused() {
    let p = Ed25519BaseField::modulus();
    for y in [p.clone(), &p + 1u32, (BigUint::one() << 255) - 1u32, BigUint::one() << 255] {
        let refused = ExecutionError::ElementNotCanonical(y.to_string(), p.to_string());
        for sign in [0, 1] {
            assert_eq!(
                decompress(SyscallCode::ED_DECOMPRESS, &y, sign, 8),
                Err(format!("{refused:?}"))
            );
        }
    }
}

/// The chips divide by the difference of the x-coordinates of two points to add, and by the
/// y-coordinate of a point to double.
#[test]
fn weierstrass_points_without_a_slope_are_refused() {
    fn check<E: EllipticCurve>(add: SyscallCode, double: SyscallCode) {
        let refused = |err| Err::<[u32; 32], _>(format!("{:?}", ExecutionError::CurveError(err)));
        let g: AffinePoint<E> = E::ec_generator();
        let (two_g, minus_g) = (E::ec_double(&g), E::ec_neg(&g));
        let run_add = |p: &AffinePoint<E>, q: &AffinePoint<E>| {
            let (p, q) = (p.to_words_le(), q.to_words_le());
            run_and_keep_refused(&two_operand_call_program(add as u32, &p, &q), &p)
        };
        let run_double = |p: &AffinePoint<E>| {
            let p = p.to_words_le();
            run_and_keep_refused(&pointer_call_program(double as u32, &p, 0), &p)
        };

        let sum = run_add(&g, &two_g).unwrap();
        assert_eq!(sum[16..24], E::ec_add(&g, &two_g).to_words_le()[..8], "{add}");
        assert_eq!(run_add(&g, &minus_g), refused(CurveError::EqualXCoordinates), "{add}");
        assert_eq!(run_add(&g, &g), refused(CurveError::EqualXCoordinates), "{add}");

        assert_eq!(run_double(&g).unwrap()[16..24], two_g.to_words_le()[..8], "{double}");
        for y in [BigUint::zero(), E::BaseField::modulus()] {
            let point = AffinePoint::new(g.x.clone(), y);
            assert_eq!(run_double(&point), refused(CurveError::ZeroYCoordinate), "{double}");
        }
    }
    check::<Secp256k1>(SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE);
    check::<Secp256r1>(SyscallCode::SECP256R1_ADD, SyscallCode::SECP256R1_DOUBLE);
    check::<Bn254>(SyscallCode::BN254_ADD, SyscallCode::BN254_DOUBLE);
    check::<Bls12381>(SyscallCode::BLS12381_ADD, SyscallCode::BLS12381_DOUBLE);
}

/// The chips prove the x-coordinate of a point to decompress below the modulus, the top three
/// bits of a BLS12-381 coordinate included, and its square root. Each call gives a point or an
/// error.
#[test]
fn a_coordinate_of_no_point_is_refused() {
    for (code, modulus, words) in [
        (SyscallCode::SECP256K1_DECOMPRESS, Secp256k1BaseField::modulus(), 8),
        (SyscallCode::SECP256R1_DECOMPRESS, Secp256r1BaseField::modulus(), 8),
        (SyscallCode::BLS12381_DECOMPRESS, Bls12381BaseField::modulus(), 12),
        (SyscallCode::ED_DECOMPRESS, Ed25519BaseField::modulus(), 8),
    ] {
        let bits = 32 * words;
        let mut over = vec![modulus.clone(), &modulus + 1u32, (BigUint::one() << bits) - 1u32];
        // A coordinate of a point with each of the top bits set.
        over.extend((bits - 3..bits).map(|bit| (BigUint::one() << bit) + 4u32));
        for x in over.iter().filter(|x| **x >= modulus) {
            let refused = ExecutionError::ElementNotCanonical(x.to_string(), modulus.to_string());
            for sign in [0, 1] {
                let result = decompress(code, x, sign, words);
                assert_eq!(result, Err(format!("{refused:?}")), "{code}: {x}");
            }
        }

        let results: Vec<_> =
            (2..12u32).map(|x| decompress(code, &BigUint::from(x), 0, words)).collect();
        assert!(results.iter().any(Result::is_ok), "{code}");
        assert!(results.iter().any(Result::is_err), "{code}");
        for err in results.iter().filter_map(|result| result.as_ref().err()) {
            assert!(err.starts_with("CurveError("), "{code}: {err}");
        }
    }
}

/// Arguments the chips have no row for, and on which the handlers must not panic.
#[test]
fn arguments_outside_a_call_are_refused() {
    use SyscallCode::*;
    let refused = Err(format!("{:?}", ExecutionError::InvalidSyscallArgs()));
    // A second argument that must be zero, or a sign bit.
    for (code, a1) in [
        (SHA_EXTEND, 4),
        (POSEIDON2_PERMUTE, 4),
        (SECP256K1_DOUBLE, 4),
        (SECP256R1_DOUBLE, 4),
        (BN254_DOUBLE, 4),
        (BLS12381_DOUBLE, 4),
        (ED_DECOMPRESS, 2),
        (SECP256K1_DECOMPRESS, 2),
        (SECP256R1_DECOMPRESS, 2),
        (BLS12381_DECOMPRESS, 2),
    ] {
        let program = pointer_call_program(code as u32, &[1; 32], a1);
        assert_eq!(run_in_every_mode(&program), refused, "{code}");
    }
    // The input length, after the 16 words of the output, in blocks of 36 words.
    for (length, accepted) in [(36, true), (0, false), (35, false)] {
        let mut output = [0; 17];
        output[16] = length;
        let program = two_operand_call_program(KECCAK_SPONGE as u32, &[1; 36], &output);
        let result = run_in_every_mode(&program);
        assert_eq!(result.is_ok(), accepted, "{length}");
        if !accepted {
            assert_eq!(result, refused, "{length}");
        }
    }
}

/// Two pairs off the curve that make a denominator of the Edwards addition zero. The chip proves
/// `x3 * denominator` equal to a numerator that is not.
#[test]
fn an_edwards_addition_that_divides_by_zero_is_refused() {
    let p = Ed25519BaseField::modulus();
    let one = BigUint::one();
    let d_inverse = Ed25519Parameters::d_biguint().modpow(&(&p - 2u32), &p);
    let refused = ExecutionError::CurveError(CurveError::ZeroDenominator);
    for y in [&p - &d_inverse, d_inverse] {
        let p = to_words(&[&one, &one], 8);
        let program =
            two_operand_call_program(SyscallCode::ED_ADD as u32, &p, &to_words(&[&one, &y], 8));
        assert_eq!(run_and_keep_refused(&program, &p), Err(format!("{refused:?}")));
    }
}

/// Operands a precompile accesses at one clock must not share a word. An operand it reads at `clk`
/// may be the one it writes at `clk + 1`.
#[test]
fn operands_accessed_at_one_clock_must_not_overlap() {
    use SyscallCode::*;
    let x_ptr = 0x2000_0000;
    let refused = |a, b| Err::<(), _>(format!("{:?}", ExecutionError::OverlappingOperands(a, b)));
    let run = |program: &Program| run_in_every_mode(program).map(|_| ());

    // The message schedule (64 words) and the state (8 words), both read at `clk`.
    for (h_word, overlaps) in [(0, true), (4, true), (63, true), (64, false)] {
        let h_ptr = x_ptr + 4 * h_word;
        let program = pointer_call_program(SHA_COMPRESS as u32, &[1; 72], h_ptr);
        let expected = if overlaps { refused(x_ptr, h_ptr) } else { Ok(()) };
        assert_eq!(run(&program), expected, "state at word {h_word}");
    }

    // The Keccak input (36 words) and its length, 16 words after the output. The output itself
    // may lie in the input.
    for (output_word, overlaps) in [(0, true), (19, true), (20, false), (36, false)] {
        let mut words = [1; 53];
        words[output_word + 16] = 36;
        let output_ptr = x_ptr + 4 * output_word as u32;
        let program = pointer_call_program(KECCAK_SPONGE as u32, &words, output_ptr);
        let expected = if overlaps { refused(x_ptr, output_ptr + 64) } else { Ok(()) };
        assert_eq!(run(&program), expected, "output at word {output_word}");
    }

    // The factors of the 256 by 2048 bit product are read at `clk`, its parts written at
    // `clk + 1`: one may be written over the factors.
    let (a, b, lo, hi) = (x_ptr, x_ptr + 0x100, x_ptr + 0x300, x_ptr + 0x500);
    for (pointers, expected) in [
        ((a, b, lo, hi), Ok(())),
        ((a, b, b, a), Ok(())),
        ((b + 32, b, lo, hi), refused(b + 32, b)),
        ((b - 28, b, lo, hi), refused(b - 28, b)),
        ((b - 32, b, lo, hi), Ok(())),
        ((a, b, lo, lo), refused(lo, lo)),
        ((a, b, lo, lo + 252), refused(lo, lo + 252)),
        ((a, b, lo, lo + 256), Ok(())),
    ] {
        let program = u256x2048_mul_program(pointers);
        assert_eq!(run(&program), expected, "{pointers:x?}");
    }

    // One pointer for both operands of a call that reads at `clk` and writes at `clk + 1`.
    for code in [UINT256_MUL, BN254_FP_MUL, BN254_FP2_MUL, BN254_FP2_ADD, ED_ADD] {
        run(&pointer_call_program(code as u32, &[1; 16], x_ptr)).unwrap();
    }
}
