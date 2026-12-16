use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use zkm_core_executor::{
    events::ByteRecord,
    syscalls::{PRECOMPILE_PTR_END, PRECOMPILE_PTR_MIN},
    ByteOpcode,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::air::ZKMAirBuilder;

/// The columns of a pointer `ptr = 4 word + 2^16 hi` to `span` bytes of memory, with
/// `PRECOMPILE_PTR_MIN <= ptr` and `ptr + span <= PRECOMPILE_PTR_END`.
///
/// [`PtrRangeOperation::eval`] checks:
/// * `word < 2^16`, so `ptr` is a multiple of 4;
/// * `hi - 1 < 2^16`: `ptr >= 0x10000`, above the registers and every reserved address;
/// * `4 word + span - 4 - 2^16 carry < 2^16` and `0x7EFF - hi - carry < 2^16`: the last word
///   `ptr + span - 4` is below `0x7F00_0000`, so no word address reaches `p` and wraps.
///
/// `4 word + 2^16 hi` is then below `p` as an integer, so one field equation binds it to a
/// pointer given as a field element ([`PtrRangeOperation::eval_ptr`]).
#[derive(AlignedBorrow, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct PtrRangeOperation<T> {
    pub word: T,
    pub hi: T,
    pub carry: T,
}

const _: () = assert!(PRECOMPILE_PTR_MIN == 1 << 16 && PRECOMPILE_PTR_END == (0x7EFF + 1) << 16);

impl<F: PrimeField32> PtrRangeOperation<F> {
    /// Fill the columns of `ptr` to `span` bytes; the range lookups are added only when
    /// `checked`.
    pub fn populate(&mut self, ptr: u32, span: u32, checked: bool, blu: &mut impl ByteRecord) {
        let (lo, hi) = (ptr & 0xFFFF, ptr >> 16);
        self.word = F::from_u32(lo) * F::from_u32(4).inverse();
        self.hi = F::from_u32(hi);
        let carry = u32::from(lo + span - 4 >= 1 << 16);
        self.carry = F::from_u32(carry);
        if checked {
            debug_assert!(
                ptr.is_multiple_of(4)
                    && ptr >= PRECOMPILE_PTR_MIN
                    && ptr.checked_add(span).is_some_and(|end| end <= PRECOMPILE_PTR_END),
                "pointer {ptr:#x} to {span} bytes"
            );
            blu.add_u16_range_check((lo / 4) as u16);
            blu.add_u16_range_check((lo + span - 4 - (carry << 16)) as u16);
            blu.add_u16_range_check((0x7EFF - hi - carry) as u16);
            blu.add_u16_range_check((hi - 1) as u16);
        }
    }
}

impl<V: Copy> PtrRangeOperation<V> {
    /// The low 16-bit half of the pointer, `4 word`.
    pub fn lo<AB: ZKMAirBuilder<Var = V>>(&self) -> AB::Expr {
        let word: AB::Expr = self.word.into();
        word * AB::Expr::from_u32(4)
    }

    /// The pointer, `4 word + 2^16 hi`.
    pub fn ptr<AB: ZKMAirBuilder<Var = V>>(&self) -> AB::Expr {
        let hi: AB::Expr = self.hi.into();
        self.lo::<AB>() + hi * AB::Expr::from_u32(1 << 16)
    }

    /// The range checks of a pointer to `span` bytes, sent with multiplicity `mult`.
    pub fn eval<AB: ZKMAirBuilder<Var = V>>(
        builder: &mut AB,
        cols: &Self,
        span: u32,
        mult: AB::Expr,
    ) {
        assert!(span >= 4 && span.is_multiple_of(4) && span - 4 < 1 << 16);
        let (hi, carry): (AB::Expr, AB::Expr) = (cols.hi.into(), cols.carry.into());
        builder.assert_bool(carry.clone());
        for v in [
            cols.word.into(),
            cols.lo::<AB>() + AB::Expr::from_u32(span - 4)
                - carry.clone() * AB::Expr::from_u32(1 << 16),
            AB::Expr::from_u32(0x7EFF) - hi.clone() - carry,
            hi - AB::Expr::ONE,
        ] {
            builder.send_byte(
                AB::Expr::from_u8(ByteOpcode::U16Range as u8),
                v,
                AB::Expr::ZERO,
                AB::Expr::ZERO,
                mult.clone(),
            );
        }
    }

    /// [`Self::eval`], with the field element `ptr` bound to the columns where `mult` is one.
    pub fn eval_ptr<AB: ZKMAirBuilder<Var = V>>(
        builder: &mut AB,
        ptr: impl Into<AB::Expr>,
        cols: &Self,
        span: u32,
        mult: AB::Expr,
    ) {
        builder.when(mult.clone()).assert_eq(ptr.into(), cols.ptr::<AB>());
        Self::eval(builder, cols, span, mult);
    }
}

#[cfg(test)]
mod tests {
    use core::borrow::{Borrow, BorrowMut};

    use p3_air::{Air, BaseAir, WindowAccess};
    use p3_field::{
        extension::QuinticTrinomialExtensionField, Field, PrimeCharacteristicRing, PrimeField32,
    };
    use p3_koala_bear::KoalaBear;
    use zkm_core_executor::{
        syscalls::{precompile_ptr_ok, PRECOMPILE_PTR_END, PRECOMPILE_PTR_MIN},
        ByteOpcode,
    };
    use zkm_derive::AlignedBorrow;
    use zkm_pcs::{air::ZKMAirBuilder, constraints_hold_on_row, LookupBuilder, LookupKind};

    use super::PtrRangeOperation;

    type F = KoalaBear;
    type EF = QuinticTrinomialExtensionField<F>;

    #[derive(AlignedBorrow, Default, Clone, Copy)]
    #[repr(C)]
    struct PtrCols<T> {
        ptr: T,
        check: PtrRangeOperation<T>,
    }

    const WIDTH: usize = size_of::<PtrCols<u8>>();

    struct PtrAir(u32);

    impl<T> BaseAir<T> for PtrAir {
        fn width(&self) -> usize {
            WIDTH
        }
    }

    impl<AB: ZKMAirBuilder> Air<AB> for PtrAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local = main.current_slice();
            let local: &PtrCols<AB::Var> = (*local).borrow();
            PtrRangeOperation::<AB::Var>::eval_ptr(
                builder,
                local.ptr,
                &local.check,
                self.0,
                AB::Expr::ONE,
            );
        }
    }

    /// The U16Range values a row of `PtrAir(span)` sends.
    struct Sends(Vec<zkm_pcs::Lookup<F>>);

    impl Sends {
        fn of(span: u32) -> Self {
            let mut lookups = LookupBuilder::<F>::new(0, WIDTH);
            PtrAir(span).eval(&mut lookups);
            let (sends, _) = lookups.lookups();
            Self(sends.into_iter().filter(|s| s.kind == LookupKind::Byte).collect())
        }

        fn in_range(&self, row: &[F]) -> bool {
            self.0.iter().all(|send| {
                let v: Vec<F> = send.values.iter().map(|e| e.apply::<F, F>(&[], row)).collect();
                v[0] != F::from_u8(ByteOpcode::U16Range as u8) || v[1].as_canonical_u32() < 1 << 16
            })
        }
    }

    /// Whether the row satisfies the equations of `PtrAir(span)` and sends only 16-bit values.
    fn accepted(span: u32, sends: &Sends, row: &[F]) -> bool {
        sends.in_range(row) && constraints_hold_on_row::<F, EF, _>(&PtrAir(span), row, row, &[])
    }

    fn row(ptr: F, word: F, hi: F, carry: F) -> Vec<F> {
        let mut row = vec![F::ZERO; WIDTH];
        let cols: &mut PtrCols<F> = row.as_mut_slice().borrow_mut();
        cols.ptr = ptr;
        cols.check = PtrRangeOperation { word, hi, carry };
        row
    }

    /// Whether some witness `(word, hi, carry)` makes the field element `ptr` an accepted pointer
    /// to `span` bytes.  `hi - 1 < 2^16` leaves `2^16` values of `hi`, and the equation fixes
    /// `word` for each, so every witness is tried.
    fn some_witness_accepts(span: u32, sends: &Sends, ptr: F) -> bool {
        let quarter = F::from_u32(4).inverse();
        (1..=1u32 << 16).any(|hi| {
            let word = (ptr - F::from_u32(hi) * F::from_u32(1 << 16)) * quarter;
            [F::ZERO, F::ONE]
                .into_iter()
                .any(|carry| accepted(span, sends, &row(ptr, word, F::from_u32(hi), carry)))
        })
    }

    #[test]
    fn a_pointer_is_accepted_exactly_when_the_executor_accepts_it() {
        let p = F::ORDER_U32;
        for span in [32, 68, 136, 256] {
            let sends = Sends::of(span);
            let pointers = [
                0,
                28,
                29,
                PRECOMPILE_PTR_MIN - 4,
                PRECOMPILE_PTR_MIN,
                PRECOMPILE_PTR_MIN + 2,
                0x0001_FFFC,
                0x1234_5678,
                PRECOMPILE_PTR_END - span,
                PRECOMPILE_PTR_END - span + 4,
                PRECOMPILE_PTR_END - 4,
                PRECOMPILE_PTR_END,
                p - 4,
                p - 1,
            ];
            for ptr in pointers {
                assert_eq!(
                    some_witness_accepts(span, &sends, F::from_u32(ptr)),
                    precompile_ptr_ok(ptr, span),
                    "{ptr:#x} to {span} bytes"
                );
            }
        }
    }

    #[test]
    fn populate_gives_the_accepted_witness() {
        let mut blu = Vec::new();
        for span in [32, 68, 136, 256] {
            let sends = Sends::of(span);
            for ptr in [PRECOMPILE_PTR_MIN, 0x1234_5678, PRECOMPILE_PTR_END - span] {
                let mut check = PtrRangeOperation::<F>::default();
                check.populate(ptr, span, true, &mut blu);
                let row = row(F::from_u32(ptr), check.word, check.hi, check.carry);
                assert!(accepted(span, &sends, &row), "{ptr:#x} to {span} bytes");
            }
        }
    }
}
