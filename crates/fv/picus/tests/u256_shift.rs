//! The determinism pass on the 256-bit shift chips.  The file holds one test: extraction numbers
//! fresh variables with a counter the whole process shares.

use p3_air::BaseAir;
use zkm_core_machine::MipsAir;
use zkm_pcs::{MachineAir, PROOF_MAX_NUM_PVS};
use zkm_picus::{
    lower::VarLayout,
    pcl::{initialize_fresh_var_ctr, set_field_modulus, Felt},
    picus_builder::{
        build_selector_env, extract_module, ColumnOutputMode, ExtractionConfig,
        ShrCarrySummaryMode, SubmoduleMode,
    },
    propagate::{analyze, Analysis},
};

/// A shift row splits every operand byte at the bit amount and range checks the high part to
/// the width the one-hot bit amount selects.  The result bytes are functions of the operands
/// only through that range, so each operation module is determined exactly when the lookup is
/// lowered to range facts.  `U256Shl` has no arithmetic-shift module: it constrains `is_sar` to
/// zero.
#[test]
fn shift_modules_are_determined() {
    let _ = set_field_modulus(0x7f00_0001);
    let chips = MipsAir::<Felt>::chips();
    for (name, operations) in
        [("U256Shl", vec!["is_plain"]), ("U256Shr", vec!["is_plain", "is_sar"])]
    {
        let chip = chips.iter().find(|c| c.name() == name).expect("shift chip");
        let info = chip.picus_info();
        let allowed: Vec<&str> = info
            .selector_indices
            .iter()
            .map(|(_, selector)| selector.as_str())
            .filter(|selector| chip.picus_selector_specialization_allowed(selector))
            .collect();
        assert_eq!(allowed, operations, "{name}");
        for (col, selector) in &info.selector_indices {
            if !operations.contains(&selector.as_str()) {
                continue;
            }
            let layout = VarLayout {
                main_width: chip.air.width(),
                prep_width: chip.preprocessed_width().max(1),
                num_public: PROOF_MAX_NUM_PVS,
            };
            initialize_fresh_var_ctr(layout.fresh_base());
            let env = build_selector_env(&info, Some(*col), true);
            let cfg = ExtractionConfig {
                submodule_mode: SubmoduleMode::Inline,
                shr_carry: ShrCarrySummaryMode::AbstractModule,
                column_output_mode: ColumnOutputMode::InteractionsOnly,
                reify_threshold: 128,
            };
            let (module, aux) = extract_module(chip, format!("{name}__{selector}"), &env, cfg);
            assert!(!aux.contains_key("byte_range"), "{name}__{selector}: abstract range call");
            assert!(
                matches!(analyze(&module), Analysis::Determined { .. }),
                "{name}__{selector} is not determined"
            );
        }
    }
}
