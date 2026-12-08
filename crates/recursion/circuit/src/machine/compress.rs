//! Compose-stage **shape carriers** shared by the jagged compose pipeline.
//!
//! The compose verifier is [`super::compress_jagged::verify_compress_jagged`],
//! built into a program by [`super::programs::build_compose_program`].
//!
//! - [`PublicValuesOutputDigest`] — imported by the compose verifier and
//!   its program builder (`compress_jagged.rs`, `programs.rs`) to select
//!   between
//!   [`super::recursion_public_values_digest`] and
//!   [`super::root_public_values_digest`] in the public-values output stream.
//! - [`ZKMCompressShape`] — the shape-enumeration carrier embedded in
//!   [`super::ZKMCompressWithVkeyShape`] and [`super::ZKMDeferredShape`].

use zkm_pcs::shape::OrderedShape;

/// Which digest a verifier program checks its child's public values against
/// and which it commits: [`super::recursion_public_values_digest`] (the
/// reduce digest, over every hashed public value) or
/// [`super::root_public_values_digest`] (the root digest, over the values the
/// outer circuit exposes).
///
/// The recursion AIR binds only the digest slots of a proof's public values,
/// so a verifier ties a child's other public values to the child proof only
/// by recomputing the digest the child committed and asserting it equal.
pub enum PublicValuesOutputDigest {
    /// The child committed a reduce digest; commit a reduce digest.
    Reduce,
    /// The child committed a reduce digest; commit a root digest (the wrap
    /// program over the shrink proof).
    ReduceToRoot,
    /// The child committed a root digest; commit it (the outer circuit over
    /// the wrap proof).
    Root,
    /// The child committed a reduce digest; commit a root digest and no
    /// public value outside the root statement
    /// ([`zkm_recursion_core::air::RecursionPublicValues::root_statement`]):
    /// the zk compress, whose proof must not say how the execution ran.
    ReduceToRootStatement,
    /// The digest is carried from the verified proof's public values and
    /// not recomputed: the stage whose ring has no Poseidon2 (the binary
    /// stage over the Blake3 ring) relies on the digest having been
    /// constrained by the stage that produced the proof it verifies.
    Carried,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZKMCompressShape {
    pub(crate) proof_shapes: Vec<OrderedShape>,
}

impl From<Vec<OrderedShape>> for ZKMCompressShape {
    fn from(proof_shapes: Vec<OrderedShape>) -> Self {
        Self { proof_shapes }
    }
}
