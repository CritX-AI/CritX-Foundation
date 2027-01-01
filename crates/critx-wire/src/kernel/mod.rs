//! Kernels of the packet rules.
//!
//! Each module is the executable statement of one rule family of the
//! `critx-wire` packet, small enough to be model-checked. A kernel decides
//! from values its caller supplies. No kernel hashes, parses, reads a file,
//! verifies a signature, reads a clock or decides acceptance or authority: a
//! digest is a value the caller computed over original bytes, and `verified`
//! is the result of a check the caller made.
//!
//! The Kani harnesses are in each module under `cfg(kani)` and are run from
//! the harness workspace `proofs/kani`, which compiles these files by path.
//! Each module mirrors one module of the Lean model of the wire revision; an
//! agreement run compares the two on exhaustive small universes.

pub mod citation;
pub mod closure;
pub mod custody;
pub mod digest;
pub mod disclosure;
pub mod extension;
pub mod incremental;
pub mod keys;
pub mod lexical;
pub mod morphism;
pub mod outcome;
pub mod partition;
pub mod relation;
pub mod vocabulary;

pub use digest::Sha256;
