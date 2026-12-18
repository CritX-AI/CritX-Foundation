//! Harness workspace for the kernels of `critx-wire`.
//!
//! The kernel bodies and their harnesses are the production source files
//! under `../../src/kernel`, compiled here by path so that Kani's bundled
//! compiler does not have to build the rest of the crate. Nothing is copied.
//! A proof made here is about those files at the bytes the proof record binds.

#[path = "../../src/kernel/mod.rs"]
pub mod kernel;
