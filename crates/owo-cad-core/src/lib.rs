//! Pure-Rust KiCad 10 S-expression IR, `connectivity-tests.toml` engine, and OwO 7-Rule linter.

#![forbid(unsafe_code)]

pub mod connectivity;
pub mod emit;
pub mod error;
pub mod ir;
pub mod linter;
pub mod sexpr;
pub mod units;
pub mod uuid5;

pub use error::{CadCoreError, CadCoreResult};
