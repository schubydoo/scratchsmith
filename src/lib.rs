//! Scratchsmith: pack a prebuilt dynamic Linux ELF binary into a minimal,
//! daemonless `FROM scratch` OCI image.
//!
//! Logic lives in the library so it can be unit-tested; `main.rs` is a thin shell.
//! Modules mirror the pack pipeline: resolver -> stager -> image -> registry, with
//! lint / supplychain / report as cross-cutting steps.

pub mod actions;
pub mod cli;
pub mod config;
pub mod diff;
pub mod doctor;
pub mod fetch;
pub mod graph;
pub mod hooks;
pub mod image;
pub mod ldcache;
pub mod lint;
pub mod pack;
pub mod packages;
pub mod platform;
pub mod proc;
pub mod registry;
pub mod report;
pub mod resolver;
pub mod rpm;
pub mod stager;
pub mod supplychain;
#[cfg(test)]
mod test_support;
pub mod unpack;
pub mod verbose;
pub mod verify;
pub mod watch;
