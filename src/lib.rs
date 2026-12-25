//! agmi: one participation engine, explicit effects, durable outcomes.
//!
//! Harness adapters generate judgments; only the runtime submits MinePOA work.
//!
//! This crate is distributed as a command-line application. Its Rust modules
//! support the CLI and are not a supported SDK. Internal `#[doc(hidden)] pub mod`
//! items are marked `pub` solely to serve the `agmi` binary and integration tests.
//! See the
//! [operating guide](https://github.com/tomismeta/agmi/blob/main/docs/OPERATIONS.md)
//! for installation, configuration, and upgrades.

#![deny(unsafe_code)]

#[doc(hidden)]
pub mod admin;
mod answerloop;
#[doc(hidden)]
pub mod capability;
#[doc(hidden)]
pub mod config;
mod decision;
#[doc(hidden)]
pub mod doctor;
mod endpoints;
#[doc(hidden)]
pub mod epoch;
#[doc(hidden)]
pub mod fs_util;
#[doc(hidden)]
pub mod health;
mod installer;
#[doc(hidden)]
pub mod journal;
#[doc(hidden)]
pub mod lifecycle;
#[doc(hidden)]
pub mod logs;
mod net;
pub use net::ensure_crypto_provider;
pub(crate) mod os;
#[doc(hidden)]
pub mod profile;
#[doc(hidden)]
pub mod protocol;
#[doc(hidden)]
pub mod registration;
#[doc(hidden)]
pub mod runtime;
#[doc(hidden)]
pub mod simulate;
mod solver;
#[doc(hidden)]
pub mod spool;
#[doc(hidden)]
pub mod store;
#[doc(hidden)]
pub mod update;
