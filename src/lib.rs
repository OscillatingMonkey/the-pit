//! The Pit — an encrypted, local secrets vault for developers.
//!
//! The `pit` binary is a thin wrapper around this library; the library exists so the
//! fuzz targets and tests can reach the parsers directly.

pub mod agent;
pub mod audit;
pub mod backup;
pub mod cli;
pub mod codes;
pub mod complete;
pub mod console;
pub mod crypto;
pub mod deploy;
pub mod drift;
pub mod error;
pub mod follow;
pub mod harden;
pub mod importer;
pub mod keychain;
pub mod mcp;
pub mod model;
pub mod ops;
pub mod paths;
pub mod presence;
pub mod protocol;
pub mod rail;
pub mod rekey;
pub mod resolve;
pub mod rotation;
pub mod s3;
pub mod scan;
pub mod service;
pub mod shamir;
pub mod share;
pub mod team;
pub mod totp;
pub mod transport;
pub mod ui;
pub mod values;
pub mod vault;
pub mod versions;
#[cfg(windows)]
mod win;
