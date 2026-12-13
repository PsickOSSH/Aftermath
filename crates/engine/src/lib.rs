//! Scan engine. It only reads: no scanned file is ever executed or sent over
//! the network. Nothing is moved or stopped without an explicit request.

#[macro_use]
pub mod language;

pub mod bazaar;
pub mod clues;
pub mod export;
mod gpu;
pub mod hashes;
pub mod meter;
pub mod modes;
pub mod names;
pub mod processes;
pub mod quarantine;
pub mod roblox;
pub mod rules;
pub mod scan;
pub mod scripts;
pub mod secrets;
pub mod signature;
pub mod startup;
pub mod storage;
pub mod update;
pub mod virustotal;

pub use clues::{Alert, Clue, Level, Report, Skipped};
pub use hashes::{FileHash, HashDatabase, sha256, to_hex};
pub use modes::Mode;
pub use scan::{Analyzer, Monitor, ScanScope};
