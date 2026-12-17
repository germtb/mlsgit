//! Pure, zero-I/O Trusted Computing Base (TCB) for mlsgit.
//!
//! Contains only cryptographic framing, key derivation, SGitChar delta/block AEAD,
//! EpochKeyArchive, domain-separated SHA-256 MerkleDAG, and strict Git commit seal parsing.

pub mod aead;
pub mod archive;
pub mod box_env;
pub mod delta;
pub mod protocol;
pub mod radix;
pub mod roster;
pub mod seal;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DELTA_SEPARATOR: &str = "\n---MLSGIT-DELTA---\n";
pub const DEFAULT_COMPACTION_THRESHOLD: usize = 50;
pub const MLS_CIPHERSUITE_ID: u16 = 0x004D;
