pub mod config;
pub mod filter;
pub mod git;
pub mod keychain;
pub mod mls;
pub mod ops;
pub mod paths;

/// Re-exported pure Trusted Computing Base (`mlsgit-tcb`).
pub use mlsgit_tcb::{aead, archive, delta, seal};

/// Convenience re-export combining `tcb::aead` and `tcb::seal`.
pub mod crypto {
    pub use mlsgit_tcb::aead::*;
    pub use mlsgit_tcb::seal::*;
}

#[cfg(kani)]
mod kani_proofs;
