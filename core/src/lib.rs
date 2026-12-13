pub mod config;
pub mod epoch_log;
pub mod filter;
pub mod git;
pub mod keychain;
pub mod mls;
pub mod ops;
pub mod paths;
pub mod policy;
pub mod remote_helper;

/// Re-exported pure Trusted Computing Base (`mlsgit-tcb`).
pub use mlsgit_tcb::{aead, archive, box_env, delta, protocol, seal};

/// Convenience re-export combining `tcb::aead` and `tcb::seal`.
pub mod crypto {
    pub use mlsgit_tcb::aead::*;
    pub use mlsgit_tcb::seal::*;
}
