#[cfg(all(feature = "fs-faults", debug_assertions))]
mod faults;

// The normal build expands to the original operation, without hooks or environment reads.
macro_rules! io_step {
    ($path:expr, $label:literal, $op:expr) => {{
        #[cfg(all(feature = "fs-faults", debug_assertions))]
        {
            crate::faults::step($path, $label, || $op)
        }
        #[cfg(not(all(feature = "fs-faults", debug_assertions)))]
        {
            $op
        }
    }};
}

pub mod config;
pub mod epoch_log;
pub mod filter;
pub mod git;
pub mod keychain;
pub mod mls;
pub mod ops;
pub mod paths;
pub mod policy;
pub mod recovery;

/// Re-exported pure Trusted Computing Base (`mlsgit-tcb`).
pub use mlsgit_tcb::{aead, archive, box_env, delta, protocol, seal};

/// Convenience re-export combining `tcb::aead` and `tcb::seal`.
pub mod crypto {
    pub use mlsgit_tcb::aead::*;
    pub use mlsgit_tcb::seal::*;
}
