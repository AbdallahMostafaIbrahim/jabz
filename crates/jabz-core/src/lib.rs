//! Jabz core library.
//!
//! Pure library code with no daemon logic, so everything here is unit-testable.
//! Modules:
//!
//! * [`proc`]: hand-written `/proc` parsers.
//! * [`identity`]: [`ProcId`] and race-free [`identity::PidFd`] handles.
//! * [`snapshot`]: the [`snapshot::Sampler`] that turns counters into rates.
//! * [`tree`], [`history`]: indexes over snapshots.
//! * [`safety`]: protected processes and impact preview.
//! * [`actions`]: executing actions and the authorization rule.
//! * [`protocol`]: the wire contract shared with clients.
//!
//! Linux only.

pub mod actions;
pub mod error;
pub mod history;
pub mod identity;
pub mod proc;
pub mod protocol;
pub mod rules;
pub mod safety;
pub mod snapshot;
pub mod tree;
pub mod users;

pub use error::{Error, Result};
pub use identity::ProcId;

/// Version of this crate, shared by the daemon and clients.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::VERSION.is_empty());
    }
}
