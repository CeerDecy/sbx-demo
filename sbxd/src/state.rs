//! On-disk daemon state: one record per sandbox.

use serde::{Deserialize, Serialize};
use std::{net::Ipv4Addr, path::PathBuf};

/// Persisted between runs in `config.state`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// Sandboxes this daemon created, as last known.
    pub entries: Vec<SandboxRecord>,
}

/// What the daemon knows about one sandbox.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandboxRecord {
    pub id: String,
    /// Private copy of the bundle, also the runsc bundle directory.
    pub bundle: PathBuf,
    pub netns: String,
    /// Host end of the veth pair, named after `address`.
    pub veth: String,
    /// The address the sandbox carries inside; the same for every sandbox.
    pub ident: String,
    /// The address the host knows this sandbox by; unique on this host.
    pub address: Ipv4Addr,
}
