//! Registry of the sandboxes attached to the datapath.
//!
//! Every sandbox carries the same address inside, so an address in a frame
//! never says which sandbox it belongs to. The host gives each sandbox a
//! second address that is unique on this host, and these two maps tie that
//! address to the sandbox's veth, one map per direction:
//!
//! * [`IP_TO_IFINDEX`] answers "which veth is this address?" for a frame the
//!   host addressed to a sandbox;
//! * [`IFINDEX_TO_META`] answers "which sandbox is this veth?" for a frame
//!   that arrived on one.
//!
//! The daemon owns both: it adds a sandbox's entries before attaching the
//! classifiers to its veth and removes them when the sandbox goes away. The
//! datapath only reads them.

use aya_ebpf::{bindings::BPF_F_NO_PREALLOC, macros::map, maps::HashMap};
use core::mem::size_of;

/// What the datapath knows about the sandbox behind one veth.
///
/// `sbxd/src/ebpf.rs` mirrors this exact layout; both sides are `repr(C)` and
/// assert its size.
#[repr(C)]
pub struct SandboxMeta {
    /// The address the host knows the sandbox by, as it appears in an IP
    /// header.
    pub ip: [u8; 4],
}

const _: () = assert!(size_of::<SandboxMeta>() == 4);

/// Most sandboxes one host can hold: the widest network the daemon accepts is
/// a /16.
const MAX_SANDBOXES: u32 = 1 << 16;

/// Host-side sandbox address, as it appears in an IP header, to the index of
/// that sandbox's veth.
#[map]
pub static IP_TO_IFINDEX: HashMap<[u8; 4], u32> =
    HashMap::with_max_entries(MAX_SANDBOXES, BPF_F_NO_PREALLOC);

/// Index of a sandbox's veth to what is known about that sandbox.
#[map]
pub static IFINDEX_TO_META: HashMap<u32, SandboxMeta> =
    HashMap::with_max_entries(MAX_SANDBOXES, BPF_F_NO_PREALLOC);

/// Veths whose TLS connections go to the secret proxy.
///
/// A sandbox is in the map exactly while it has at least one secret
/// configured; the daemon adds and removes the entry as that changes. A value
/// is never read, only the key's presence matters.
#[map]
pub static INTERCEPT: HashMap<u32, u8> =
    HashMap::with_max_entries(MAX_SANDBOXES, BPF_F_NO_PREALLOC);
