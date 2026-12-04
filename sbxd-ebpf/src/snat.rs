//! Source-NAT state for traffic leaving a sandbox.
//!
//! All sandboxes share one presence on the host network, so a frame that
//! leaves a sandbox is rewritten to carry the host's egress address and a
//! source port assigned from this table. The daemon writes the address and the
//! first port while the object loads, before anything is attached; the
//! datapath advances `current_port` as it hands ports out.
//!
//! Handing out a port is a read-modify-write on state every CPU shares, so it
//! happens under the `bpf_spin_lock` in the map value. The kernel only finds
//! that lock if the map is created with BTF describing the value, which is why
//! this map is declared with `#[btf_map]` and the object is linked with
//! `--btf`; a plain map definition would leave the lock invisible and the
//! verifier would reject the program. The daemon's initial write needs no
//! lock: it happens before any program is attached.

use aya_ebpf::{bindings::bpf_spin_lock, btf_maps::Array, macros::btf_map};
use core::mem::size_of;

/// One source-NAT entry: the address frames leave with and the next port to
/// assign.
#[repr(C)]
pub struct SnatEntry {
    /// Serialises `current_port` across CPUs; the kernel requires it to be
    /// part of the value, never a pointer.
    pub lock: bpf_spin_lock,
    /// IPv4 address of the host's egress interface.
    pub ip: [u8; 4],
    /// Next source port to assign, in host byte order.
    pub current_port: u16,
    /// Tail padding, so the value keeps the lock's 4-byte alignment.
    pub _pad: u16,
}

const _: () = assert!(size_of::<SnatEntry>() == 12);

/// First source port handed out; the counter wraps at [`SNAT_PORT_END`].
pub const SNAT_PORT_FIRST: u16 = 30_000;
/// One past the last source port handed out.
pub const SNAT_PORT_END: u16 = 60_000;

/// A single entry is all there is: one egress interface, one address, and one
/// port counter shared by every sandbox.
#[btf_map]
pub static SNAT_IPLIST: Array<SnatEntry, 1> = Array::new();
