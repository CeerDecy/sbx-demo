//! Constants the daemon bakes into the datapath at load time.
//!
//! The daemon resolves them once at startup and overrides these globals before
//! the object is loaded, so the programs read plain constants:
//!
//! * [`EGRESS_MAC`] — the egress interface's own hardware address, a frame
//!   forwarded out of the host must carry it at the link layer;
//! * [`EGRESS_IFINDEX`] — the egress interface, where translated frames are
//!   redirected;
//! * [`SANDBOX_IP`] — the address every sandbox carries;
//! * [`GATEWAY_IFINDEX`] — the `sbx0` gateway device, where the host's own
//!   traffic to and from a sandbox enters and leaves its stack;
//! * [`HOST_IP`] — the address `sbx0` carries, which is the host's own in the
//!   network sandboxes get their host-side addresses from.
//!
//! Their zero values mean "not set" and are never usable, so a datapath built
//! without the loader's overrides is broken by construction.

use aya_ebpf::Global;

#[unsafe(no_mangle)]
pub static EGRESS_MAC: Global<[u8; 6]> = Global::new([0; 6]);

/// Index of the egress interface. A translated frame is redirected straight
/// out it, so the kernel's own routing never sees the sandbox's traffic.
#[unsafe(no_mangle)]
pub static EGRESS_IFINDEX: Global<u32> = Global::new(0);

/// Address of every sandbox's eth0; a frame returning to the host is
/// addressed to it.
#[unsafe(no_mangle)]
pub static SANDBOX_IP: Global<[u8; 4]> = Global::new([0; 4]);

/// Index of the `sbx0` gateway device. A sandbox's answer to the host is
/// handed to the host stack as if it had arrived there.
#[unsafe(no_mangle)]
pub static GATEWAY_IFINDEX: Global<u32> = Global::new(0);

/// Address of the `sbx0` gateway device: what the host sends from when it
/// addresses a sandbox, and where a sandbox's answer is delivered.
#[unsafe(no_mangle)]
pub static HOST_IP: Global<[u8; 4]> = Global::new([0; 4]);

/// Index of the loopback device, where a TLS connection taken over for the
/// secret proxy is delivered to the host stack.
#[unsafe(no_mangle)]
pub static LO_IFINDEX: Global<u32> = Global::new(0);

/// Port the secret proxy listens on. Intercepted frames have their destination
/// port rewritten to it, and the reply's source port rewritten back.
#[unsafe(no_mangle)]
pub static PROXY_PORT: Global<u16> = Global::new(0);

/// `skb->mark` stamped on intercepted frames. Only this mark's traffic is
/// routed to the host stack by the daemon's `ip rule`.
#[unsafe(no_mangle)]
pub static PROXY_MARK: Global<u32> = Global::new(0);
