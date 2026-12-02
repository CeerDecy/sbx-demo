//! Entry point for frames the host itself sends to a sandbox.
//!
//! Attached to the TC egress hook of the `sbx0` gateway device. The host
//! reaches a sandbox by its host-side address, and the kernel routes that
//! network to `sbx0` — a dummy device, which would discard the frame. This
//! program takes it on the way out instead: the destination becomes the
//! address every sandbox carries, the source the gateway the sandbox already
//! knows, and the frame is redirected into the veth registered for the address
//! it was sent to.
//!
//! Two kinds of frame come through here. One the host's own stack sends from
//! the gateway address, as every connection the host opens does. The other is
//! a reply from the secret proxy, whose transparent socket sends from the
//! address the sandbox connected to: the sandbox's socket is waiting for that
//! address and for port 443, so both are kept, and only the proxy's own port
//! is rewritten back.
//!
//! No session is kept. The address picks the veth on the way in, and the veth
//! picks the address on the way back, which [`crate::from_sandbox`] handles.
//! Everything this program does not translate ends where it would have without
//! it: discarded by the dummy device.

use crate::{
    consts::{GATEWAY_IP, GATEWAY_MAC, IPPROTO_TCP, SANDBOX_MAC},
    egress::{HOST_IP, PROXY_PORT, SANDBOX_IP},
    flow,
    sandbox::IP_TO_IFINDEX,
};
use aya_ebpf::{
    bindings::{TC_ACT_REDIRECT, TC_ACT_SHOT, TC_ACT_UNSPEC},
    macros::classifier,
    programs::TcContext,
};
use aya_ebpf_bindings::helpers::bpf_redirect;

#[classifier]
pub fn sbxd_from_host(ctx: TcContext) -> i32 {
    let Some(ifindex) = translate(&ctx) else {
        return TC_ACT_UNSPEC;
    };
    // SAFETY: helper call on the frame this program was invoked for, with the
    // veth index the daemon registered for the sandbox.
    let action = unsafe { bpf_redirect(ifindex, 0) };
    if action as i32 == TC_ACT_REDIRECT as i32 {
        TC_ACT_REDIRECT as i32
    } else {
        TC_ACT_SHOT as i32
    }
}

/// Rewrites one frame into the sandbox's addressing and returns the veth to
/// redirect it into, or `None` when the frame is not for a sandbox.
fn translate(ctx: &TcContext) -> Option<u32> {
    let ip = flow::ipv4_addresses(ctx)?;
    // A frame from the host's own stack is answered from the gateway address;
    // one from the secret proxy carries whatever address the sandbox dialled,
    // and keeps it. Anything else could not be answered at all.
    let from_host = ip.src == HOST_IP.load();
    // SAFETY: a removed entry is freed only once no running program can still
    // hold it, and the value is copied out here.
    let ifindex = *unsafe { IP_TO_IFINDEX.get(&ip.dst) }?;

    // Link header: to the sandbox, from its gateway. `sbx0` does no ARP, so
    // the kernel could not have filled in the sandbox's address itself.
    if !flow::set_macs(ctx, SANDBOX_MAC, GATEWAY_MAC)
        || !flow::replace_address(
            ctx,
            flow::IP_DST,
            ip.dst,
            SANDBOX_IP.load(),
            ip.protocol,
            ip.l4_csum,
        )
    {
        return None;
    }
    if from_host {
        if !flow::replace_address(
            ctx,
            flow::IP_SRC,
            ip.src,
            GATEWAY_IP,
            ip.protocol,
            ip.l4_csum,
        ) {
            return None;
        }
    } else {
        // A proxy reply: its socket is bound to the address the sandbox
        // dialled, but sends from the proxy's port. Only the port has to be
        // put back, and only 443 is ever intercepted, so it is a constant.
        if ip.protocol != IPPROTO_TCP {
            return None;
        }
        let proxy_port = PROXY_PORT.load();
        if proxy_port != 0
            && ip.l4_csum != flow::NO_L4_CSUM
            && !flow::replace_src_port(ctx, ip.protocol, ip.l4_csum, proxy_port, TLS_PORT)
        {
            return None;
        }
    }
    Some(ifindex)
}

/// The port a sandbox's TLS connection is answered from. The datapath only
/// intercepts this one, so the reply's port is a constant rather than session
/// state.
const TLS_PORT: u16 = 443;
