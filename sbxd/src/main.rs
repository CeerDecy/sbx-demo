//! Runs gVisor sandboxes on behalf of `sbx-cli`.
//!
//! The daemon owns everything privileged: network namespaces, the per-sandbox
//! veth pair, runsc's root directory and the pty relay behind `attach`. The
//! client only parses arguments and speaks the socket protocol.

mod attach;
mod bundle;
mod ca;
mod command;
mod config;
mod daemon;
mod ebpf;
mod error;
mod files;
mod net;
mod reverseproxy;
mod sandbox;
mod secret;
mod secretproxy;
mod session;
mod state;

use anyhow::{Result, anyhow};
use daemon::Daemon;
use std::{sync::Arc, thread};

fn main() -> Result<()> {
    let config = config::parse_args()?;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err(anyhow!("sbxd must run as root"));
    }
    // SAFETY: `umask` only changes the file-creation mask of this process,
    // before any worker threads exist.
    unsafe {
        libc::umask(0o077);
    }
    net::ensure_gateway_link(&config.network)?;
    // The CA a sandbox trusts when it is meant to reach a domain through the
    // secret proxy. Generated once and kept: sandboxes outlive the daemon,
    // and their trust store has to keep matching the signing key.
    let leaves = Arc::new(ca::Leaves::new(ca::Ca::load_or_create(&config.ca_dir)?));
    // Resolved before the datapath is loaded: the from-sandbox program gets the
    // next hop baked in as a constant, and the source-NAT table is seeded with
    // the egress address.
    let egress = net::egress()?;
    eprintln!(
        "datapath: egress {} {} ({}) via {}",
        egress.interface,
        egress.source,
        net::format_mac(egress.source_mac),
        net::format_mac(egress.next_hop_mac)
    );
    let (mut datapath, frames) = ebpf::Datapath::load(
        &egress,
        &config.ident,
        config.network.gateway(),
        config.secret_proxy_listen.port(),
    )?;
    thread::spawn(move || frames.run());
    // Sessions expire by their connection state; the sweep needs the maps,
    // which the datapath gives up here.
    let expiry = datapath.expiry(egress.source)?;
    thread::spawn(move || expiry.run());
    // Read before the config moves into the daemon; the routing rules are
    // written after it is serving.
    let network = config.network;
    let daemon = Daemon::load(config, datapath, leaves.clone())?;
    daemon.attach_existing();
    let daemon = Arc::new(daemon);
    reverseproxy::start(Arc::clone(&daemon))?;
    // Routes the datapath's intercepted frames to this host before any
    // sandbox can produce one.
    net::ensure_local_delivery(&network)?;
    secretproxy::start(Arc::clone(&daemon), leaves)?;
    daemon.serve()
}
