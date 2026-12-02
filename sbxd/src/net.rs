//! Host-side networking: the gateway L2 device, one veth pair per sandbox and
//! the address the host knows each sandbox by.
//!
//! Forwarding and ARP for the gateway address are not implemented here; they
//! belong to the eBPF datapath. This module only puts the carrier in place.

use crate::{command, error};
use anyhow::{Context, Result, anyhow};
use sbx_proto::ErrorCode;
use std::{
    collections::BTreeSet,
    fmt, fs,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    path::Path,
    str::FromStr,
    thread,
    time::{Duration, Instant},
};

/// Fixed hardware address for every sandbox eth0: locally administered and
/// unicast (0x02), and the next three octets spell "SBX" in ASCII, so frames
/// from a sandbox are obvious at a glance in a capture.
pub const SANDBOX_MAC: &str = "02:53:42:58:00:21";

/// Host-side L2 device that stands in for the sandbox gateway. It carries the
/// host's own address in the sandbox network, so the kernel routes that
/// network to it; the device itself is a dummy, and the eBPF datapath moves
/// the frames between it and the sandbox veths.
pub const GATEWAY_LINK: &str = "sbx0";
pub const GATEWAY_MAC: &str = "02:53:42:58:00:01";

/// Next hop of every sandbox's default route.
const GATEWAY_ADDR: &str = "169.254.0.1";

/// `skb->mark` the datapath stamps on a TLS connection it leaves for the
/// secret proxy. Only frames carrying exactly this value are routed to the
/// host stack; the mask is the full word so nothing else can match.
///
/// The middle byte is zero on purpose. A host that runs Docker or Tailscale
/// has `CONNMARK --restore-mark --nfmask 0xff0000` in mangle PREROUTING,
/// which overwrites bits 16–23 of every packet belonging to a known
/// connection with the connection's saved mark — zero, for traffic that never
/// set one. A mark with a bit in that byte is erased on the second packet of
/// every flow, which is exactly when a retransmitted SYN arrives.
pub const PROXY_MARK: u32 = 0x5300_5801;

/// Routing table the proxy's traffic is looked up in.
const LOCAL_ROUTE_TABLE: u32 = 100;

/// Priority of the first rule the proxy's traffic meets. The sandbox route
/// rule takes it and the local-delivery rule the next one; both sit above the
/// kernel's own rules but below anything an operator adds earlier.
const LOCAL_RULE_PRIORITY: u32 = 5200;

/// Host-side addresses handed to sandboxes unless `--network` says otherwise.
pub const DEFAULT_NETWORK: Network = Network {
    base: u32::from_be_bytes([10, 88, 0, 0]),
    prefix: 24,
};

/// The widest and narrowest networks accepted: at most as many sandboxes as
/// the datapath's registry maps hold, and at least one.
const NETWORK_PREFIXES: std::ops::RangeInclusive<u8> = 16..=30;

/// The addresses the host knows sandboxes by.
///
/// Inside, every sandbox carries the same address, so the host needs another
/// one per sandbox to tell them apart. Each sandbox gets one from this network
/// when it is created, and its veth is named after it: the interface list is
/// then the record of which addresses are in use, and survives the daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    /// Network address, in host byte order.
    base: u32,
    prefix: u8,
}

impl Network {
    /// The host's own address in this network, carried by the gateway
    /// device: the first host.
    pub fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base + 1)
    }

    fn contains(&self, address: Ipv4Addr) -> bool {
        (u32::from(address) ^ self.base) >> (32 - self.prefix) == 0
    }

    /// Every address a sandbox can be given: the network without its own
    /// address, its first host, which is kept for the gateway device, and the
    /// broadcast address.
    fn sandbox_addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        let base = self.base;
        let size = 1u32 << (32 - self.prefix);
        (2..size - 1).map(move |offset| Ipv4Addr::from(base + offset))
    }

    /// Lowest sandbox address that is not in `taken`.
    fn free_address(&self, taken: &BTreeSet<Ipv4Addr>) -> Option<Ipv4Addr> {
        self.sandbox_addresses()
            .find(|address| !taken.contains(address))
    }
}

impl FromStr for Network {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (address, prefix) = text
            .split_once('/')
            .ok_or_else(|| anyhow!("network {text:?} is not address/prefix"))?;
        let base = u32::from(
            address
                .parse::<Ipv4Addr>()
                .with_context(|| format!("network {text:?}"))?,
        );
        let prefix: u8 = prefix
            .parse()
            .with_context(|| format!("network {text:?}"))?;
        if !NETWORK_PREFIXES.contains(&prefix) {
            return Err(anyhow!(
                "network {text:?} must be a /{} to a /{}",
                NETWORK_PREFIXES.start(),
                NETWORK_PREFIXES.end()
            ));
        }
        if base & ((1u32 << (32 - prefix)) - 1) != 0 {
            return Err(anyhow!("network {text:?} has host bits set"));
        }
        Ok(Self { base, prefix })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
}

/// Creates the gateway L2 device if it is missing, pins its MAC and gives it
/// the host's address in `network`. Runs on every daemon start, so a reboot or
/// a manual `ip link del` self-heals.
pub fn ensure_gateway_link(network: &Network) -> Result<()> {
    if command::status("ip", &["link", "show", "dev", GATEWAY_LINK]).is_err() {
        command::status("ip", &["link", "add", GATEWAY_LINK, "type", "dummy"])
            .with_context(|| format!("create {GATEWAY_LINK}"))?;
    }
    command::status("ip", &["link", "set", GATEWAY_LINK, "address", GATEWAY_MAC])
        .with_context(|| format!("set {GATEWAY_LINK} address"))?;
    // Bringing a device up makes the kernel add an IPv6 link-local address.
    // This link carries IPv4 only, so IPv6 is switched off for it first; that
    // also removes any link-local left over from an earlier run.
    let sysctl = format!("net.ipv6.conf.{GATEWAY_LINK}.disable_ipv6=1");
    command::status("sysctl", &["-q", "-w", &sysctl])
        .with_context(|| format!("disable IPv6 on {GATEWAY_LINK}"))?;
    command::status("ip", &["link", "set", GATEWAY_LINK, "up"])
        .with_context(|| format!("bring {GATEWAY_LINK} up"))?;
    // The address brings the route with it: the kernel sends everything for
    // `network` out this device. Flushing first drops the address of a
    // network an earlier run was started with.
    let address = format!("{}/{}", network.gateway(), network.prefix);
    command::status("ip", &["-4", "addr", "flush", "dev", GATEWAY_LINK])
        .with_context(|| format!("clear addresses of {GATEWAY_LINK}"))?;
    command::status("ip", &["addr", "add", &address, "dev", GATEWAY_LINK])
        .with_context(|| format!("add {address} to {GATEWAY_LINK}"))?;
    Ok(())
}

/// Makes the kernel deliver a stamped frame to the host's own stack, whatever
/// address it is for.
///
/// A TLS connection the datapath takes over for the secret proxy keeps the
/// address the sandbox dialled, which is not an address of this host. Two
/// pieces make the kernel treat it as its own:
///
/// * an `ip rule` that routes exactly the stamped traffic to a private table;
/// * a `local` route in that table covering every destination, which says
///   "deliver this here instead of forwarding it".
///
/// Strict reverse-path filtering is switched off at the same time: the frame
/// arrives on the loopback device while its source address routes out the
/// gateway device, which is precisely what that check exists to reject.
///
/// Runs on every daemon start and is idempotent.
pub fn ensure_local_delivery(network: &Network) -> Result<()> {
    // `all` reaches every interface that appears later; the gateway and the
    // loopback exist already, and the kernel keeps the larger of the two
    // values, so each is set on its own. The gateway device matters as much
    // as the loopback: an intercepted frame arrives there with a source
    // address that routes back out of it, and the rule that makes the
    // destination local also makes the reverse lookup for that source answer
    // "local", which the check reads as a spoof.
    for key in [
        "net.ipv4.conf.all.rp_filter",
        "net.ipv4.conf.lo.rp_filter",
        &format!("net.ipv4.conf.{GATEWAY_LINK}.rp_filter"),
    ] {
        command::status("sysctl", &["-q", "-w", &format!("{key}=0")])
            .with_context(|| format!("disable {key}"))?;
    }
    let table = LOCAL_ROUTE_TABLE.to_string();
    let mark = format!("{PROXY_MARK:#x}/0xffffffff");
    let rule = format!("fwmark {PROXY_MARK:#x}");
    let sandbox_network = network.to_string();
    let sandbox_priority = LOCAL_RULE_PRIORITY.to_string();
    let local_priority = (LOCAL_RULE_PRIORITY + 10).to_string();
    let rules = command::output("ip", &["rule", "show"]).context("ip rule show")?;
    let listed = String::from_utf8_lossy(&rules.stdout);
    // The table that makes the destination local answers every question the
    // same way, including the one the kernel asks about the *source* of the
    // frame: "where would a reply to this go?" It would say "here", and a
    // frame whose source claims to be local, arriving from a non-local
    // address, is a martian. Routing the marked traffic that is headed for a
    // sandbox the ordinary way keeps that answer a plain unicast route; it
    // comes first so the general rule below never sees it.
    let to_sandboxes = format!("to {sandbox_network}");
    if !listed.lines().any(|line| {
        line.contains(&rule) && line.contains(&to_sandboxes) && line.contains("lookup main")
    }) {
        command::status(
            "ip",
            &[
                "rule",
                "add",
                "fwmark",
                &mark,
                "to",
                &sandbox_network,
                "lookup",
                "main",
                "priority",
                &sandbox_priority,
            ],
        )
        .with_context(|| format!("add the sandbox route rule for {rule}"))?;
    }
    if !listed.lines().any(|line| {
        line.contains(&rule) && line.contains(&table) && !line.contains(" to ")
    }) {
        // `ip` takes the selector keyword and its value as separate words.
        command::status(
            "ip",
            &[
                "rule",
                "add",
                "fwmark",
                &mark,
                "lookup",
                &table,
                "priority",
                &local_priority,
            ],
        )
        .with_context(|| format!("add routing rule for {rule}"))?;
    }
    let routes = command::output("ip", &["route", "show", "table", &table])
        .with_context(|| format!("ip route show table {table}"))?;
    let listed = String::from_utf8_lossy(&routes.stdout);
    if !listed
        .lines()
        .any(|line| line.starts_with("local ") && line.contains(" dev lo"))
    {
        command::status(
            "ip",
            &[
                "route",
                "add",
                "local",
                "0.0.0.0/0",
                "dev",
                "lo",
                "table",
                &table,
            ],
        )
        .with_context(|| format!("add the local route to table {table}"))?;
    }
    Ok(())
}

/// Port the startup probe targets; the discard service needs no listener.
const PROBE_PORT: u16 = 9;
/// How long the kernel gets to answer ARP before startup gives up.
const NEIGHBOUR_TIMEOUT: Duration = Duration::from_secs(2);
const NEIGHBOUR_POLL: Duration = Duration::from_millis(50);

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;
const ATF_COM: u32 = 0x2;

/// The path a sandbox's traffic takes once it leaves the host: the address it
/// appears to come from, and the hardware address it is sent to.
pub struct Egress {
    /// Name of the interface the default route uses.
    pub interface: String,
    /// IPv4 address of that interface; traffic from a sandbox is rewritten to
    /// carry it as the source address.
    pub source: Ipv4Addr,
    /// Hardware address of that interface; rewritten frames carry it as their
    /// source address at the link layer.
    pub source_mac: [u8; 6],
    /// Hardware address of the default route's next hop; every forwarded frame
    /// is sent there.
    pub next_hop_mac: [u8; 6],
}

/// Resolves the host's egress path on the default route.
///
/// This has to be known before the eBPF programs are loaded: the daemon bakes
/// the addresses into them as constants. The kernel only resolves a neighbour
/// once traffic is actually sent, so a datagram to the discard port warms the
/// table first; the payload is irrelevant, the ARP round trip is not. The same
/// datagram socket reports the source address the kernel picked for that
/// route, and the interface MAC comes from sysfs.
pub fn egress() -> Result<Egress> {
    let routes = fs::read_to_string("/proc/net/route").context("read /proc/net/route")?;
    let (interface, gateway) = parse_default_route(&routes)
        .ok_or_else(|| anyhow!("no default route with a gateway in /proc/net/route"))?;
    if gateway.is_unspecified() {
        return Err(anyhow!(
            "default route has no next hop address; cannot resolve its MAC"
        ));
    }
    let socket =
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).context("open the neighbour probe socket")?;
    // Connecting on UDP only records the route; the send is what makes the
    // kernel resolve the gateway's hardware address on that route's device.
    socket
        .connect((gateway, PROBE_PORT))
        .with_context(|| format!("route traffic to {gateway}"))?;
    let source = match socket.local_addr()?.ip() {
        IpAddr::V4(source) => source,
        IpAddr::V6(source) => {
            return Err(anyhow!("default route uses IPv6 source address {source}"));
        }
    };
    socket
        .send(b"\0")
        .with_context(|| format!("probe {gateway} for its MAC"))?;

    let deadline = Instant::now() + NEIGHBOUR_TIMEOUT;
    loop {
        if let Some(next_hop_mac) = neighbour_mac(gateway)? {
            return Ok(Egress {
                source_mac: interface_mac(&interface)?,
                interface,
                source,
                next_hop_mac,
            });
        }
        if Instant::now() >= deadline {
            return Err(anyhow!("no ARP reply from default gateway {gateway}"));
        }
        thread::sleep(NEIGHBOUR_POLL);
    }
}

/// Hardware address of the interface with this name.
fn interface_mac(interface: &str) -> Result<[u8; 6]> {
    let path = format!("/sys/class/net/{interface}/address");
    let text = fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    parse_mac(text.trim()).ok_or_else(|| anyhow!("{path} does not hold a MAC address"))
}

/// The resolved hardware address of `ip`, if the kernel has one.
fn neighbour_mac(ip: Ipv4Addr) -> Result<Option<[u8; 6]>> {
    let table = fs::read_to_string("/proc/net/arp").context("read /proc/net/arp")?;
    Ok(parse_neighbour(&table, ip))
}

/// Interface and gateway of the first default route that has one in
/// `/proc/net/route`.
///
/// Addresses in this table are the four bytes of the address read as a native
/// `u32`, so the hex is parsed and turned back into bytes in host order. A
/// default route needs `RTF_UP` and `RTF_GATEWAY`: without the latter it is a
/// device route with no next hop to resolve.
fn parse_default_route(table: &str) -> Option<(String, Ipv4Addr)> {
    table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let interface = fields.next()?;
        let destination = fields.next()?;
        let gateway = fields.next()?;
        let flags = parse_hex(fields.next()?)?;
        if destination != "00000000" || flags & (RTF_UP | RTF_GATEWAY) != (RTF_UP | RTF_GATEWAY) {
            return None;
        }
        let address = u32::from_str_radix(gateway, 16).ok()?;
        Some((interface.to_owned(), Ipv4Addr::from(address.to_le_bytes())))
    })
}

/// The complete (`ATF_COM`) `/proc/net/arp` entry for `ip`.
fn parse_neighbour(table: &str, ip: Ipv4Addr) -> Option<[u8; 6]> {
    table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let address: Ipv4Addr = fields.next()?.parse().ok()?;
        let _hw_type = fields.next()?;
        let flags = parse_hex(fields.next()?)?;
        let hardware = fields.next()?;
        if address != ip || flags & ATF_COM == 0 {
            return None;
        }
        parse_mac(hardware)
    })
}

/// Parses a hex field, with or without the `0x` prefix the kernel prints in
/// some of these tables.
fn parse_hex(text: &str) -> Option<u32> {
    u32::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).ok()
}

/// Parses a `aa:bb:cc:dd:ee:ff` hardware address; nothing shorter or longer
/// counts.
fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut octets = text.split(':');
    for octet in &mut mac {
        *octet = u8::from_str_radix(octets.next()?, 16).ok()?;
    }
    octets.next().is_none().then_some(mac)
}

/// Renders a hardware address as `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(address: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        address[0], address[1], address[2], address[3], address[4], address[5]
    )
}

/// Whether a network namespace with this name exists on the host.
pub fn namespace_exists(ns: &str) -> bool {
    Path::new("/var/run/netns").join(ns).exists()
}

/// Name of the host end of the veth pair of the sandbox with this address.
///
/// The name is the address itself. A dotted IPv4 address is at most fifteen
/// bytes, which is exactly what the kernel allows an interface name.
pub fn veth_name(address: Ipv4Addr) -> String {
    address.to_string()
}

/// Addresses of the sandbox veths currently present on the host: every
/// interface whose name is an address in `network`.
pub fn sandbox_veths(network: &Network) -> Result<Vec<Ipv4Addr>> {
    let mut addresses = Vec::new();
    for entry in fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        if let Some(address) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<Ipv4Addr>().ok())
            && network.contains(address)
        {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Creates the empty network namespace `ns`.
pub fn create_namespace(ns: &str) -> Result<()> {
    command::status("ip", &["netns", "add", ns])
        .map_err(|e| error::coded(ErrorCode::IoError, e.to_string()))
}

/// Removes namespace `ns`. Best effort: it may already be gone.
pub fn delete_namespace(ns: &str) {
    let _ = command::status("ip", &["netns", "del", ns]);
}

/// Wires the sandbox namespace up.
///
/// One veth pair: the host end `veth` stays here for the eBPF datapath, the
/// peer is named `eth0` and lands directly in `ns`. The kernel moves frames
/// between the two ends with no userspace involvement.
pub fn attach_interface(ns: &str, veth: &str, ident: &str) -> Result<()> {
    let ident_cidr = format!("{ident}/32");
    let steps: &[&[&str]] = &[
        // The veth is named after an address, so every command says which
        // argument is the device instead of leaving `ip` to guess.
        &[
            "link", "add", "name", veth, "type", "veth", "peer", "name", "eth0", "netns", ns,
        ],
        &["link", "set", "dev", veth, "up"],
        &["netns", "exec", ns, "ip", "link", "set", "lo", "up"],
        // Every sandbox shares the same MAC, just like the ident address.
        &[
            "netns",
            "exec",
            ns,
            "ip",
            "link",
            "set",
            "eth0",
            "address",
            SANDBOX_MAC,
        ],
        &[
            "netns",
            "exec",
            ns,
            "ip",
            "addr",
            "add",
            &ident_cidr,
            "dev",
            "eth0",
        ],
        &["netns", "exec", ns, "ip", "link", "set", "eth0", "up"],
        &[
            "netns",
            "exec",
            ns,
            "ip",
            "route",
            "add",
            "default",
            "via",
            GATEWAY_ADDR,
            "dev",
            "eth0",
            "onlink",
        ],
    ];
    for step in steps {
        command::status("ip", step).map_err(|e| error::coded(ErrorCode::IoError, e.to_string()))?;
    }
    Ok(())
}

/// Picks the address a new sandbox is known by on the host: the lowest one in
/// `network` that is free.
///
/// An address named by a live veth or held by a recorded sandbox is off
/// limits. Either source alone would do while both are intact; together they
/// keep an address from being handed out twice when the state file is lost or
/// a veth outlives its record.
pub fn allocate_address(network: &Network, recorded: &[Ipv4Addr]) -> Result<Ipv4Addr> {
    let mut taken: BTreeSet<Ipv4Addr> = sandbox_veths(network)?.into_iter().collect();
    taken.extend(recorded);
    network.free_address(&taken).ok_or_else(|| {
        error::coded(
            ErrorCode::CommandFailed,
            format!("sandbox address pool {network} is exhausted"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlo1\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
wlo1\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
";

    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x2         a4:2b:8c:11:22:33     *        wlo1
192.168.0.9      0x1         0x0         00:00:00:00:00:00     *        wlo1
";

    #[test]
    fn network_parses_only_a_network_address_in_range() {
        let network: Network = "10.88.0.0/24".parse().unwrap();
        assert_eq!(network, DEFAULT_NETWORK);
        assert_eq!(network.to_string(), "10.88.0.0/24");
        assert!("10.88.0.1/24".parse::<Network>().is_err());
        assert!("10.88.0.0".parse::<Network>().is_err());
        assert!("10.0.0.0/8".parse::<Network>().is_err());
        assert!("10.88.0.0/31".parse::<Network>().is_err());
        assert!("ten/24".parse::<Network>().is_err());
    }

    #[test]
    fn network_contains_only_its_own_addresses() {
        assert!(DEFAULT_NETWORK.contains(Ipv4Addr::new(10, 88, 0, 2)));
        assert!(DEFAULT_NETWORK.contains(Ipv4Addr::new(10, 88, 0, 255)));
        assert!(!DEFAULT_NETWORK.contains(Ipv4Addr::new(10, 88, 1, 2)));
        assert!(!DEFAULT_NETWORK.contains(Ipv4Addr::new(192, 168, 0, 2)));
        assert_eq!(DEFAULT_NETWORK.gateway(), Ipv4Addr::new(10, 88, 0, 1));
    }

    #[test]
    fn allocation_skips_reserved_and_taken_addresses() {
        let mut taken = BTreeSet::new();
        // The network address and the gateway's are never handed out.
        assert_eq!(
            DEFAULT_NETWORK.free_address(&taken),
            Some(Ipv4Addr::new(10, 88, 0, 2))
        );
        taken.insert(Ipv4Addr::new(10, 88, 0, 2));
        taken.insert(Ipv4Addr::new(10, 88, 0, 4));
        assert_eq!(
            DEFAULT_NETWORK.free_address(&taken),
            Some(Ipv4Addr::new(10, 88, 0, 3))
        );
        // A freed address is reused before the pool grows.
        taken.remove(&Ipv4Addr::new(10, 88, 0, 2));
        assert_eq!(
            DEFAULT_NETWORK.free_address(&taken),
            Some(Ipv4Addr::new(10, 88, 0, 2))
        );
    }

    #[test]
    fn allocation_ends_before_the_broadcast_address() {
        let network: Network = "10.88.0.0/30".parse().unwrap();
        let only = Ipv4Addr::new(10, 88, 0, 2);
        assert_eq!(network.sandbox_addresses().collect::<Vec<_>>(), [only]);
        assert_eq!(network.free_address(&BTreeSet::from([only])), None);
    }

    #[test]
    fn veth_is_named_after_its_address() {
        assert_eq!(veth_name(Ipv4Addr::new(10, 88, 0, 2)), "10.88.0.2");
        // The longest possible name still fits an interface name.
        assert_eq!(veth_name(Ipv4Addr::new(255, 255, 255, 255)).len(), 15);
    }

    #[test]
    fn default_route_is_read_in_host_byte_order() {
        assert_eq!(
            parse_default_route(ROUTES),
            Some(("wlo1".to_owned(), Ipv4Addr::new(192, 168, 0, 1)))
        );
    }

    #[test]
    fn default_route_without_a_gateway_is_skipped() {
        // A device route (flags 0001) is not a next hop.
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlo1\t00000000\t00000000\t0001\t0\t0\t600\t00000000\t0\t0\t0
";
        assert_eq!(parse_default_route(table), None);
    }

    #[test]
    fn table_without_a_default_route_has_no_gateway() {
        let only_lan = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlo1\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        assert_eq!(parse_default_route(only_lan), None);
        let header_only =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        assert_eq!(parse_default_route(header_only), None);
        assert_eq!(parse_default_route(""), None);
    }

    #[test]
    fn neighbour_returns_the_complete_entry() {
        assert_eq!(
            parse_neighbour(ARP, Ipv4Addr::new(192, 168, 0, 1)),
            Some([0xa4, 0x2b, 0x8c, 0x11, 0x22, 0x33])
        );
    }

    #[test]
    fn neighbour_skips_incomplete_and_unrelated_entries() {
        // Present but unresolved.
        assert_eq!(parse_neighbour(ARP, Ipv4Addr::new(192, 168, 0, 9)), None);
        // Not in the table at all.
        assert_eq!(parse_neighbour(ARP, Ipv4Addr::new(192, 168, 0, 2)), None);
    }

    #[test]
    fn mac_addresses_parse_only_in_full() {
        assert_eq!(
            parse_mac("02:53:42:58:00:21"),
            Some([0x02, 0x53, 0x42, 0x58, 0x00, 0x21])
        );
        assert_eq!(parse_mac("02:53:42:58:00"), None);
        assert_eq!(parse_mac("02:53:42:58:00:21:00"), None);
        assert_eq!(parse_mac("02:53:42:58:00:zz"), None);
        assert_eq!(parse_mac(""), None);
    }

    #[test]
    fn hex_fields_accept_the_kernel_prefix() {
        assert_eq!(parse_hex("0x2"), Some(2));
        assert_eq!(parse_hex("0003"), Some(3));
        assert_eq!(parse_hex(""), None);
        assert_eq!(parse_hex("nonsense"), None);
    }

    #[test]
    fn mac_addresses_render_with_two_digits_per_octet() {
        assert_eq!(
            format_mac([0x02, 0x00, 0xab, 0xff, 0x10, 0x01]),
            "02:00:ab:ff:10:01"
        );
    }
}
