//! What the relay needs from the network stack around its sockets: an
//! interface's index and address, the next hop, the RSS table, and whether the
//! egress device will checksum for it. All of it through sysfs, /proc, ethtool
//! and generic netlink over rustix, none of it needing `unsafe`.

use std::fs;
use std::os::fd::OwnedFd;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, netlink};

/// The interface's index, from the kernel: a socket belongs to the network
/// namespace the process is in, and so does the answer.
pub fn iface_index(name: &str) -> Result<u32> {
    let sock = rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    rustix::net::netdevice::name_to_index(&sock, name).with_context(|| format!("interface {name}"))
}

/// The interface's MAC address, from sysfs. `ip netns exec` mounts a sysfs
/// that describes the namespace it enters, which is how every relay here is
/// started; a process that entered a namespace some other way would read the
/// host's.
pub fn iface_mac(name: &str) -> Result<[u8; 6]> {
    let path = format!("/sys/class/net/{name}/address");
    let s = fs::read_to_string(&path).with_context(|| format!("interface {name}"))?;
    parse_mac(s.trim()).with_context(|| format!("{path}: {:?} is not a MAC address", s.trim()))
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut mac {
        let p = parts.next()?;
        if p.len() != 2 {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The MAC forwarded frames are addressed to, and the address it belongs to.
#[derive(Debug)]
pub struct Neighbour {
    pub mac: [u8; 6],
    pub ip: String,
}

/// ether.NextHop: the one neighbour on `iface` in /proc/net/arp, or the one at
/// `want`. A stateless relay on a point-to-point link resolves its peer once,
/// and an ambiguous setup is an error before any traffic moves.
pub fn next_hop(iface: &str, want: Option<&str>) -> Result<Neighbour> {
    let table = fs::read_to_string("/proc/net/arp").context("read the neighbour table")?;
    pick_neighbour(&table, iface, want)
}

fn pick_neighbour(table: &str, iface: &str, want: Option<&str>) -> Result<Neighbour> {
    // An empty -next-hop is no preference, as in ether.NextHop and relay-c.
    let want = want.filter(|w| !w.is_empty());
    // IP address, HW type, Flags, HW address, Mask, Device
    let found: Vec<(&str, &str)> = table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 6 || f[5] != iface || f[3] == "00:00:00:00:00:00" {
                return None;
            }
            if want.is_some_and(|w| w != f[0]) {
                return None;
            }
            Some((f[0], f[3]))
        })
        .collect();
    match (found.as_slice(), want) {
        ([], Some(w)) => bail!(
            "no neighbour entry for {w} on {iface}; add one with `ip neigh replace {w} lladdr <mac> dev {iface}`"
        ),
        ([], None) => bail!("no neighbours on {iface} to forward to; pass -next-hop"),
        ([(ip, mac)], _) => Ok(Neighbour {
            mac: parse_mac(mac).with_context(|| format!("neighbour {ip}: bad MAC {mac}"))?,
            ip: (*ip).to_string(),
        }),
        (many, _) => {
            let ips: Vec<&str> = many.iter().map(|(ip, _)| *ip).collect();
            bail!(
                "{iface} has {} neighbours ({}); pass -next-hop to choose",
                many.len(),
                ips.join(", ")
            )
        }
    }
}

/// Points an interface's whole RSS indirection table at queue 0 for as long
/// as it lives, and puts the even spread back when dropped.
/// It's xdprelay.SteerRSS by the same means, `ethtool -X`; the C relay uses
/// the ioctl underneath, which in Rust would be an `unsafe` call for
/// something that runs twice per process.
pub struct RssSteer {
    iface: String,
    queues: u32,
}

impl RssSteer {
    /// Collapses the table and returns the guard that restores it. It refuses
    /// a table that is not the even spread `ethtool -X equal N` writes, since
    /// that is the one table `ethtool -X` can put back; xdprelay.SteerRSS and
    /// relay-c refuse the same tables.
    ///
    /// The release profile aborts on panic, which runs no `Drop`, so the
    /// guard also installs a panic hook that restores the table before the
    /// abort. The Go relay's defers run during a panic and the C relay's
    /// `die` exits through `atexit`; without the hook a panic here would be
    /// the one exit of the three that leaves the NIC on one queue.
    pub fn collapse(iface: &str) -> Result<Self> {
        let out =
            ethtool(&["-x", iface]).with_context(|| format!("read the RSS table of {iface}"))?;
        let queues = parse_rss_queues(&out)
            .with_context(|| format!("could not find the queue count in `ethtool -x {iface}`"))?;
        ensure!(
            is_even_spread(&parse_rss_table(&out), queues),
            "the RSS table of {iface} is not the even spread over its {queues} receive rings, \
             which is the one table `ethtool -X` can put back; pass -rss=false and steer it yourself"
        );
        ethtool(&["-X", iface, "equal", "1"])?;
        let hook_iface = iface.to_string();
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            default_hook(info);
            restore_rss(&hook_iface, queues);
        }));
        Ok(Self {
            iface: iface.to_string(),
            queues,
        })
    }
}

impl Drop for RssSteer {
    fn drop(&mut self) {
        // The table is restored below; a panic after this point must not
        // restore it a second time. take_hook panics on a panicking thread.
        if !std::thread::panicking() {
            drop(std::panic::take_hook());
        }
        restore_rss(&self.iface, self.queues);
    }
}

/// Spreads `iface`'s RSS table over `queues` again. Reported rather than
/// returned: leaving the table collapsed onto one queue silently halves the
/// next unrelated thing that uses this NIC.
fn restore_rss(iface: &str, queues: u32) {
    if let Err(e) = ethtool(&["-X", iface, "equal", &queues.to_string()]) {
        eprintln!("rs_afxdp: restore the RSS table of {iface}: {e:#}");
    }
}

/// How many receive queues the table spreads over, from the heading of
/// `ethtool -x`: "RX flow hash indirection table for bottom_1 with 24 RX ring(s):".
/// The indirection table from `ethtool -x`: the entries of every
/// "  <index>:  <queue> <queue> ..." row before the hash key, in order.
fn parse_rss_table(out: &str) -> Vec<u32> {
    out.lines()
        .take_while(|l| !l.starts_with("RSS hash key"))
        .filter_map(|l| {
            let (index, queues) = l.trim_start().split_once(':')?;
            index.parse::<u32>().ok()?;
            Some(queues)
        })
        .flat_map(|q| q.split_whitespace().map_while(|v| v.parse().ok()))
        .collect()
}

/// Whether table is what `ethtool -X equal queues` writes: entry i is queue
/// i % queues.
fn is_even_spread(table: &[u32], queues: u32) -> bool {
    !table.is_empty()
        && queues > 0
        && table
            .iter()
            .enumerate()
            .all(|(i, &q)| u64::from(q) == i as u64 % u64::from(queues))
}

fn parse_rss_queues(out: &str) -> Option<u32> {
    out.lines().find_map(|l| {
        l.split_once(" with ")?
            .1
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

fn ethtool(args: &[&str]) -> Result<String> {
    let out = Command::new("ethtool")
        .args(args)
        .output()
        .context("run ethtool")?;
    if !out.status.success() {
        bail!(
            "ethtool {}: {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// The AF_XDP TX checksum capability over generic netlink, as
// underlay/afxdp/netdev.go reads it: resolve the "netdev" family's id, then
// NETDEV_CMD_DEV_GET for the interface and read NETDEV_A_DEV_XSK_FEATURES.
const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLA_HDRLEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NETDEV_CMD_DEV_GET: u8 = 1;
const NETDEV_A_DEV_IFINDEX: u16 = 1;
const NETDEV_A_DEV_XSK_FEATURES: u16 = 6;
const NETDEV_XSK_FLAGS_TX_CHECKSUM: u64 = 1 << 1;

/// Reports whether the kernel advertises `AF_XDP` TX checksum offload for the
/// device, through the netdev generic-netlink family.
pub fn netdev_tx_checksum(ifindex: u32) -> Result<bool> {
    let sock = rustix::net::socket(
        AddressFamily::NETLINK,
        SocketType::RAW,
        Some(netlink::GENERIC),
    )
    .context("open a generic netlink socket")?;

    let reply = genl_talk(
        &sock,
        &genl_request(
            GENL_ID_CTRL,
            CTRL_CMD_GETFAMILY,
            1,
            CTRL_ATTR_FAMILY_NAME,
            b"netdev\0",
        ),
    )
    .context("look up the netdev generic-netlink family")?;
    let family = attrs(&reply)
        .find(|(t, _)| *t == CTRL_ATTR_FAMILY_ID)
        .and_then(|(_, v)| v.get(..2))
        .map(|v| u16::from_ne_bytes([v[0], v[1]]))
        .context("generic-netlink family id missing")?;

    let reply = genl_talk(
        &sock,
        &genl_request(
            family,
            NETDEV_CMD_DEV_GET,
            2,
            NETDEV_A_DEV_IFINDEX,
            &ifindex.to_ne_bytes(),
        ),
    )
    .context("query the device's XSK features")?;
    let features = attrs(&reply)
        .find(|(t, _)| *t == NETDEV_A_DEV_XSK_FEATURES)
        .and_then(|(_, v)| v.get(..8))
        .map_or(0, |v| {
            u64::from_ne_bytes(v.try_into().expect("eight bytes"))
        });
    Ok(features & NETDEV_XSK_FLAGS_TX_CHECKSUM != 0)
}

/// One request: netlink header, generic-netlink header, one attribute.
fn genl_request(family: u16, cmd: u8, seq: u32, attr_type: u16, attr: &[u8]) -> Vec<u8> {
    let attr_len = NLA_HDRLEN + attr.len();
    let total = NLMSG_HDRLEN + GENL_HDRLEN + align4(attr_len);
    let mut m = Vec::with_capacity(total);
    m.extend_from_slice(&(total as u32).to_ne_bytes());
    m.extend_from_slice(&family.to_ne_bytes());
    m.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    // The port id, which the kernel fills in, then the genlmsghdr: the
    // command, version 1, and two reserved bytes.
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[cmd, 1, 0, 0]);
    m.extend_from_slice(&(attr_len as u16).to_ne_bytes());
    m.extend_from_slice(&attr_type.to_ne_bytes());
    m.extend_from_slice(attr);
    m.resize(total, 0);
    m
}

/// Sends one request and reads its one reply. `NLM_F_ACK` is omitted because
/// a GET returns data followed by an ACK. The unread ACK would be mistaken for
/// the next request's response.
fn genl_talk(sock: &OwnedFd, req: &[u8]) -> Result<Vec<u8>> {
    rustix::net::send(sock, req, SendFlags::empty())?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = rustix::net::recv(sock, &mut buf[..], RecvFlags::empty())?;
    ensure!(n >= NLMSG_HDRLEN, "short netlink reply ({n} bytes)");
    let len = u32::from_ne_bytes(buf[0..4].try_into().expect("four bytes")) as usize;
    ensure!(
        (NLMSG_HDRLEN..=n).contains(&len),
        "netlink reply claims {len} bytes of {n}"
    );
    if u16::from_ne_bytes([buf[4], buf[5]]) == NLMSG_ERROR {
        ensure!(len >= NLMSG_HDRLEN + 4, "short netlink error");
        let code = i32::from_ne_bytes(buf[16..20].try_into().expect("four bytes"));
        bail!("netlink: {}", std::io::Error::from_raw_os_error(-code));
    }
    buf.truncate(len);
    Ok(buf)
}

/// Walks the attributes after the generic-netlink header of one message.
fn attrs(msg: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut rest = msg.get(NLMSG_HDRLEN + GENL_HDRLEN..).unwrap_or(&[]);
    std::iter::from_fn(move || {
        let hdr = rest.get(..NLA_HDRLEN)?;
        let len = usize::from(u16::from_ne_bytes([hdr[0], hdr[1]]));
        let ty = u16::from_ne_bytes([hdr[2], hdr[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > rest.len() {
            return None;
        }
        let value = &rest[NLA_HDRLEN..len];
        rest = rest.get(align4(len)..).unwrap_or(&[]);
        Some((ty, value))
    })
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
10.0.2.2         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2
10.0.1.1         0x1         0x2         58:a2:e1:04:a9:da     *        bottom_1
10.0.2.9         0x1         0x0         00:00:00:00:00:00     *        bottom_2
";

    #[test]
    fn mac_round_trip() {
        let mac = parse_mac("58:a2:e1:04:a9:9b").unwrap();
        assert_eq!(mac, [0x58, 0xa2, 0xe1, 0x04, 0xa9, 0x9b]);
        assert_eq!(format_mac(mac), "58:a2:e1:04:a9:9b");
        for bad in [
            "",
            "58:a2:e1:04:a9",
            "58:a2:e1:04:a9:9b:00",
            "58:a2:e1:04:a9:zz",
            "58a2e104a99b",
        ] {
            assert!(parse_mac(bad).is_none(), "{bad:?} accepted");
        }
    }

    #[test]
    fn next_hop_picks_the_one_neighbour() {
        let n = pick_neighbour(ARP, "bottom_2", None).unwrap();
        assert_eq!(n.ip, "10.0.2.2");
        assert_eq!(format_mac(n.mac), "58:a2:e1:04:a9:9b");
        let n = pick_neighbour(ARP, "bottom_1", Some("10.0.1.1")).unwrap();
        assert_eq!(n.ip, "10.0.1.1");
        let n = pick_neighbour(ARP, "bottom_2", Some("")).unwrap();
        assert_eq!(n.ip, "10.0.2.2", "an empty -next-hop is no preference");
    }

    #[test]
    fn next_hop_refuses_ambiguity_and_absence() {
        let err = pick_neighbour(ARP, "bottom_3", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no neighbours on bottom_3"), "{err}");
        let err = pick_neighbour(ARP, "bottom_2", Some("10.0.2.7"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("ip neigh replace 10.0.2.7"), "{err}");
        let two = format!(
            "{ARP}10.0.2.3         0x1         0x2         58:a2:e1:04:a9:9c     *        bottom_2\n"
        );
        let err = pick_neighbour(&two, "bottom_2", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("2 neighbours (10.0.2.2, 10.0.2.3)"), "{err}");
    }

    #[test]
    fn rss_queue_count() {
        let out = "\nRX flow hash indirection table for bottom_1 with 24 RX ring(s):\n    0:      0     1\n";
        assert_eq!(parse_rss_queues(out), Some(24));
        assert_eq!(parse_rss_queues("nothing here"), None);
    }

    /// `ethtool -x` as this rig's mlx5 prints it, cut to 16 entries.
    const ETHTOOL_X: &str = "
RX flow hash indirection table for bottom_1 with 4 RX ring(s):
    0:      0     1     2     3     0     1     2     3
    8:      0     1     2     3     0     1     2     3
RSS hash key:
ab:32:56:fc:e0:6a:28:b5
RSS hash function:
    toeplitz: on
";

    #[test]
    fn rss_table_even_spread() {
        let table = parse_rss_table(ETHTOOL_X);
        assert_eq!(table.len(), 16);
        assert!(is_even_spread(&table, 4));
        assert!(
            !is_even_spread(&table, 2),
            "a spread over 4 is not one over 2"
        );
        let collapsed = ETHTOOL_X.replace("0     1     2     3", "0     0     0     0");
        assert!(!is_even_spread(&parse_rss_table(&collapsed), 4));
        assert!(!is_even_spread(&[], 4));
    }

    #[test]
    fn genl_request_layout_and_attribute_walk() {
        let req = genl_request(
            GENL_ID_CTRL,
            CTRL_CMD_GETFAMILY,
            7,
            CTRL_ATTR_FAMILY_NAME,
            b"netdev\0",
        );
        assert_eq!(
            req.len(),
            16 + 4 + 12,
            "7 bytes of attribute padded to 8, plus its header"
        );
        assert_eq!(
            u32::from_ne_bytes(req[0..4].try_into().unwrap()) as usize,
            req.len()
        );
        assert_eq!(u16::from_ne_bytes([req[4], req[5]]), GENL_ID_CTRL);
        assert_eq!(u16::from_ne_bytes([req[6], req[7]]), NLM_F_REQUEST);
        assert_eq!(u32::from_ne_bytes(req[8..12].try_into().unwrap()), 7);
        assert_eq!(&req[16..20], &[CTRL_CMD_GETFAMILY, 1, 0, 0]);
        // A request has the shape of a reply, so the walker can be checked
        // against one built here.
        let found: Vec<(u16, &[u8])> = attrs(&req).collect();
        assert_eq!(found, vec![(CTRL_ATTR_FAMILY_NAME, &b"netdev\0"[..])]);

        let mut two = genl_request(
            0x14,
            NETDEV_CMD_DEV_GET,
            2,
            NETDEV_A_DEV_IFINDEX,
            &9u32.to_ne_bytes(),
        );
        // Append a second attribute by hand: XSK features, 8 bytes.
        two.extend_from_slice(&12u16.to_ne_bytes());
        two.extend_from_slice(&NETDEV_A_DEV_XSK_FEATURES.to_ne_bytes());
        two.extend_from_slice(&3u64.to_ne_bytes());
        let found: Vec<(u16, &[u8])> = attrs(&two).collect();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], (NETDEV_A_DEV_IFINDEX, &9u32.to_ne_bytes()[..]));
        assert_eq!(found[1].0, NETDEV_A_DEV_XSK_FEATURES);
        assert_eq!(
            u64::from_ne_bytes(found[1].1.try_into().unwrap()) & NETDEV_XSK_FLAGS_TX_CHECKSUM,
            2
        );
        // A truncated attribute ends the walk rather than reading past the end.
        let cut = &two[..two.len() - 3];
        assert_eq!(attrs(cut).count(), 1);
    }
}
