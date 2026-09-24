//! The XDP programs on the two devices, loaded and attached with aya, a pure
//! Rust eBPF loader that speaks the bpf(2) syscall itself: no libbpf, no libelf.
//!
//! The ingress device carries the sockfilter, the same
//! `underlay/ebpf/sockfilter_bpfel.o` the Go relay embeds through bpf2go and
//! the C relay through `.incbin`, embedded here with `include_bytes!`.
//! It matches address and port in a map, drops fragments and redirects the rest
//! into the socket registered for the queue. Everything else, ARP and ICMP included,
//! carries on into the kernel stack untouched.
//!
//! The egress device carries a two-instruction `XDP_PASS`, because mlx5 only
//! opens a queue's `AF_XDP` rings while the device is in XDP mode; see `bpf/xdp_pass.c`
//! for why it's a committed object rather than assembled in memory.
//!
//! Attaching normally creates a `bpf_link`, so the program leaves the device
//! when this process does, however it goes. aya falls back to the legacy
//! netlink attach if `bpf_link_create` returns `EINVAL`, and that one is
//! undone by a `Drop` that a `SIGKILL` or a crash does not run, so on a kernel
//! old enough to take the fallback, a hard kill can leave the program on the
//! device. On this rig (6.8) it always takes the `bpf_link` path.

use std::os::fd::BorrowedFd;

use anyhow::{Context, Result};
use aya::maps::{HashMap, XskMap};
use aya::programs::{Xdp, XdpMode};
use aya::{Ebpf, EbpfLoader};

const SOCKFILTER: &[u8] = include_bytes!("../../underlay/ebpf/sockfilter_bpfel.o");
const XDP_PASS: &[u8] = include_bytes!("../bpf/xdp_pass.o");

const FILTER_PROGRAM: &str = "bpf_sock_filter";
const PASS_PROGRAM: &str = "afxdp_txpass";
const FILTER_MAP: &str = "sock_map_flt";
const XSKS_MAP: &str = "xsks_map";

/// An interface with an XDP program on it. Dropping it detaches the program
/// and releases the maps.
pub struct XdpIface {
    ifindex: u32,
    ebpf: Ebpf,
}

impl XdpIface {
    /// Attaches the sockfilter to the ingress device.
    pub fn attach_filter(iface: &str) -> Result<Self> {
        Self::attach(iface, SOCKFILTER, FILTER_PROGRAM)
    }

    /// Attaches the bare `XDP_PASS` to the egress device: afxdp.NewTxInterface.
    pub fn attach_pass(iface: &str) -> Result<Self> {
        Self::attach(iface, XDP_PASS, PASS_PROGRAM)
    }

    fn attach(iface: &str, object: &[u8], program: &str) -> Result<Self> {
        let ifindex = crate::net::iface_index(iface)?;
        // These objects have no CO-RE relocations, so no kernel BTF is wanted
        // for them. btf(None) keeps aya from relocating against it; it does
        // not save the parse, which aya 0.14's EbpfLoader::new has already
        // done, and whose freed pages stay in this relay's resident set.
        let mut ebpf = EbpfLoader::new()
            .btf(None)
            .load(object)
            .context("load the XDP object")?;
        let xdp: &mut Xdp = ebpf
            .program_mut(program)
            .with_context(|| format!("the object has no program named {program}"))?
            .try_into()
            .with_context(|| format!("{program} is not an XDP program"))?;
        xdp.load().context("load the XDP program into the kernel")?;
        xdp.attach_to_if_index(ifindex, XdpMode::Default)
            .context("attach the XDP program")?;
        Ok(Self { ifindex, ebpf })
    }

    pub const fn ifindex(&self) -> u32 {
        self.ifindex
    }

    /// Tells the sockfilter to redirect `ip:port`: afxdp.Interface.AddAddrPort,
    /// with the 20-byte addrPort key of sockfilter.c, which is 16 bytes of
    /// address, the port in network order, the address family as 4 or 6, and
    /// one byte of padding.
    pub fn add_addr_port(&mut self, ip: [u8; 4], port: u16) -> Result<()> {
        let mut key = [0u8; 20];
        key[..4].copy_from_slice(&ip);
        key[16..18].copy_from_slice(&port.to_be_bytes());
        key[18] = 4;
        let map = self
            .ebpf
            .map_mut(FILTER_MAP)
            .with_context(|| format!("no map named {FILTER_MAP}"))?;
        let mut filter: HashMap<_, [u8; 20], u8> = HashMap::try_from(map)?;
        filter.insert(key, 0u8, 0)?;
        Ok(())
    }

    /// Registers the socket that receives what lands on `queue`.
    pub fn register_xsk(&mut self, queue: u32, fd: BorrowedFd<'_>) -> Result<()> {
        let map = self
            .ebpf
            .map_mut(XSKS_MAP)
            .with_context(|| format!("no map named {XSKS_MAP}"))?;
        let mut xsks = XskMap::try_from(map)?;
        xsks.set(queue, fd, 0)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aya_obj::Object;

    // Loading into the kernel needs root; parsing the objects does not,
    // and it's where a stale or misnamed embedded object would show.
    #[test]
    fn sockfilter_object_has_what_the_relay_uses() {
        let obj = Object::parse(SOCKFILTER).expect("sockfilter parses");
        assert!(
            obj.programs.contains_key(FILTER_PROGRAM),
            "{:?}",
            obj.programs.keys()
        );
        assert!(obj.maps.contains_key(FILTER_MAP), "{:?}", obj.maps.keys());
        assert!(obj.maps.contains_key(XSKS_MAP), "{:?}", obj.maps.keys());
        assert_eq!(obj.license.to_str().unwrap(), "GPL");
    }

    #[test]
    fn pass_object_is_two_instructions() {
        let obj = Object::parse(XDP_PASS).expect("xdp_pass parses");
        assert!(
            obj.programs.contains_key(PASS_PROGRAM),
            "{:?}",
            obj.programs.keys()
        );
        assert!(obj.maps.is_empty());
        let insns: usize = obj.functions.values().map(|f| f.instructions.len()).sum();
        assert_eq!(insns, 2, "r0 = XDP_PASS; exit");
    }
}
