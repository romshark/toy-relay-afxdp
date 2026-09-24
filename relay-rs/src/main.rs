//! AF_XDP relay equivalent to cmd/go_afxdp. It uses the same packet format,
//! XDP program, UMEM geometry, flags, and deployment settings. README.md
//! documents implementation-specific constraints.

mod ether;
mod net;
mod stats;
mod wire;
mod xdp;
mod xsk;

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use clap::{ArgAction, Parser};
use signal_hook::consts::{SIGINT, SIGTERM};

use stats::{Counters, Reporter, si};

const NAME: &str = "rs_afxdp";

/// The flags of xdprelay.Flags, name for name and default for default, so the
/// registry starts this relay with the same arguments as the Go one.
#[derive(Parser, Debug)]
#[command(name = NAME, about = "cmd/go_afxdp in Rust: an AF_XDP relay for checked datagrams")]
struct Options {
    /// ingress interface (required)
    #[arg(long = "in")]
    in_iface: String,
    /// egress interface; defaults to -in
    #[arg(long = "out")]
    out_iface: Option<String>,
    /// address to receive on
    #[arg(long, default_value = "10.0.1.2:40000")]
    listen: SocketAddrV4,
    /// address to send from; port 0 reuses the listen port
    #[arg(long, default_value = "10.0.2.1:0")]
    egress: SocketAddrV4,
    /// IP whose MAC every forwarded frame is addressed to; defaults to the one
    /// neighbour on the egress interface
    #[arg(long = "next-hop")]
    next_hop: Option<String>,
    /// NIC queue to bind
    #[arg(long, default_value_t = 0)]
    queue: u32,
    /// point the whole RSS table at the bound queue, and restore it on exit;
    /// refuses a table that is not the even spread over the device's queues
    #[arg(long, default_value_t = true, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", value_parser = parse_go_bool)]
    rss: bool,
    /// how hard to insist on zero-copy: auto asks and takes copy mode if the
    /// driver declines, zerocopy asks and fails if it declines, copy asks for
    /// copy mode
    #[arg(long = "xdp-mode", value_enum, default_value_t = XdpMode::Auto)]
    xdp_mode: XdpMode,
    /// pin the dataplane to this CPU; -1 to leave it alone
    #[arg(long, default_value_t = -1, allow_negative_numbers = true)]
    cpu: i32,
    /// frames per receive batch
    #[arg(long, default_value_t = 64)]
    batch: u32,
    /// UMEM frames per socket
    #[arg(long, default_value_t = 8192)]
    frames: u32,
    /// TTL of forwarded packets
    #[arg(long, default_value_t = 64)]
    ttl: u8,
    /// compute UDP checksums
    #[arg(long, default_value_t = true, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", value_parser = parse_go_bool)]
    csum: bool,
    /// let the NIC compute UDP checksums when it can, instead of the CPU
    #[arg(long = "csum-offload", default_value_t = true, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", value_parser = parse_go_bool)]
    csum_offload: bool,
    /// share one UMEM between the two sockets, so that a received frame is
    /// transmitted from where it lies and no payload is copied
    #[arg(long = "shared-umem", default_value_t = false, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", value_parser = parse_go_bool)]
    shared_umem: bool,
    /// progress interval, 0 to print only the summary
    #[arg(long, default_value = "1s", value_parser = parse_go_duration)]
    stats: Duration,
    /// accepted for the registry's sake and ignored: there is no profiler here
    #[arg(long, hide = true)]
    cpuprofile: Option<String>,
}

/// The values `-xdp-mode` takes, the same three every `AF_XDP` relay here has.
#[derive(Copy, Clone, PartialEq, Eq, Debug, clap::ValueEnum)]
enum XdpMode {
    /// Ask for zero-copy and take copy mode if the driver declines.
    Auto,
    /// Ask for zero-copy and fail if the driver declines.
    Zerocopy,
    /// Require copy mode.
    Copy,
}

impl XdpMode {
    const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Zerocopy => "zerocopy",
            Self::Copy => "copy",
        }
    }
}

/// Converts Go-style single-dash long flags for clap. Values beginning with a
/// dash and letter are ambiguous; registry values do not use that form.
fn promote_single_dashes(args: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut passthrough = false;
    args.into_iter()
        .enumerate()
        .map(|(i, a)| {
            if i == 0 || passthrough {
                return a;
            }
            if a == "--" {
                passthrough = true;
                return a;
            }
            let mut chars = a.chars();
            match (chars.next(), chars.next(), chars.next()) {
                (Some('-'), Some(c), Some(_)) if c.is_ascii_alphabetic() => format!("-{a}"),
                _ => a,
            }
        })
        .collect()
}

/// Go's strconv.ParseBool, which is what Go's flag package reads a boolean
/// flag's value with: 1, t, T, TRUE, true, True and their false counterparts.
/// clap's own parser takes only `true` and `false`.
fn parse_go_bool(s: &str) -> Result<bool, String> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!("{s:?} is not a boolean")),
    }
}

/// Go's time.ParseDuration: an optional sign, then "0" or a sequence of
/// numbers with units, such as "1s", "500ms", "1m30s" or "1.5s". A negative
/// duration comes back as zero, which means what it does to Go's -stats: no
/// reports.
fn parse_go_duration(s: &str) -> Result<Duration, String> {
    let (neg, unsigned) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if unsigned == "0" {
        return Ok(Duration::ZERO);
    }
    if unsigned.is_empty() {
        return Err(format!("invalid duration {s:?}"));
    }
    let mut rest = unsigned;
    let mut total = 0.0f64;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or_else(|| format!("missing unit in duration {s:?}"))?;
        let (num, after) = rest.split_at(num_end);
        let v: f64 = num
            .parse()
            .map_err(|_| format!("bad number in duration {s:?}"))?;
        let unit_end = after
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(after.len());
        let (unit, next) = after.split_at(unit_end);
        let scale = match unit {
            "ns" => 1e-9,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return Err(format!("unknown unit {unit:?} in duration {s:?}")),
        };
        total += v * scale;
        rest = next;
    }
    Ok(if neg {
        Duration::ZERO
    } else {
        Duration::from_secs_f64(total)
    })
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{NAME}: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let o = Options::parse_from(promote_single_dashes(std::env::args()));
    // Every ring is indexed with a mask, by the kernel as well as here, so a
    // size that is not a power of two indexes the wrong slot rather than
    // failing. -frames is halved to size the rings, so it has to be one too.
    ensure!(
        o.frames >= 4 && o.frames.is_power_of_two(),
        "-frames must be a power of two, got {}",
        o.frames
    );
    ensure!(o.batch >= 1, "-batch must be at least 1, got {}", o.batch);
    let out_iface = o.out_iface.clone().unwrap_or_else(|| o.in_iface.clone());
    if o.cpuprofile.is_some() {
        eprintln!("{NAME}: -cpuprofile: no profiler here; ignored");
    }

    let key = wire::key_from_env()?;
    let listen = o.listen;
    let mut egress = o.egress;
    if egress.port() == 0 {
        egress.set_port(listen.port());
    }

    // Everything that has to exist before a NIC is touched, so a typo is an
    // error before the RSS table is collapsed: xdprelay.Config.Resolve.
    let src_mac = net::iface_mac(&out_iface)?;
    let peer = net::next_hop(&out_iface, o.next_hop.as_deref())?;
    let build = ether::Builder::new(src_mac, peer.mac, egress, o.ttl, o.csum);

    // Ctrl-C sets a flag and lets the dataplane unwind, so the RSS table and
    // the XDP programs are put back, rather than killing it where it is. It
    // is installed before the table is collapsed: a signal with its default
    // action would end the process with no Drop run. One that arrives during
    // setup stops the dataplane before its first batch.
    let stopping = Arc::new(AtomicBool::new(false));
    for sig in [SIGINT, SIGTERM] {
        signal_hook::flag::register(sig, Arc::clone(&stopping))
            .context("install the signal handler")?;
    }

    // Resource drops reverse this setup order on every return path.
    let _rss = if o.rss {
        ensure!(
            o.queue == 0,
            "-rss can only steer onto queue 0, not {}; pass -rss=false and steer it yourself",
            o.queue
        );
        Some(
            net::RssSteer::collapse(&o.in_iface)
                .with_context(|| format!("collapse the RSS table of {}", o.in_iface))?,
        )
    } else {
        None
    };
    let mut xin = xdp::XdpIface::attach_filter(&o.in_iface)
        .with_context(|| format!("attach the XDP program to {}", o.in_iface))?;
    xin.add_addr_port(listen.ip().octets(), listen.port())
        .with_context(|| format!("tell the XDP program about {listen}"))?;
    let half = o.frames / 2;
    let rx_conf = xsk::Config {
        queue: o.queue,
        num_frames: o.frames,
        rx_size: half,
        tx_size: half,
        cq_size: half,
        batch: o.batch,
        tx_only: false,
        prefer_zerocopy: o.xdp_mode != XdpMode::Copy,
        no_fallback: o.xdp_mode == XdpMode::Zerocopy,
        ..xsk::Config::default()
    };
    let rx = xsk::Socket::open(rx_conf, xin.ifindex())
        .with_context(|| format!("open queue {} on {}", o.queue, o.in_iface))?;
    xin.register_xsk(o.queue, rx.as_fd())
        .context("register the socket with the XDP program")?;
    let xout = xdp::XdpIface::attach_pass(&out_iface)
        .with_context(|| format!("prepare {out_iface} for AF_XDP TX"))?;
    let tx_conf = xsk::Config {
        queue: o.queue,
        num_frames: o.frames,
        tx_size: half,
        cq_size: half,
        batch: o.batch,
        tx_only: true,
        prefer_zerocopy: o.xdp_mode != XdpMode::Copy,
        no_fallback: o.xdp_mode == XdpMode::Zerocopy,
        ..xsk::Config::default()
    };
    // Either a socket with a UMEM of its own, and a copy per packet, or one
    // bound over the receive socket's, and none.
    let tx = if o.shared_umem {
        TxKind::Shared(
            xsk::SharedTx::open(tx_conf, xout.ifindex(), &rx)
                .with_context(|| format!("open TX queue {} on {out_iface}", o.queue))?,
        )
    } else {
        TxKind::Own(
            xsk::Socket::open(tx_conf, xout.ifindex())
                .with_context(|| format!("open TX queue {} on {out_iface}", o.queue))?,
        )
    };
    if let TxKind::Own(tx) = &tx {
        ensure!(
            tx.tx_frame_len() >= ether::MAX_FRAME,
            "a TX frame holds {} bytes, less than the {}-byte maximum frame",
            tx.tx_frame_len(),
            ether::MAX_FRAME
        );
    }
    let (tx_zerocopy, tx_csum_offload) = match &tx {
        TxKind::Own(t) => (t.is_zerocopy(), t.is_csum_offload()),
        TxKind::Shared(t) => (t.is_zerocopy(), t.is_csum_offload()),
    };

    // Checksum offload requires zero-copy mode and device support. Software
    // checksum calculation shares the payload-copy pass.
    let offload = o.csum_offload && o.csum && tx_csum_offload;

    println!(
        "{NAME}: receiving on {listen} ({} queue {}), sending from {egress} ({out_iface})",
        o.in_iface, o.queue
    );
    println!(
        "  AF_XDP in Rust, one thread{}; rx zerocopy={}, tx zerocopy={}, batch {} (-xdp-mode {})",
        if o.shared_umem {
            ", one UMEM shared by both sockets"
        } else {
            ""
        },
        rx.is_zerocopy(),
        tx_zerocopy,
        o.batch,
        o.xdp_mode.name()
    );
    println!(
        "  {} UMEM frames{}; next hop {} is {}; UDP checksums {}",
        o.frames,
        if o.shared_umem { "" } else { " per socket" },
        peer.ip,
        net::format_mac(peer.mac),
        o.csum
    );
    match (offload, o.csum, o.shared_umem) {
        (true, _, true) => println!(
            "  UDP checksum offloaded to the NIC: the payload is read once, for the MAC, and never copied"
        ),
        (false, true, true) => {
            println!("  UDP checksum on the CPU: the payload is read twice, and never copied");
            if o.csum_offload {
                println!("  note: the device does not offer checksum offload on this queue");
            }
        }
        (true, _, false) => {
            println!("  UDP checksum offloaded to the NIC: the payload is walked once, for the MAC")
        }
        (false, true, false) => {
            println!("  UDP checksum folded into the copy: two walks over the payload, not three");
            if o.csum_offload {
                println!("  note: the device does not offer checksum offload on this queue");
            }
        }
        (false, false, _) => {}
    }
    if o.rss {
        println!("  RSS collapsed onto queue {} for the run\n", o.queue);
    } else {
        println!("  RSS left alone: this socket sees only its share of the hash\n");
    }
    if !rx.is_zerocopy() && o.xdp_mode != XdpMode::Copy {
        println!("  note: the receive queue fell back to copy mode\n");
    }

    if o.cpu >= 0 {
        pin(o.cpu)?;
    }

    // A macro rather than a generic constructor: `Relay<T>` is built here for
    // two different `T`, and a `fn new` would need a `TxHalf` bound wide
    // enough to build with, which is more code than this.
    macro_rules! relay {
        ($tx:expr) => {
            Relay {
                rx,
                tx: $tx,
                build,
                verifier: wire::Verifier::new(&key),
                listen_ip: listen.ip().octets(),
                listen_port: listen.port(),
                offload,
                batch: o.batch as usize,
                counters: Counters::default(),
            }
        };
    }
    let start = Instant::now();
    // The summary prints either way: a submit or flush error is exactly when
    // the counters and the socket statistics explain what happened, and
    // `cmd/run -v` reads them back to say why a row lost packets.
    match tx {
        TxKind::Own(tx) => {
            let mut relay = relay!(tx);
            let r = forward(&mut relay, &stopping, o.stats, start);
            summary(&relay, start.elapsed());
            r
        }
        TxKind::Shared(tx) => {
            let mut relay = relay!(tx);
            let r = forward_zc(&mut relay, &stopping, o.stats, start);
            summary(&relay, start.elapsed());
            r
        }
    }
}

/// Confines the process to one CPU. The relay is one thread, so this is the
/// dataplane's pin; under taskset it is redundant and harmless.
fn pin(cpu: i32) -> Result<()> {
    let cpu = usize::try_from(cpu)?;
    // CpuSet::set indexes a fixed array without a bounds check, so a CPU
    // past its end is a panic rather than the EINVAL Go and C get.
    ensure!(
        cpu < rustix::thread::CpuSet::MAX_CPU,
        "-cpu {cpu} is past the last CPU a CPU set can name ({})",
        rustix::thread::CpuSet::MAX_CPU - 1
    );
    let mut set = rustix::thread::CpuSet::new();
    set.set(cpu);
    rustix::thread::sched_setaffinity(None, &set).with_context(|| format!("pin to CPU {cpu}"))
}

/// Which transmit half was opened, before it is settled into a [`Relay`].
enum TxKind {
    Own(xsk::Socket),
    Shared(xsk::SharedTx),
}

/// Everything the dataplane forwards between.
struct Relay<T> {
    rx: xsk::Socket,
    tx: T,
    build: ether::Builder,
    verifier: wire::Verifier,
    listen_ip: [u8; 4],
    listen_port: u16,
    offload: bool,
    batch: usize,
    counters: Counters,
}

/// The transmit half of a relay: a socket with a UMEM of its own, or one bound
/// over the receive socket's. Only [`summary`] has to treat the two alike; the
/// two dataplanes are written against the concrete types.
trait TxHalf {
    fn xdp_stats(&self) -> Result<xsk::Stats>;
}

impl TxHalf for xsk::Socket {
    fn xdp_stats(&self) -> Result<xsk::Stats> {
        xsk::Socket::stats(self)
    }
}

impl TxHalf for xsk::SharedTx {
    fn xdp_stats(&self) -> Result<xsk::Stats> {
        xsk::SharedTx::stats(self)
    }
}

/// Relays batches between separate UMEMs. Software checksum calculation shares
/// the payload-copy pass.
fn forward(
    r: &mut Relay<xsk::Socket>,
    stopping: &AtomicBool,
    stats_every: Duration,
    start: Instant,
) -> Result<()> {
    let Relay {
        rx,
        tx,
        build,
        verifier,
        listen_ip,
        listen_port,
        offload,
        batch,
        counters: c,
    } = r;
    let (listen_ip, listen_port, offload) = (*listen_ip, *listen_port, *offload);
    let csum = offload.then_some(xsk::CsumOffload {
        start: ether::CSUM_START,
        offset: ether::CSUM_OFFSET,
    });
    let mut descs = vec![xsk::Desc::default(); *batch];
    let mut addrs: Vec<u64> = Vec::with_capacity(*batch);
    let mut lens: Vec<u32> = Vec::with_capacity(*batch);
    let mut reporter = Reporter::new(start, stats_every);
    let mut rounds: u32 = 0;

    while !stopping.load(Ordering::Relaxed) {
        let got = rx.recv(&mut descs);
        if got.is_empty() {
            // Nothing in the ring. The only syscall on the receive path, and
            // a relay that is keeping up never reaches it. An idle round
            // already cost 100 ms; the clock is free.
            rx.wait(100)?;
            rounds = 255;
        } else {
            addrs.clear();
            lens.clear();
            for d in got {
                c.rx_packets += 1;
                c.rx_bytes += u64::from(d.len);

                // Parse locates the payload and keeps validation identical across relays.
                let Some((pkt, _)) = ether::parse(rx.frame(d), listen_ip, listen_port) else {
                    c.filtered += 1;
                    continue;
                };
                let h = match wire::parse_header(pkt) {
                    Ok(h) => h,
                    Err(wire::HeaderError::TooLong) => {
                        c.oversize += 1;
                        continue;
                    }
                    Err(_) => {
                        c.malformed += 1;
                        continue;
                    }
                };
                // Before anything in the header is believed, including where
                // it says to go.
                if !verifier.verify(pkt) {
                    c.bad_mac += 1;
                    continue;
                }

                // Separate sockets use separate UMEMs, so forwarding requires a copy.
                let Some(addr) = tx.next_frame() else {
                    c.tx_errors += 1;
                    continue;
                };
                let payload = wire::payload(pkt);
                let out = tx.frame_mut(addr);
                let (laid, body) = build.layout(out, h.dst_ip, h.dst_port, payload.len());
                // Software checksum calculation shares the copy pass.
                if offload {
                    body.copy_from_slice(payload);
                    build.finish_offload(out, &laid);
                } else {
                    let sum = ether::copy_checksum(body, payload);
                    build.finish_sum(out, &laid, sum);
                }
                addrs.push(addr);
                lens.push(laid.len as u32);
                c.tx_bytes += laid.len as u64;
            }

            // Release the full batch with one fill-ring producer update.
            rx.release(got);

            if !addrs.is_empty() {
                tx.submit(&addrs, &lens, csum).context("submit")?;
                tx.flush_tx().context("flush")?;
                c.tx_packets += addrs.len() as u64;
            }
        }

        // The clock once every few hundred rounds, not every packet.
        rounds = rounds.wrapping_add(1);
        if rounds & 255 == 0 {
            reporter.tick(c);
        }
    }
    Ok(())
}

/// Relays batches through one UMEM. Rejected frames return directly to the fill
/// ring. Transmitted frames return after completion.
fn forward_zc(
    r: &mut Relay<xsk::SharedTx>,
    stopping: &AtomicBool,
    stats_every: Duration,
    start: Instant,
) -> Result<()> {
    let Relay {
        rx,
        tx,
        build,
        verifier,
        listen_ip,
        listen_port,
        offload,
        batch,
        counters: c,
    } = r;
    let (listen_ip, listen_port, offload) = (*listen_ip, *listen_port, *offload);
    let csum = xsk::CsumOffload {
        start: ether::CSUM_START,
        offset: ether::CSUM_OFFSET,
    };
    let md = rx.tx_metadata_len();
    let mut descs = vec![xsk::Desc::default(); *batch];
    let mut addrs: Vec<u64> = Vec::with_capacity(*batch);
    let mut lens: Vec<u32> = Vec::with_capacity(*batch);
    let mut back: Vec<u64> = Vec::with_capacity(*batch);
    // Completions arrive in bursts that need not line up with batches.
    let done_max = 4 * *batch;
    let mut done: Vec<u64> = Vec::with_capacity(done_max);
    let mut reporter = Reporter::new(start, stats_every);
    let mut rounds: u32 = 0;

    while !stopping.load(Ordering::Relaxed) {
        let n = rx.recv(&mut descs).len();
        if n == 0 {
            // Reap completions before waiting so transmitted frames cannot starve RX.
            recycle(rx, tx, &mut done, done_max);
            rx.wait(100)?;
            rounds = 255;
        } else {
            addrs.clear();
            lens.clear();
            back.clear();
            for d in &descs[..n] {
                c.rx_packets += 1;
                c.rx_bytes += u64::from(d.len);

                // Copy parsed values before taking a mutable frame borrow.
                let read = {
                    let frame = rx.frame(d);
                    let Some((pkt, pkt_off)) = ether::parse(frame, listen_ip, listen_port) else {
                        c.filtered += 1;
                        back.push(d.addr);
                        continue;
                    };
                    let h = match wire::parse_header(pkt) {
                        Ok(h) => h,
                        Err(wire::HeaderError::TooLong) => {
                            c.oversize += 1;
                            back.push(d.addr);
                            continue;
                        }
                        Err(_) => {
                            c.malformed += 1;
                            back.push(d.addr);
                            continue;
                        }
                    };
                    // Before anything in the header is believed, including
                    // where it says to go.
                    if !verifier.verify(pkt) {
                        c.bad_mac += 1;
                        back.push(d.addr);
                        continue;
                    }
                    // parse returns where the payload starts, past any IPv4
                    // options, so the offset follows the IHL.
                    (h, pkt.len() - wire::HEADER_LEN, pkt_off + wire::HEADER_LEN)
                };
                let (h, paylen, payload_off) = read;
                let frame_off = payload_off - ether::HEADER_LEN;

                // Split one mutable window into metadata headroom and frame bytes.
                let win = rx.umem_mut(
                    d.addr + (frame_off - md) as u64,
                    md + ether::HEADER_LEN + paylen,
                );
                let (meta, out) = win.split_at_mut(md);
                let (laid, body) = build.layout(out, h.dst_ip, h.dst_port, paylen);
                // The payload is not read at all with the checksum on the NIC,
                // and once otherwise. It is never written.
                if offload {
                    xsk::write_tx_metadata(meta, csum);
                    build.finish_offload(out, &laid);
                } else {
                    let sum = ether::sum(body);
                    build.finish_sum(out, &laid, sum);
                }
                // submit puts the packet md bytes after the address it is
                // given and the metadata at it.
                addrs.push(d.addr + (frame_off - md) as u64);
                lens.push(laid.len as u32);
                c.tx_bytes += laid.len as u64;
            }

            // Rejected frames return now; transmitted frames return on completion.
            if !back.is_empty() {
                rx.release_addrs(&back);
            }
            if !addrs.is_empty() {
                tx.submit(&addrs, &lens, offload).context("submit")?;
                tx.flush_tx().context("flush")?;
                c.tx_packets += addrs.len() as u64;
            }
            recycle(rx, tx, &mut done, done_max);
        }

        rounds = rounds.wrapping_add(1);
        if rounds & 255 == 0 {
            reporter.tick(c);
        }
    }
    Ok(())
}

/// Returns to the ingress fill ring every frame the egress NIC has finished
/// with, until there are none left.
fn recycle(rx: &mut xsk::Socket, tx: &mut xsk::SharedTx, done: &mut Vec<u64>, max: usize) {
    loop {
        done.clear();
        tx.completed(done, max as u32);
        if done.is_empty() {
            return;
        }
        rx.release_addrs(done);
        if done.len() < max {
            return;
        }
    }
}

/// The totals for the run, as relaystats.Summary prints them, then the socket
/// counters that mean packets were lost inside the relay rather than before
/// it. A clean run says nothing about errors.
fn summary<T: TxHalf>(r: &Relay<T>, elapsed: Duration) {
    let c = &r.counters;
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return;
    }
    println!(
        "\n  received {}, forwarded {} in {secs:.3}s",
        c.rx_packets, c.tx_packets
    );
    println!(
        "  {} pps in, {} pps out, {:.3} Gbit/s in",
        si(c.rx_packets as f64 / secs),
        si(c.tx_packets as f64 / secs),
        c.rx_bytes as f64 * 8.0 / secs / 1e9
    );
    // CPU rather than wall time per packet: a rate-limited run spends most of
    // its wall time blocked, so wall time would measure how hard the relay was
    // asked to work.
    if let Some(cpu) = stats::cpu_time().filter(|_| c.rx_packets > 0) {
        let cpu_s = cpu.as_secs_f64();
        println!(
            "  {:.0} ns of CPU per packet ({cpu_s:.2}s CPU over {secs:.3}s wall, {:.0}% of one core)",
            cpu_s / c.rx_packets as f64 * 1e9,
            cpu_s / secs * 100.0
        );
    }
    for (label, v) in [
        ("not addressed to this relay", c.filtered),
        ("malformed", c.malformed),
        ("oversized (could only have arrived fragmented)", c.oversize),
        ("MAC failures", c.bad_mac),
        ("send errors", c.tx_errors),
    ] {
        if v > 0 {
            println!("  {label}: {v}");
        }
    }
    if let Ok(s) = r.rx.stats()
        && s.rx_dropped + s.rx_ring_full + s.rx_fill_ring_empty_descs + s.rx_invalid_descs > 0
    {
        println!(
            "  rx socket: {} dropped, {} ring full, {} fill ring empty, {} invalid descs",
            s.rx_dropped, s.rx_ring_full, s.rx_fill_ring_empty_descs, s.rx_invalid_descs
        );
    }
    if let Ok(s) = r.tx.xdp_stats()
        && s.tx_invalid_descs + s.tx_ring_empty_descs > 0
    {
        println!(
            "  tx socket: {} invalid descs, {} ring empty",
            s.tx_invalid_descs, s.tx_ring_empty_descs
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<String> {
        promote_single_dashes(
            std::iter::once(NAME.to_string()).chain(args.iter().map(|s| s.to_string())),
        )
    }

    /// The registry's exact command line for the tuned deployment.
    #[test]
    fn parses_the_registry_command_line() {
        let o = Options::try_parse_from(argv(&[
            "-in",
            "bottom_1",
            "-out",
            "bottom_2",
            "-listen",
            "10.0.1.2:40000",
            "-egress",
            "10.0.2.1:0",
            "-stats",
            "0",
            "-cpu",
            "4",
        ]))
        .unwrap();
        assert_eq!(o.in_iface, "bottom_1");
        assert_eq!(o.out_iface.as_deref(), Some("bottom_2"));
        assert_eq!(o.listen, "10.0.1.2:40000".parse().unwrap());
        assert_eq!(o.egress.port(), 0);
        assert_eq!(o.stats, Duration::ZERO);
        assert_eq!(o.cpu, 4);
        assert!(o.rss && o.csum && o.csum_offload && !o.shared_umem);
        assert_eq!(o.xdp_mode, XdpMode::Auto);
        assert_eq!((o.batch, o.frames, o.ttl, o.queue), (64, 8192, 64, 0));
    }

    #[test]
    fn go_boolean_forms_and_negative_numbers() {
        let o = Options::try_parse_from(argv(&[
            "-in",
            "x",
            "-rss=false",
            "-shared-umem",
            "-xdp-mode",
            "zerocopy",
            "-csum-offload=false",
            "-cpu",
            "-1",
        ]))
        .unwrap();
        assert!(!o.rss && o.shared_umem && !o.csum_offload && o.csum);
        assert_eq!(o.xdp_mode, XdpMode::Zerocopy);
        assert_eq!(o.cpu, -1);
        let o = Options::try_parse_from(argv(&[
            "--in",
            "x",
            "-stats",
            "500ms",
            "-next-hop",
            "10.0.2.2",
        ]))
        .unwrap();
        assert_eq!(o.stats, Duration::from_millis(500));
        assert_eq!(o.next_hop.as_deref(), Some("10.0.2.2"));
        assert!(
            Options::try_parse_from(argv(&[])).is_err(),
            "-in is required"
        );
        assert!(Options::try_parse_from(argv(&["-in", "x", "-listen", "nonsense"])).is_err());
    }

    #[test]
    fn single_dash_promotion() {
        assert_eq!(
            argv(&["-in", "x", "-1", "-h", "--", "-later"]),
            [NAME, "--in", "x", "-1", "-h", "--", "-later"]
        );
    }

    /// The same inputs as relay-c/test.c's test_flags.
    #[test]
    fn go_booleans() {
        for s in ["1", "t", "T", "TRUE", "true", "True"] {
            assert_eq!(parse_go_bool(s), Ok(true), "{s}");
        }
        for s in ["0", "f", "F", "FALSE", "false", "False"] {
            assert_eq!(parse_go_bool(s), Ok(false), "{s}");
        }
        for s in ["", "maybe", "yes", "tRUE", "true ", "2"] {
            assert!(parse_go_bool(s).is_err(), "{s:?} taken as a boolean");
        }
        let o = Options::try_parse_from(argv(&["-in", "x", "-rss=0", "-csum=F"])).unwrap();
        assert!(!o.rss && !o.csum, "Go's boolean forms on the command line");
    }

    #[test]
    fn go_durations() {
        for (s, want) in [
            ("+0", Duration::ZERO),
            ("-0", Duration::ZERO),
            ("500ms", Duration::from_millis(500)),
            (".5s", Duration::from_millis(500)),
            ("1.s", Duration::from_secs(1)),
            ("250\u{b5}s", Duration::from_micros(250)),
            ("250\u{3bc}s", Duration::from_micros(250)),
            ("2h", Duration::from_secs(7200)),
            ("1ns", Duration::from_nanos(1)),
            ("-1s", Duration::ZERO),
        ] {
            assert_eq!(parse_go_duration(s), Ok(want), "{s}");
        }
        for s in [".", "s", "-", "1s2", "1 s", "+", "0x1s"] {
            assert!(parse_go_duration(s).is_err(), "{s:?} taken as a duration");
        }
        assert_eq!(parse_go_duration("0"), Ok(Duration::ZERO));
        assert_eq!(parse_go_duration("1s"), Ok(Duration::from_secs(1)));
        assert_eq!(parse_go_duration("1m30s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse_go_duration("1.5s"), Ok(Duration::from_millis(1500)));
        assert_eq!(parse_go_duration("250us"), Ok(Duration::from_micros(250)));
        assert!(parse_go_duration("5").is_err());
        assert!(parse_go_duration("5parsecs").is_err());
        assert!(
            parse_go_duration("").is_err(),
            "Go's ParseDuration errors on \"\""
        );
    }
}
