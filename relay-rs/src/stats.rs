//! The relay's own counters and how they are printed: what internal/relaystats
//! does, without the reporting goroutine. One thread owns the counters and
//! reads the clock itself, every few hundred rounds, as the C relay does.

use std::fs;
use std::time::{Duration, Instant};

/// The counter set the forwarding loop increments. Plain fields, one thread's own.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    /// Whole frames received, and whole frames sent: not comparable with a
    /// relay on a UDP socket, which counts payloads. cmd/run measures the
    /// wire with the NIC's own counters instead.
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    /// Frames not addressed to this relay at all. The XDP program has already
    /// matched address and port, so this stays near zero.
    pub filtered: u64,
    /// Anything the header parser rejected; oversize is counted apart from
    /// it because over-length means fragments were reassembled somewhere.
    pub malformed: u64,
    pub oversize: u64,
    pub bad_mac: u64,
    pub tx_errors: u64,
}

/// Prints a progress line once per interval. The caller decides how often to
/// ask, once every few hundred rounds rather than every packet, and the clock
/// is read here.
pub struct Reporter {
    every: Option<Duration>,
    start: Instant,
    last: Instant,
    last_rx: u64,
    last_tx: u64,
    last_bytes: u64,
}

impl Reporter {
    pub fn new(start: Instant, every: Duration) -> Self {
        Self {
            every: (every > Duration::ZERO).then_some(every),
            start,
            last: start,
            last_rx: 0,
            last_tx: 0,
            last_bytes: 0,
        }
    }

    pub fn tick(&mut self, c: &Counters) {
        let Some(every) = self.every else { return };
        let now = Instant::now();
        let dt = now.duration_since(self.last);
        if dt < every {
            return;
        }
        let secs = dt.as_secs_f64();
        println!(
            "[{:6.1}s] in {} pps  out {} pps  {:.3} Gbit/s in  {} rx total",
            now.duration_since(self.start).as_secs_f64(),
            si((c.rx_packets - self.last_rx) as f64 / secs),
            si((c.tx_packets - self.last_tx) as f64 / secs),
            (c.rx_bytes - self.last_bytes) as f64 * 8.0 / secs / 1e9,
            c.rx_packets,
        );
        self.last = now;
        self.last_rx = c.rx_packets;
        self.last_tx = c.tx_packets;
        self.last_bytes = c.rx_bytes;
    }
}

/// One USER_HZ tick, which is 100 Hz on Linux whatever the kernel's own tick rate is.
/// cmd/run writes the same constant as `time.Second / 100`.
const TICK: Duration = Duration::from_millis(10);

/// The process's own CPU time so far, user plus system, from /proc/self/stat:
/// fields 14 and 15, in [`TICK`]s. It's what cmd/run reads for the same number.
pub fn cpu_time() -> Option<Duration> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    // The command name sits in parentheses and may contain spaces, so the
    // fields are counted from after the closing one: state is field 3, so
    // field n is at index n-3.
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace().skip(11);
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(TICK * u32::try_from(utime + stime).ok()?)
}

/// Formats a rate the way relaystats does: "1.23 M", "45.60 k", "789  ".
pub fn si(v: f64) -> String {
    if v >= 1e6 {
        format!("{:.2} M", v / 1e6)
    } else if v >= 1e3 {
        format!("{:.2} k", v / 1e3)
    } else {
        format!("{v:.0}  ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn si_matches_relaystats() {
        assert_eq!(si(2_880_000.0), "2.88 M");
        assert_eq!(si(45_600.0), "45.60 k");
        assert_eq!(si(789.4), "789  ");
    }

    #[test]
    fn cpu_time_reads_this_process() {
        let t = cpu_time().expect("/proc/self/stat is readable");
        assert!(t < Duration::from_secs(3600));
    }
}
