//! Resource sampling from /proc (CPU, memory, disk I/O, network I/O, root filesystem).

use pubkey_common::MetricsSample;
use std::{fs, time::Instant};

/// Totals read from /proc at one instant.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Raw {
    cpu_total: u64,
    cpu_idle: u64,
    sectors_r: u64,
    sectors_w: u64,
    net_rx: u64,
    net_tx: u64,
}

pub struct Sampler {
    prev: Raw,
    at: Instant,
}

impl Sampler {
    pub fn new() -> Self {
        Self { prev: read_raw(), at: Instant::now() }
    }

    /// Averages since the previous call (or since `new`).
    pub fn sample(&mut self) -> MetricsSample {
        let now = read_raw();
        let secs = self.at.elapsed().as_secs_f64().max(0.001);
        let prev = std::mem::replace(&mut self.prev, now);
        self.at = Instant::now();
        let rate = |a: u64, b: u64| (b.saturating_sub(a) as f64 / secs) as u64;
        let dt = now.cpu_total.saturating_sub(prev.cpu_total);
        let di = now.cpu_idle.saturating_sub(prev.cpu_idle);
        let cpu = if dt == 0 { 0.0 } else { 100.0 * (1.0 - di as f64 / dt as f64) };
        let (mem_total, mem_avail, swap_total, swap_free) = parse_meminfo(&fs::read_to_string("/proc/meminfo").unwrap_or_default());
        let (fs_total, fs_used) = root_fs();
        MetricsSample {
            cpu_pct: (cpu * 10.0).round() / 10.0,
            mem_total,
            mem_used: mem_total.saturating_sub(mem_avail),
            swap_total,
            swap_used: swap_total.saturating_sub(swap_free),
            load1: fs::read_to_string("/proc/loadavg").ok().and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok())).unwrap_or(0.0),
            disk_read_bps: rate(prev.sectors_r, now.sectors_r) * 512,
            disk_write_bps: rate(prev.sectors_w, now.sectors_w) * 512,
            net_rx_bps: rate(prev.net_rx, now.net_rx),
            net_tx_bps: rate(prev.net_tx, now.net_tx),
            fs_total,
            fs_used,
            uptime_secs: fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok())).unwrap_or(0.0) as u64,
        }
    }
}

fn read_raw() -> Raw {
    let (cpu_total, cpu_idle) = parse_stat(&fs::read_to_string("/proc/stat").unwrap_or_default());
    let (sectors_r, sectors_w) = parse_diskstats(&fs::read_to_string("/proc/diskstats").unwrap_or_default());
    let (net_rx, net_tx) = parse_netdev(&fs::read_to_string("/proc/net/dev").unwrap_or_default());
    Raw { cpu_total, cpu_idle, sectors_r, sectors_w, net_rx, net_tx }
}

/// First line of /proc/stat: `cpu user nice system idle iowait irq softirq steal ...`.
/// Returns (total jiffies, idle jiffies); iowait counts as idle.
fn parse_stat(s: &str) -> (u64, u64) {
    let Some(line) = s.lines().find(|l| l.starts_with("cpu ")) else { return (0, 0) };
    let v: Vec<u64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 5 {
        return (0, 0);
    }
    // guest/guest_nice (fields 9, 10) are already included in user/nice.
    let total: u64 = v.iter().take(8).sum();
    (total, v[3] + v[4])
}

/// (MemTotal, MemAvailable, SwapTotal, SwapFree) in bytes.
fn parse_meminfo(s: &str) -> (u64, u64, u64, u64) {
    let get = |key: &str| {
        s.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    let total = get("MemTotal:");
    let avail = if s.contains("MemAvailable:") { get("MemAvailable:") } else { get("MemFree:") + get("Buffers:") + get("Cached:") };
    (total, avail, get("SwapTotal:"), get("SwapFree:"))
}

/// Whole physical disks only (partitions and virtual devices would be counted twice).
fn is_whole_disk(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if let Some(r) = name.strip_prefix("nvme") {
        // nvme0n1 is a disk; nvme0n1p1 is a partition.
        return r.split_once('n').map_or(false, |(ctl, ns)| digits(ctl) && digits(ns));
    }
    if let Some(r) = name.strip_prefix("mmcblk") {
        return digits(r);
    }
    for p in ["sd", "vd", "xvd", "hd"] {
        if let Some(rest) = name.strip_prefix(p) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
        }
    }
    false
}

/// (sectors read, sectors written) summed over whole disks.
fn parse_diskstats(s: &str) -> (u64, u64) {
    let (mut r, mut w) = (0, 0);
    for l in s.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 10 || !is_whole_disk(f[2]) {
            continue;
        }
        r += f[5].parse::<u64>().unwrap_or(0);
        w += f[9].parse::<u64>().unwrap_or(0);
    }
    (r, w)
}

/// (rx bytes, tx bytes) summed over real interfaces (not lo / container bridges).
fn parse_netdev(s: &str) -> (u64, u64) {
    let (mut rx, mut tx) = (0, 0);
    for l in s.lines().skip(2) {
        let Some((name, rest)) = l.split_once(':') else { continue };
        let name = name.trim();
        if name == "lo" || ["veth", "docker", "br-", "virbr", "cni", "flannel", "cali"].iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let f: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if f.len() >= 9 {
            rx += f[0];
            tx += f[8];
        }
    }
    (rx, tx)
}

fn root_fs() -> (u64, u64) {
    // SAFETY: statvfs only writes into the zeroed struct we pass; the path is a valid C string.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c"/".as_ptr(), &mut st) != 0 {
            return (0, 0);
        }
        let unit = st.f_frsize as u64;
        let total = st.f_blocks as u64 * unit;
        (total, total.saturating_sub(st.f_bfree as u64 * unit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_line() {
        let (t, i) = parse_stat("cpu  100 10 50 800 40 5 5 0 0 0\ncpu0 1 1 1 1 1 1 1 0 0 0\n");
        assert_eq!(t, 1010);
        assert_eq!(i, 840);
        assert_eq!(parse_stat("garbage"), (0, 0));
    }

    #[test]
    fn meminfo() {
        let s = "MemTotal:       1000 kB\nMemFree:         100 kB\nMemAvailable:    400 kB\nSwapTotal:       200 kB\nSwapFree:        150 kB\n";
        assert_eq!(parse_meminfo(s), (1024000, 409600, 204800, 153600));
    }

    #[test]
    fn disks_count_once() {
        for (n, whole) in [("sda", true), ("sda1", false), ("vdb", true), ("xvda", true), ("nvme0n1", true), ("nvme0n1p2", false),
                           ("mmcblk0", true), ("mmcblk0p1", false), ("loop0", false), ("dm-0", false), ("sr0", false), ("ram0", false)] {
            assert_eq!(is_whole_disk(n), whole, "{n}");
        }
        let s = "   8  0 sda 1 0 2000 0 1 0 4000 0 0 0 0\n   8  1 sda1 1 0 1000 0 1 0 1000 0 0 0 0\n 253  0 dm-0 1 0 9999 0 1 0 9999 0 0 0 0\n";
        assert_eq!(parse_diskstats(s), (2000, 4000));
    }

    #[test]
    fn network_skips_loopback_and_bridges() {
        let s = "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 500 1 0 0 0 0 0 0 500 1 0 0 0 0 0 0\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\nveth12: 77 1 0 0 0 0 0 0 88 1 0 0 0 0 0 0\n";
        assert_eq!(parse_netdev(s), (1000, 2000));
    }

    #[test]
    fn live_sample_is_sane() {
        let mut s = Sampler::new();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let m = s.sample();
        assert!(m.mem_total > 0 && m.mem_used <= m.mem_total);
        assert!((0.0..=100.0).contains(&m.cpu_pct));
        assert!(m.fs_total > 0);
    }
}
