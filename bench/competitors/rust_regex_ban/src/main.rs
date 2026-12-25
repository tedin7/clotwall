use regex::bytes::{Regex, RegexSet};
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

struct Entry {
    banned: bool,
    ts: Vec<i64>,
}

fn is_ignored(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127 || (o[0] == 100 && (o[1] & 0xC0) == 64) || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
    }
}

fn parse_iso_utc(b: &[u8]) -> i64 {
    let d = |i: usize| (b[i] - b'0') as i64;
    let mut y = d(0) * 1000 + d(1) * 100 + d(2) * 10 + d(3);
    let m = d(5) * 10 + d(6);
    let day = d(8) * 10 + d(9);
    let hh = d(11) * 10 + d(12);
    let mm = d(14) * 10 + d(15);
    let ss = d(17) * 10 + d(18);
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh * 3600 + mm * 60 + ss
}

#[allow(dead_code)]
fn _unused(_: Ipv4Addr) {}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: rust_regex_ban <logfile> [--maxretry N] [--findtime S]");
        std::process::exit(2);
    }
    let path = &args[1];
    let mut maxretry: usize = 5;
    let mut findtime: i64 = 600;
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--maxretry" && i + 1 < args.len() {
            maxretry = args[i + 1].parse().unwrap_or(5);
            i += 2;
        } else if args[i] == "--findtime" && i + 1 < args.len() {
            findtime = args[i + 1].parse().unwrap_or(600);
            i += 2;
        } else {
            i += 1;
        }
    }

    let patterns = [
        r"sshd(?:-session)?\[[0-9]+\]: Invalid user .* from ([0-9a-fA-F:.]+) port [0-9]+",
        r"sshd(?:-session)?\[[0-9]+\]: Failed password for (?:invalid user )?.* from ([0-9a-fA-F:.]+) port [0-9]+",
        r"sshd(?:-session)?\[[0-9]+\]: Connection closed by (?:invalid|authenticating) user .* ([0-9a-fA-F:.]+) port [0-9]+",
        r"sshd(?:-session)?\[[0-9]+\]: Unable to negotiate with ([0-9a-fA-F:.]+) port [0-9]+:",
        r"sshd(?:-session)?\[[0-9]+\]: Did not receive identification string from ([0-9a-fA-F:.]+) port [0-9]+",
    ];
    let set = RegexSet::new(&patterns).expect("valid regex set");
    let rules: Vec<Regex> = patterns.iter().map(|p| Regex::new(p).expect("valid regex")).collect();

    let file = File::open(path).expect("open logfile");
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut buf = Vec::with_capacity(4096);
    let mut state: HashMap<IpAddr, Entry> = HashMap::with_capacity(32768);

    let t0 = Instant::now();
    let mut lines: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut matched: u64 = 0;
    let mut ignored: u64 = 0;
    let mut banned_unique: u64 = 0;
    let mut total_bans: u64 = 0;
    let mut last_ts = [0u8; 20];
    let mut last_ts_val: i64 = 0;

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).expect("read");
        if n == 0 {
            break;
        }
        lines += 1;
        total_bytes += n as u64;

        let line = &buf[..n];
        let mut matched_idx = None;
        for idx in set.matches(line).into_iter() {
            matched_idx = Some(idx);
            break;
        }
        let Some(idx) = matched_idx else { continue };
        let Some(caps) = rules[idx].captures(line) else { continue };
        let Ok(ip_str) = std::str::from_utf8(&caps[1]) else { continue };
        let Ok(ip) = ip_str.parse::<IpAddr>() else { continue };

        matched += 1;
        if is_ignored(ip) {
            ignored += 1;
            continue;
        }
        if line.len() >= 20 && &line[..20] != &last_ts[..] {
            last_ts.copy_from_slice(&line[..20]);
            last_ts_val = parse_iso_utc(&line[..20]);
        }
        let ts = last_ts_val;
        let cutoff = ts - findtime;
        let entry = state.entry(ip).or_insert_with(|| Entry {
            banned: false,
            ts: Vec::with_capacity(maxretry),
        });
        entry.ts.retain(|&t| t >= cutoff);
        entry.ts.push(ts);
        if entry.ts.len() >= maxretry {
            total_bans += 1;
            if !entry.banned {
                entry.banned = true;
                banned_unique += 1;
            }
            entry.ts.clear();
        }
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\"engine\":\"rust_regex_dfa\",\"lines\":{},\"bytes\":{},\"matched\":{},\"ignored\":{},\"banned_unique\":{},\"total_bans\":{},\"parse_ms\":{:.3}}}",
        lines, total_bytes, matched, ignored, banned_unique, total_bans, elapsed_ms
    );
}
