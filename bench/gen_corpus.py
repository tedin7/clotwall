#!/usr/bin/env python3
"""Deterministic SSH log corpus generator for clotwall cross-language benchmarks.

Generates:
  1. /tmp/clotwall-bench/corpus_1m.log   (1,000,000 lines, OpenSSH 9.8+ Debian 13 / Ubuntu 24.04)
     + corpus_1m.truth.json              (exact ground-truth parity counters)
  2. /tmp/clotwall-bench/corpus_redos.log (10,000 lines with 16 KB crafted usernames)
     + corpus_redos.truth.json           (exact ground-truth parity counters)

IP hygiene: uses RFC 5737 TEST-NET-1/2/3, RFC 3849 IPv6 (2001:db8::/32),
RFC 6598 CGNAT (100.64.1.5 allowlist only), loopback (127.0.0.1 / ::1 allowlist only),
and synthetic public routable ranges. ZERO RFC 1918 private IPs.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HOST = "gw01"
BASE_TS = 1798196400  # 2026-12-25T11:00:00Z
MAXRETRY = 5
FINDTIME = 600

IGNORE_CIDRS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.2.0/24"),
]

# Synthetic routable first octets (strictly outside RFC1918/loopback/CGNAT/TEST-NET-1/multicast).
SAFE_FIRST_OCTETS = [11, 23, 37, 45, 51, 62, 77, 81, 89, 91, 95, 103, 134, 141, 159, 178, 185, 193, 195]

DAYS_IN_MONTH = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def format_utc_ts(ts: int) -> str:
    """Fast exact Unix epoch -> YYYY-MM-DDTHH:MM:SSZ (Howard Hinnant algorithm)."""
    days = ts // 86400
    sod = ts % 86400
    hh = sod // 3600
    mm = (sod % 3600) // 60
    ss = sod % 60

    z = days + 719468
    era = z // 146097 if z >= 0 else (z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    if m <= 2:
        y += 1
    return f"{y:04d}-{m:02d}-{d:02d}T{hh:02d}:{mm:02d}:{ss:02d}Z"


def is_ignored(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip_obj in net for net in IGNORE_CIDRS)


def build_attacker_pool(rng: random.Random) -> Tuple[List[str], List[str]]:
    """Build deterministic hot (bursty) + cold (scanner) attacker IP pools."""
    hot: List[str] = []
    # RFC 5737 TEST-NET-2 & TEST-NET-3 + synthetic routable IPv4
    for last in range(1, 200):
        hot.append(f"198.51.100.{last}")
        hot.append(f"203.0.113.{last}")
    for _ in range(300):
        hot.append(
            f"{rng.choice(SAFE_FIRST_OCTETS)}.{rng.randint(1, 250)}."
            f"{rng.randint(1, 250)}.{rng.randint(1, 250)}"
        )
    for i in range(1, 201):
        hot.append(f"2001:db8:cafe::{i:x}")

    cold: List[str] = []
    for _ in range(12000):
        cold.append(
            f"{rng.choice(SAFE_FIRST_OCTETS)}.{rng.randint(1, 250)}."
            f"{rng.randint(1, 250)}.{rng.randint(1, 250)}"
        )
    for i in range(1, 3001):
        cold.append(f"2001:db8:beef::{i:x}")
    return hot, cold


class GroundTruth:
    def __init__(self, maxretry: int = MAXRETRY, findtime: int = FINDTIME) -> None:
        self.maxretry = maxretry
        self.findtime = findtime
        self.lines = 0
        self.matched = 0
        self.ignored = 0
        self.total_bans = 0
        self.banned_ips: set[str] = set()
        self.windows: Dict[str, List[int]] = defaultdict(list)

    def record(self, ts: int, ip_str: Optional[str]) -> None:
        self.lines += 1
        if ip_str is None:
            return
        ip_obj = ipaddress.ip_address(ip_str)
        self.matched += 1
        if is_ignored(ip_obj):
            self.ignored += 1
            return
        canon = str(ip_obj)
        win = self.windows[canon]
        cutoff = ts - self.findtime
        if win and win[0] < cutoff:
            win = [t for t in win if t >= cutoff]
            self.windows[canon] = win
        win.append(ts)
        if len(win) >= self.maxretry:
            self.total_bans += 1
            self.banned_ips.add(canon)
            self.windows[canon] = []

    def as_dict(self, byte_size: int) -> dict:
        return {
            "lines": self.lines,
            "bytes": byte_size,
            "matched": self.matched,
            "ignored": self.ignored,
            "banned_unique": len(self.banned_ips),
            "total_bans": self.total_bans,
            "maxretry": self.maxretry,
            "findtime": self.findtime,
        }


def generate_main_corpus(out_log: Path, out_truth: Path, total_lines: int, seed: int) -> None:
    rng = random.Random(seed)
    hot_ips, cold_ips = build_attacker_pool(rng)
    allowlist_ips = ["127.0.0.1", "100.64.1.5", "192.0.2.10", "::1"]
    users = ["admin", "test", "ubuntu", "debian", "git", "postgres", "oracle", "pi", "guest", "support", "deploy", "www-data"]
    long_user_2k = ("u" * 1024) + ("x" * 1024)
    long_user_no_ip_2k = "from_" * 410  # 2050 chars, no trailing valid IP

    # Exact integer split: 60% benign, 35% attack, 3% allowlisted, 2% adversarial
    n_benign = int(total_lines * 0.60)
    n_attack = int(total_lines * 0.35)
    n_allow = int(total_lines * 0.03)
    n_adv = total_lines - n_benign - n_attack - n_allow

    # Pre-build shuffled category schedule using byte array for low RAM
    # 0=benign, 1=attack, 2=allow, 3=adv
    schedule = bytearray([0]) * n_benign + bytearray([1]) * n_attack + bytearray([2]) * n_allow + bytearray([3]) * n_adv
    rng.shuffle(schedule)

    gt = GroundTruth()
    ts = BASE_TS
    ts_cache_val = -1
    ts_cache_str = ""
    buf: List[str] = []
    byte_count = 0

    out_log.parent.mkdir(parents=True, exist_ok=True)
    with out_log.open("w", encoding="ascii", buffering=1024 * 1024) as f:
        for i, cat in enumerate(schedule):
            # Advance 0..1s deterministically so bursty attackers cross findtime boundaries
            if i % 3 == 0:
                ts += 1
            if ts != ts_cache_val:
                ts_cache_val = ts
                ts_cache_str = format_utc_ts(ts)
            pid = 10000 + (i % 50000)
            daemon = "sshd-session" if (i & 3) != 0 else "sshd"
            port = 32768 + ((i * 37) % 28000)

            matched_ip: Optional[str] = None
            if cat == 0:
                kind = i % 6
                if kind == 0:
                    msg = f"Accepted publickey for deploy from 198.51.100.250 port {port} ssh2: ED25519 SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
                elif kind == 1:
                    msg = "pam_unix(sshd:session): session opened for user deploy(uid=1000) by deploy(uid=0)"
                elif kind == 2:
                    msg = "pam_unix(sshd:session): session closed for user deploy"
                elif kind == 3:
                    msg = f"Disconnected from user deploy 198.51.100.250 port {port}"
                elif kind == 4:
                    msg = f"Received disconnect from 198.51.100.250 port {port}:11: disconnected by user"
                else:
                    msg = f"Accepted publickey for admin from 2001:db8:cafe::ffff port {port} ssh2: ED25519 SHA256:ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
            elif cat == 1:
                ip = hot_ips[rng.randrange(len(hot_ips))] if rng.random() < 0.72 else cold_ips[rng.randrange(len(cold_ips))]
                matched_ip = ip
                kind = rng.randrange(7)
                u = users[rng.randrange(len(users))]
                if kind == 0:
                    msg = f"Invalid user {u} from {ip} port {port}"
                elif kind == 1:
                    msg = f"Failed password for invalid user {u} from {ip} port {port} ssh2"
                elif kind == 2:
                    msg = f"Failed password for root from {ip} port {port} ssh2"
                elif kind == 3:
                    msg = f"Connection closed by invalid user {u} {ip} port {port} [preauth]"
                elif kind == 4:
                    msg = f"Connection closed by authenticating user root {ip} port {port} [preauth]"
                elif kind == 5:
                    msg = f"Unable to negotiate with {ip} port {port}: no matching key exchange method found. [preauth]"
                else:
                    msg = f"Did not receive identification string from {ip} port {port}"
            elif cat == 2:
                ip = allowlist_ips[rng.randrange(len(allowlist_ips))]
                matched_ip = ip
                kind = rng.randrange(4)
                u = users[rng.randrange(len(users))]
                if kind == 0:
                    msg = f"Invalid user {u} from {ip} port {port}"
                elif kind == 1:
                    msg = f"Failed password for invalid user {u} from {ip} port {port} ssh2"
                elif kind == 2:
                    msg = f"Connection closed by invalid user {u} {ip} port {port} [preauth]"
                else:
                    msg = f"Did not receive identification string from {ip} port {port}"
            else:
                # Adversarial: 75% spoofed IP-injection, 25% 2KB ReDoS stress usernames
                if rng.randrange(4) < 3:
                    attacker = f"203.0.113.{rng.randint(201, 250)}"
                    matched_ip = attacker
                    sub = rng.randrange(4)
                    if sub == 0:
                        msg = f"Invalid user 198.51.100.1 from {attacker} port {port}"
                    elif sub == 1:
                        msg = f"Invalid user 127.0.0.1 from {attacker} port {port}"
                    elif sub == 2:
                        msg = f"Invalid user bob from 198.51.100.1 port 1234 from {attacker} port {port}"
                    else:
                        msg = f"Failed password for invalid user 192.0.2.10 from {attacker} port {port} ssh2"
                else:
                    sub = rng.randrange(4)
                    if sub == 3:
                        # Non-matching 2KB line (stresses regex scan + backtracking)
                        msg = f"Invalid user {long_user_no_ip_2k}"
                        matched_ip = None
                    else:
                        attacker = f"203.0.113.{rng.randint(201, 250)}"
                        matched_ip = attacker
                        if sub == 0:
                            msg = f"Invalid user {long_user_2k} from {attacker} port {port}"
                        elif sub == 1:
                            msg = f"Failed password for invalid user {long_user_2k} from {attacker} port {port} ssh2"
                        else:
                            msg = f"Connection closed by invalid user {long_user_2k} {attacker} port {port} [preauth]"

            line = f"{ts_cache_str} {HOST} {daemon}[{pid}]: {msg}\n"
            buf.append(line)
            byte_count += len(line)
            gt.record(ts, matched_ip)
            if len(buf) >= 16384:
                f.writelines(buf)
                buf.clear()
        if buf:
            f.writelines(buf)

    truth = gt.as_dict(byte_count)
    truth.update(
        {
            "seed": seed,
            "benign_lines": n_benign,
            "attack_lines": n_attack,
            "allowlisted_lines": n_allow,
            "adversarial_lines": n_adv,
            "file": str(out_log),
        }
    )
    out_truth.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {out_log}: {json.dumps(truth)}")


def generate_redos_corpus(out_log: Path, out_truth: Path, total_lines: int) -> None:
    """10,000 lines with 16 KB crafted usernames (50% match, 50% adversarial non-match)."""
    payload_match = "a" * 16384
    # Repeating " from x" triggers quadratic/superlinear backtracking in unoptimized NFA regex engines.
    payload_nomatch = (" from x" * 2340) + " from 999.999.999.999 port nope"

    gt = GroundTruth()
    ts = BASE_TS
    byte_count = 0
    buf: List[str] = []

    out_log.parent.mkdir(parents=True, exist_ok=True)
    with out_log.open("w", encoding="ascii", buffering=1024 * 1024) as f:
        for i in range(total_lines):
            if i % 10 == 0:
                ts += 1
            tstr = format_utc_ts(ts)
            pid = 20000 + (i % 10000)
            if (i & 1) == 0:
                ip = f"203.0.113.{(i // 2) % 20 + 1}"
                line = f"{tstr} {HOST} sshd-session[{pid}]: Invalid user {payload_match} from {ip} port 44444\n"
                gt.record(ts, ip)
            else:
                line = f"{tstr} {HOST} sshd-session[{pid}]: Invalid user {payload_nomatch}\n"
                gt.record(ts, None)
            buf.append(line)
            byte_count += len(line)
            if len(buf) >= 256:
                f.writelines(buf)
                buf.clear()
        if buf:
            f.writelines(buf)

    truth = gt.as_dict(byte_count)
    truth["file"] = str(out_log)
    out_truth.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {out_log}: {json.dumps(truth)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate clotwall benchmark corpora")
    parser.add_argument("--out-dir", default="/tmp/clotwall-bench")
    parser.add_argument("--lines", type=int, default=1_000_000)
    parser.add_argument("--redos-lines", type=int, default=10_000)
    parser.add_argument("--seed", type=int, default=20261225)
    parser.add_argument("--skip-redos", action="store_true")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    generate_main_corpus(
        out_dir / "corpus_1m.log",
        out_dir / "corpus_1m.truth.json",
        args.lines,
        args.seed,
    )
    if not args.skip_redos:
        generate_redos_corpus(
            out_dir / "corpus_redos.log",
            out_dir / "corpus_redos.truth.json",
            args.redos_lines,
        )


if __name__ == "__main__":
    main()
