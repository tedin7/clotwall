#!/usr/bin/env python3
"""Python fail2ban-style competitor using stdlib `re` + `ipaddress` + sliding window.

Faithfully mirrors fail2ban's regex engine (CPython backtracking `re` module),
CIDR ignoreip checking, and maxretry/findtime sliding window reset semantics.

If real `fail2ban-regex` is installed on the host, it can be run separately via:
    fail2ban-regex /tmp/clotwall-bench/corpus_1m.log /etc/fail2ban/filter.d/sshd.conf
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import time
from collections import defaultdict
from typing import List, Optional, Tuple

MAXRETRY = 5
FINDTIME = 600

IGNORE_CIDRS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.2.0/24"),
]

# Exact fail2ban-equivalent sshd/sshd-session regexes (greedy .* prevents IP-in-username spoofing).
PATTERNS: List[Tuple[re.Pattern[str], int]] = [
    (re.compile(r"sshd(?:-session)?\[[0-9]+\]: Invalid user .* from ([0-9a-fA-F:.]+) port [0-9]+"), 1),
    (re.compile(r"sshd(?:-session)?\[[0-9]+\]: Failed password for (?:invalid user )?.* from ([0-9a-fA-F:.]+) port [0-9]+"), 1),
    (re.compile(r"sshd(?:-session)?\[[0-9]+\]: Connection closed by (?:invalid|authenticating) user .* ([0-9a-fA-F:.]+) port [0-9]+"), 1),
    (re.compile(r"sshd(?:-session)?\[[0-9]+\]: Unable to negotiate with ([0-9a-fA-F:.]+) port [0-9]+:"), 1),
    (re.compile(r"sshd(?:-session)?\[[0-9]+\]: Did not receive identification string from ([0-9a-fA-F:.]+) port [0-9]+"), 1),
]


def parse_iso_utc(s: str) -> int:
    """Parse YYYY-MM-DDTHH:MM:SSZ into Unix epoch seconds (Howard Hinnant)."""
    y = int(s[0:4])
    m = int(s[5:7])
    d = int(s[8:10])
    hh = int(s[11:13])
    mm = int(s[14:16])
    ss = int(s[17:19])
    if m <= 2:
        y -= 1
    era = y // 400 if y >= 0 else (y - 399) // 400
    yoe = y - era * 400
    mp = m - 3 if m > 2 else m + 9
    doy = (153 * mp + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    return days * 86400 + hh * 3600 + mm * 60 + ss


def is_ignored_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    for net in IGNORE_CIDRS:
        if ip_obj in net:
            return True
    return False


def match_line(line: str) -> Optional[str]:
    for pat, grp in PATTERNS:
        m = pat.search(line)
        if m is not None:
            return m.group(grp)
    return None


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python_fail2ban.py <logfile> [--maxretry N] [--findtime S]", file=sys.stderr)
        return 2

    log_path = sys.argv[1]
    maxretry = MAXRETRY
    findtime = FINDTIME
    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "--maxretry" and i + 1 < len(sys.argv):
            maxretry = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == "--findtime" and i + 1 < len(sys.argv):
            findtime = int(sys.argv[i + 1])
            i += 2
        else:
            i += 1

    t0 = time.perf_counter_ns()
    lines = 0
    total_bytes = 0
    matched = 0
    ignored = 0
    total_bans = 0
    banned_ips: set[str] = set()
    windows: dict[str, List[int]] = defaultdict(list)

    last_ts_str = ""
    last_ts_val = 0

    with open(log_path, "r", encoding="ascii", errors="ignore") as f:
        for line in f:
            lines += 1
            total_bytes += len(line)
            ip_str = match_line(line)
            if ip_str is None:
                continue
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            matched += 1
            if is_ignored_ip(ip_obj):
                ignored += 1
                continue

            ts_str = line[:20]
            if ts_str != last_ts_str:
                last_ts_str = ts_str
                last_ts_val = parse_iso_utc(ts_str)
            ts = last_ts_val

            canon = str(ip_obj)
            win = windows[canon]
            cutoff = ts - findtime
            if win and win[0] < cutoff:
                win = [t for t in win if t >= cutoff]
                windows[canon] = win
            win.append(ts)
            if len(win) >= maxretry:
                total_bans += 1
                banned_ips.add(canon)
                windows[canon] = []

    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    print(
        json.dumps(
            {
                "engine": "python_fail2ban_re",
                "lines": lines,
                "bytes": total_bytes,
                "matched": matched,
                "ignored": ignored,
                "banned_unique": len(banned_ips),
                "total_bans": total_bans,
                "parse_ms": round(elapsed_ms, 3),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
