#!/usr/bin/env python3
"""Reproducible benchmark runner for real OSS fail2ban-class programs.

Benchmarks the ACTUAL open-source tools extracted/built in
/tmp/clotwall-bench/real-oss/ (no system daemons installed):
  1. Python: fail2ban 1.1.0-8      (fail2ban-regex, Debian trixie .deb)
  2. C:      sshguard 2.4.3-1      (sshg-parser & sshg-parser | sshg-blocker)
  3. Go:     crowdsec v1.4.6-10+b5 (Go 1.24.4, offline LAPI + hub sshd YAML)
  4. Rust:   reaction 2.7.1        (rustc 1.90.0 release, official SSH regex)

Corpora:
  - /tmp/clotwall-bench/corpus_1m.log (1,000,000 lines, OpenSSH 9.8+)
  - /tmp/clotwall-bench/real-oss/corpus_100k.log (100,000-line slice)
  - /tmp/clotwall-bench/real-oss/corpus_10k.log  (10,000-line slice)
  - /tmp/clotwall-bench/corpus_redos.log         (10,000 x 16 KB ReDoS)
  - /tmp/clotwall-bench/real-oss/corpus_redos_1k.log (1,000 x 16 KB slice)

Outputs structured JSON to /tmp/clotwall-bench/real_oss_results.json.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TIME_BIN = "/usr/bin/time"
RSS_RE = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")
F2B_LINES_RE = re.compile(
    r"Lines:\s*(\d+)\s*lines,\s*(\d+)\s*ignored,\s*(\d+)\s*matched,\s*(\d+)\s*missed"
)
F2B_PROC_RE = re.compile(r"\[processed in\s*([\d.]+)\s*sec\]")
CS_TS_RE = re.compile(r'time="(?:\d{2}-\d{2}-\d{4} )?(\d{2}:\d{2}:\d{2})')

BENCH_ROOT = Path("/tmp/clotwall-bench")
OSS_ROOT = BENCH_ROOT / "real-oss"
OUT_JSON = BENCH_ROOT / "real_oss_results.json"

F2B_BIN = OSS_ROOT / "f2b-root/usr/bin/fail2ban-regex"
F2B_PYTHONPATH = str(OSS_ROOT / "f2b-root/usr/lib/python3/dist-packages")
F2B_SSHD_CONF = OSS_ROOT / "f2b-root/etc/fail2ban/filter.d/sshd.conf"

SSHG_PARSER = OSS_ROOT / "sshg-root/usr/libexec/sshguard/sshg-parser"
SSHG_BLOCKER = OSS_ROOT / "sshg-root/usr/libexec/sshguard/sshg-blocker"

CS_BIN = OSS_ROOT / "cs-root/usr/bin/crowdsec"
CSCLI_BIN = OSS_ROOT / "cs-root/usr/bin/cscli"
CS_CFG_DIR = OSS_ROOT / "cs-config"
CS_CFG = CS_CFG_DIR / "config.yaml"

REACTION_BIN = OSS_ROOT / "reaction-src/target/release/reaction"
REACTION_DIR = OSS_ROOT / "reaction-run"


def ensure_slices() -> None:
    """Create 100k, 10k, and redos 1k slices deterministically if missing."""
    slices = [
        (BENCH_ROOT / "corpus_1m.log", OSS_ROOT / "corpus_100k.log", 100_000),
        (BENCH_ROOT / "corpus_1m.log", OSS_ROOT / "corpus_10k.log", 10_000),
        (BENCH_ROOT / "corpus_redos.log", OSS_ROOT / "corpus_redos_1k.log", 1_000),
    ]
    for src, dst, n in slices:
        if not dst.exists():
            with src.open("rb") as fi, dst.open("wb") as fo:
                for i, line in enumerate(fi):
                    if i >= n:
                        break
                    fo.write(line)


def warmup_cache(path: Path) -> None:
    with path.open("rb") as f:
        while f.read(4 * 1024 * 1024):
            pass


def file_stats(path: Path) -> Tuple[int, int]:
    size = path.stat().st_size
    lines = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            lines += chunk.count(b"\n")
    return lines, size


def parse_rss(text: str) -> Optional[int]:
    m = RSS_RE.search(text)
    return int(m.group(1)) if m else None


def make_metrics(
    *,
    suite: str,
    program: str,
    language: str,
    version: str,
    command: str,
    corpus: Path,
    lines: int,
    nbytes: int,
    wall_runs_ms: List[float],
    internal_runs_ms: Optional[List[float]] = None,
    rss_kb: Optional[int] = None,
    rss_detail: Optional[Dict[str, int]] = None,
    matched: Optional[int] = None,
    ignored: Optional[int] = None,
    banned: Optional[int] = None,
    status: str = "PASS",
    notes: str = "",
) -> dict:
    wall_med = statistics.median(wall_runs_ms)
    eff_ms = (
        statistics.median(internal_runs_ms)
        if internal_runs_ms and len(internal_runs_ms) > 0
        else wall_med
    )
    eff_s = eff_ms / 1000.0
    lps = round(lines / eff_s) if eff_s > 0 else 0
    ns_line = round((eff_ms * 1e6) / lines, 1) if lines > 0 else 0.0
    mib_s = round((nbytes / (1024 * 1024)) / eff_s, 2) if eff_s > 0 else 0.0
    wall_lps = round(lines / (wall_med / 1000.0)) if wall_med > 0 else 0
    row = {
        "suite": suite,
        "program": program,
        "language": language,
        "version": version,
        "command": command,
        "corpus": str(corpus),
        "lines": lines,
        "bytes": nbytes,
        "runs": len(wall_runs_ms),
        "status": status,
        "wall_ms_median": round(wall_med, 2),
        "wall_ms_min": round(min(wall_runs_ms), 2),
        "wall_ms_max": round(max(wall_runs_ms), 2),
        "internal_ms_median": (
            round(statistics.median(internal_runs_ms), 2)
            if internal_runs_ms
            else None
        ),
        "lines_per_sec": lps,
        "wall_lines_per_sec": wall_lps,
        "ns_per_line": ns_line,
        "mib_per_sec": mib_s,
        "peak_rss_kb": rss_kb,
        "rss_detail_kb": rss_detail,
        "matched": matched,
        "ignored": ignored,
        "banned": banned,
        "notes": notes,
    }
    print(
        f"[{suite}] {program:28s} | {lines:>9,d}L | "
        f"wall={wall_med:9.1f}ms | {lps:>10,d} L/s | "
        f"{ns_line:>9.1f} ns/L | {mib_s:>6.2f} MiB/s | "
        f"RSS={(rss_kb or 0):>7,d} KB | match={matched} ban={banned} | {status}",
        flush=True,
    )
    return row


def bench_fail2ban(
    suite: str,
    corpus: Path,
    mode: str,
    runs: int,
    timeout_s: float = 180.0,
) -> dict:
    lines, nbytes = file_stats(corpus)
    warmup_cache(corpus)
    filter_spec = str(F2B_SSHD_CONF) + (f"[mode={mode}]" if mode != "normal" else "")
    env = dict(os.environ)
    env["PYTHONPATH"] = F2B_PYTHONPATH
    cmd = [TIME_BIN, "-v", sys.executable, str(F2B_BIN), str(corpus), filter_spec]
    wall_ms: List[float] = []
    proc_ms: List[float] = []
    rss_vals: List[int] = []
    matched = ignored = None
    status = "PASS"
    notes = (
        f"Debian trixie fail2ban 1.1.0-8 fail2ban-regex, filter=sshd[{mode}]. "
        "Note: fail2ban-regex mode=normal puts NOFAIL lines (Connection closed, "
        "Received disconnect, Accepted publickey) under 'ignored'."
    )

    for _ in range(runs):
        t0 = time.perf_counter_ns()
        try:
            p = subprocess.run(
                cmd, capture_output=True, text=True, env=env, timeout=timeout_s
            )
        except subprocess.TimeoutExpired:
            status = f"TIMEOUT>{timeout_s:.0f}s"
            wall_ms.append(timeout_s * 1000.0)
            break
        w = (time.perf_counter_ns() - t0) / 1e6
        wall_ms.append(w)
        r = parse_rss(p.stderr)
        if r:
            rss_vals.append(r)
        if p.returncode != 0:
            status = f"RC={p.returncode}"
            notes += f" stderr={p.stderr.strip()[-180:]}"
            break
        ml = F2B_LINES_RE.search(p.stdout)
        if ml:
            ignored = int(ml.group(2))
            matched = int(ml.group(3))
        mp = F2B_PROC_RE.search(p.stdout)
        if mp:
            proc_ms.append(float(mp.group(1)) * 1000.0)

    return make_metrics(
        suite=suite,
        program=f"fail2ban-regex ({mode})",
        language="Python 3.14",
        version="1.1.0-8",
        command=f"PYTHONPATH=... python3 fail2ban-regex {corpus.name} sshd.conf"
        + (f"[mode={mode}]" if mode != "normal" else ""),
        corpus=corpus,
        lines=lines,
        nbytes=nbytes,
        wall_runs_ms=wall_ms,
        internal_runs_ms=proc_ms or None,
        rss_kb=max(rss_vals) if rss_vals else None,
        matched=matched,
        ignored=ignored,
        banned=None,
        status=status,
        notes=notes,
    )


def bench_sshg_parser(
    suite: str,
    corpus: Path,
    runs: int,
    timeout_s: float = 120.0,
) -> dict:
    lines, nbytes = file_stats(corpus)
    warmup_cache(corpus)
    out_file = OSS_ROOT / "_sshg_parser.out"
    cmd = [TIME_BIN, "-v", str(SSHG_PARSER)]
    wall_ms: List[float] = []
    rss_vals: List[int] = []
    matched = None
    status = "PASS"
    notes = "Debian trixie sshguard 2.4.3-1 flex/bison C sshg-parser (stdin -> file)."

    for i in range(runs):
        with corpus.open("rb") as fi, out_file.open("wb") as fo:
            t0 = time.perf_counter_ns()
            try:
                p = subprocess.run(
                    cmd, stdin=fi, stdout=fo, stderr=subprocess.PIPE, timeout=timeout_s
                )
            except subprocess.TimeoutExpired:
                status = f"TIMEOUT>{timeout_s:.0f}s"
                wall_ms.append(timeout_s * 1000.0)
                break
            w = (time.perf_counter_ns() - t0) / 1e6
        wall_ms.append(w)
        r = parse_rss(p.stderr.decode(errors="replace"))
        if r:
            rss_vals.append(r)
        if p.returncode != 0:
            status = f"RC={p.returncode}"
            break
        if i == 0:
            matched = sum(1 for _ in out_file.open("rb"))

    if out_file.exists():
        out_file.unlink()
    if "redos" in corpus.name and matched == 0:
        notes += " CRITICAL: silently matched 0/5,000 attacks on 16 KB lines (buffer/line limit)."

    return make_metrics(
        suite=suite,
        program="sshguard sshg-parser",
        language="C (flex/bison)",
        version="2.4.3-1",
        command=f"sshg-parser < {corpus.name} > /dev/null",
        corpus=corpus,
        lines=lines,
        nbytes=nbytes,
        wall_runs_ms=wall_ms,
        rss_kb=max(rss_vals) if rss_vals else None,
        matched=matched,
        ignored=None,
        banned=None,
        status=status,
        notes=notes,
    )


def bench_sshg_pipeline(
    suite: str,
    corpus: Path,
    runs: int,
    timeout_s: float = 120.0,
) -> dict:
    lines, nbytes = file_stats(corpus)
    warmup_cache(corpus)
    p_time = OSS_ROOT / "_sshg_p.time"
    b_time = OSS_ROOT / "_sshg_b.time"
    b_out = OSS_ROOT / "_sshg_b.out"
    shell_cmd = (
        f"{TIME_BIN} -v {SSHG_PARSER} < {corpus} 2> {p_time} | "
        f"{TIME_BIN} -v {SSHG_BLOCKER} -a 50 -p 120 -s 600 > {b_out} 2> {b_time}"
    )
    wall_ms: List[float] = []
    parser_rss: List[int] = []
    blocker_rss: List[int] = []
    banned = None
    status = "PASS"
    notes = (
        "Full C pipeline: sshg-parser | sshg-blocker -a 50 -p 120 -s 600 (dry-run stdout). "
        "peak_rss_kb = parser_rss + blocker_rss combined resident memory."
    )

    for i in range(runs):
        t0 = time.perf_counter_ns()
        try:
            p = subprocess.run(["sh", "-c", shell_cmd], timeout=timeout_s)
        except subprocess.TimeoutExpired:
            status = f"TIMEOUT>{timeout_s:.0f}s"
            wall_ms.append(timeout_s * 1000.0)
            break
        w = (time.perf_counter_ns() - t0) / 1e6
        wall_ms.append(w)
        if p.returncode != 0:
            status = f"RC={p.returncode}"
            break
        pr = parse_rss(p_time.read_text(errors="replace")) if p_time.exists() else None
        br = parse_rss(b_time.read_text(errors="replace")) if b_time.exists() else None
        if pr:
            parser_rss.append(pr)
        if br:
            blocker_rss.append(br)
        if i == 0 and b_out.exists():
            banned = sum(
                1 for ln in b_out.read_text(errors="replace").splitlines() if ln.startswith("block ")
            )

    for f in (p_time, b_time, b_out):
        if f.exists():
            f.unlink()
    if "redos" in corpus.name and banned == 0:
        notes += " CRITICAL: 0 attacks blocked on 16 KB lines because sshg-parser dropped them."

    rss_detail = {}
    if parser_rss:
        rss_detail["sshg_parser_kb"] = max(parser_rss)
    if blocker_rss:
        rss_detail["sshg_blocker_kb"] = max(blocker_rss)
    combined_rss = (
        rss_detail.get("sshg_parser_kb", 0) + rss_detail.get("sshg_blocker_kb", 0)
        if rss_detail
        else None
    )

    return make_metrics(
        suite=suite,
        program="sshguard parser+blocker",
        language="C (flex/bison)",
        version="2.4.3-1",
        command=f"sshg-parser < {corpus.name} | sshg-blocker -a 50 -p 120 -s 600",
        corpus=corpus,
        lines=lines,
        nbytes=nbytes,
        wall_runs_ms=wall_ms,
        rss_kb=combined_rss,
        rss_detail=rss_detail or None,
        matched=None,
        ignored=None,
        banned=banned,
        status=status,
        notes=notes,
    )


def reset_crowdsec_db() -> None:
    db = CS_CFG_DIR / "data" / "crowdsec.db"
    if db.exists():
        db.unlink()
    creds = CS_CFG_DIR / "local_api_credentials.yaml"
    subprocess.run(
        [
            str(CSCLI_BIN),
            "-c",
            str(CS_CFG),
            "machines",
            "add",
            "bench",
            "-p",
            "benchpassword",
            "-f",
            str(creds),
            "--force",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    txt = creds.read_text()
    txt = re.sub(r":\d+", ":18080", txt)
    creds.write_text(txt)


def bench_crowdsec(
    suite: str,
    corpus: Path,
    runs: int,
    timeout_s: float = 180.0,
) -> dict:
    lines, nbytes = file_stats(corpus)
    warmup_cache(corpus)
    wall_ms: List[float] = []
    rss_vals: List[int] = []
    alerts = None
    decisions = None
    status = "PASS"
    notes = (
        "Debian trixie crowdsec v1.4.6-10+b5 (Go 1.24.4), offline LAPI + -no-capi, "
        "official crowdsecurity/hub syslog-logs.yaml + sshd-logs.yaml + dateparse-enrich.yaml "
        "+ ssh-bf.yaml (classification list flattened to string for 1.4.6 schema). "
        "wall_ms includes ~2s grok/LAPI startup; see notes for acquisition duration."
    )

    for i in range(runs):
        reset_crowdsec_db()
        cmd = [
            TIME_BIN,
            "-v",
            str(CS_BIN),
            "-c",
            str(CS_CFG),
            "-dsn",
            f"file://{corpus}",
            "-type",
            "syslog",
            "-no-capi",
        ]
        t0 = time.perf_counter_ns()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            status = f"TIMEOUT>{timeout_s:.0f}s"
            wall_ms.append(timeout_s * 1000.0)
            break
        w = (time.perf_counter_ns() - t0) / 1e6
        wall_ms.append(w)
        r = parse_rss(p.stderr)
        if r:
            rss_vals.append(r)
        if p.returncode != 0:
            status = f"RC={p.returncode}"
            notes += f" stderr={p.stderr.strip()[-180:]}"
            break
        # Extract start->finished timestamps from crowdsec logs if present
        t_start = t_fin = None
        for ln in (p.stdout + "\n" + p.stderr).splitlines():
            m = CS_TS_RE.search(ln)
            if not m:
                continue
            if "reading " in ln and "at once" in ln:
                t_start = m.group(1)
            elif "Acquisition is finished" in ln:
                t_fin = m.group(1)
        if i == 0 and t_start and t_fin:
            notes += f" [run0 acq: {t_start} -> {t_fin}]"
        if i == 0:
            db = CS_CFG_DIR / "data" / "crowdsec.db"
            if db.exists():
                con = sqlite3.connect(str(db))
                try:
                    alerts = con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                    decisions = con.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
                finally:
                    con.close()

    return make_metrics(
        suite=suite,
        program="crowdsec (time-machine)",
        language="Go 1.24.4",
        version="v1.4.6-10+b5",
        command=f"crowdsec -c config.yaml -dsn file://{corpus.name} -type syslog -no-capi",
        corpus=corpus,
        lines=lines,
        nbytes=nbytes,
        wall_runs_ms=wall_ms,
        rss_kb=max(rss_vals) if rss_vals else None,
        matched=None,
        ignored=None,
        banned=alerts,
        status=status,
        notes=notes + (f" [alerts={alerts}, decisions={decisions}]" if alerts is not None else ""),
    )


def write_reaction_config(
    corpus: Path,
    cfg_path: Path,
    bans_path: Path,
    *,
    real_jail: bool = True,
) -> None:
    state_dir = REACTION_DIR / "state"
    run_dir = REACTION_DIR / "run"
    if state_dir.exists():
        shutil.rmtree(state_dir)
    if run_dir.exists():
        shutil.rmtree(run_dir)
    state_dir.mkdir(parents=True)
    run_dir.mkdir(parents=True)
    if bans_path.exists():
        bans_path.unlink()
    unban_block = (
        """          unban:
            cmd: [ '/bin/true' ]
            after: 10m
            onexit: false"""
        if real_jail
        else ""
    )
    cfg_path.write_text(
        f"""state_directory: '{state_dir}'
runtime_directory: '{run_dir}'
concurrency: 1
patterns:
  ip:
    type: ip
    ignore:
      - '127.0.0.1'
      - '::1'
      - '192.0.2.10'
      - '100.64.1.5'
streams:
  ssh:
    cmd: [ '/bin/cat', '{corpus}' ]
    eof:
      behavior: exit
    filters:
      failedlogin:
        regex:
          - 'authentication failure;.*rhost=<ip>'
          - 'Failed password for .* from <ip>'
          - 'Invalid user .* from <ip>'
          - 'Connection (reset|closed) by (authenticating|invalid) user .* <ip>'
          - 'banner exchange: Connection from <ip> port [0-9]*: invalid format'
        retry: 5
        retryperiod: 10m
        duplicate: ignore
        actions:
          ban:
            cmd: [ '/bin/sh', '-c', 'echo "<ip>" >> {bans_path}' ]
{unban_block}
"""
    )


def bench_reaction(
    suite: str,
    corpus: Path,
    runs: int,
    timeout_s: float = 180.0,
    *,
    real_jail: bool = True,
) -> dict:
    lines, nbytes = file_stats(corpus)
    warmup_cache(corpus)
    REACTION_DIR.mkdir(parents=True, exist_ok=True)
    cfg_path = REACTION_DIR / "bench.yml"
    bans_path = REACTION_DIR / "bans.txt"
    sock_path = REACTION_DIR / "run" / "reaction.sock"
    wall_ms: List[float] = []
    rss_vals: List[int] = []
    banned = None
    status = "PASS"
    mode_desc = (
        "after=10m + duplicate=ignore (real jail)"
        if real_jail
        else "no after-unban (re-bans on every hit after 5)"
    )
    notes = (
        "reaction v2.7.1 built with rustc 1.90.0 --release (2-file Duration::from_hours/"
        "from_mins compat shim, zero logic change). Uses official config/example.yml SSH "
        f"regexes (retry=5, retryperiod=10m, eof=exit, {mode_desc}). Note: uses wall-clock "
        "time rather than log timestamps (so replayed 1M log collapses into one 10m window, "
        "spawning more bans), and omits OpenSSH 9.8+ PerSourcePenalties/Unable to negotiate."
    )

    for i in range(runs):
        write_reaction_config(corpus, cfg_path, bans_path, real_jail=real_jail)
        cmd = [
            TIME_BIN,
            "-v",
            str(REACTION_BIN),
            "start",
            "-c",
            str(cfg_path),
            "-l",
            "ERROR",
            "-s",
            str(sock_path),
        ]
        t0 = time.perf_counter_ns()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            status = f"TIMEOUT>{timeout_s:.0f}s"
            wall_ms.append(timeout_s * 1000.0)
            break
        w = (time.perf_counter_ns() - t0) / 1e6
        wall_ms.append(w)
        r = parse_rss(p.stderr)
        if r:
            rss_vals.append(r)
        # reaction exits with rc=1 when quitting because all streams finished (eof: exit)
        if p.returncode not in (0, 1):
            status = f"RC={p.returncode}"
            notes += f" stderr={p.stderr.strip()[-180:]}"
            break
        if i == 0 and bans_path.exists():
            banned = sum(1 for _ in bans_path.open("rb"))
        elif i == 0:
            banned = 0

    label = "reaction (jail, EOF)" if real_jail else "reaction (no-jail, EOF)"
    return make_metrics(
        suite=suite,
        program=label,
        language="Rust 1.90.0",
        version="2.7.1",
        command=f"reaction start -c bench.yml -l ERROR (cat {corpus.name}, eof=exit, {'after=10m' if real_jail else 'no-after'})",
        corpus=corpus,
        lines=lines,
        nbytes=nbytes,
        wall_runs_ms=wall_ms,
        rss_kb=max(rss_vals) if rss_vals else None,
        matched=None,
        ignored=None,
        banned=banned,
        status=status,
        notes=notes,
    )


def main() -> int:
    ensure_slices()
    c1m = BENCH_ROOT / "corpus_1m.log"
    c100k = OSS_ROOT / "corpus_100k.log"
    c20k = OSS_ROOT / "corpus_20k.log"
    c10k = OSS_ROOT / "corpus_10k.log"
    credos = BENCH_ROOT / "corpus_redos.log"
    credos1k = OSS_ROOT / "corpus_redos_1k.log"

    results: List[dict] = []

    print("=== SUITE 1: Realistic OpenSSH 9.8+ Corpus ===", flush=True)
    results.append(bench_fail2ban("OpenSSH 9.8+", c100k, "normal", runs=2, timeout_s=120))
    results.append(bench_fail2ban("OpenSSH 9.8+", c100k, "aggressive", runs=2, timeout_s=120))
    results.append(bench_sshg_parser("OpenSSH 9.8+", c1m, runs=3, timeout_s=120))
    results.append(bench_sshg_pipeline("OpenSSH 9.8+", c10k, runs=3, timeout_s=60))
    if c20k.exists():
        results.append(bench_sshg_pipeline("OpenSSH 9.8+", c20k, runs=2, timeout_s=60))
    results.append(bench_sshg_pipeline("OpenSSH 9.8+", c1m, runs=1, timeout_s=120))
    results.append(bench_crowdsec("OpenSSH 9.8+", c10k, runs=1, timeout_s=120))
    results.append(bench_crowdsec("OpenSSH 9.8+", c100k, runs=1, timeout_s=180))
    results.append(bench_reaction("OpenSSH 9.8+", c1m, runs=3, timeout_s=180, real_jail=True))

    print("\n=== SUITE 2: Adversarial ReDoS 16 KB Corpus ===", flush=True)
    results.append(bench_fail2ban("ReDoS 16KB", credos1k, "normal", runs=2, timeout_s=120))
    results.append(bench_sshg_parser("ReDoS 16KB", credos, runs=3, timeout_s=120))
    results.append(bench_sshg_pipeline("ReDoS 16KB", credos, runs=3, timeout_s=120))
    results.append(bench_crowdsec("ReDoS 16KB", credos1k, runs=1, timeout_s=120))
    results.append(bench_reaction("ReDoS 16KB", credos, runs=3, timeout_s=180, real_jail=True))

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": os.uname().nodename,
        "arch": os.uname().machine,
        "truth_1m": json.loads((BENCH_ROOT / "corpus_1m.truth.json").read_text()),
        "truth_redos": json.loads((BENCH_ROOT / "corpus_redos.truth.json").read_text()),
        "results": results,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"\nSaved {len(results)} benchmark rows to {OUT_JSON}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
