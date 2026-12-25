#!/usr/bin/env python3
"""Reproducible cross-language benchmark runner for clotwall.

Runs each competitor 1× warmup + N× timed (default 3) against:
  1. corpus_1m.log    (1,000,000-line realistic OpenSSH 9.8+ corpus)
  2. corpus_redos.log (10,000-line × 16 KB adversarial ReDoS corpus)

Measures wall time (ms), internal parse_ms, throughput (lines/sec, ns/line, MB/s),
peak RSS (KB via /usr/bin/time -v), and verifies 100% parity against *.truth.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TIME_BIN = "/usr/bin/time"
RSS_RE = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")
BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_WORK = Path("/tmp/clotwall-bench")
REPO_ROOT = BENCH_DIR.parent


def build_competitors(work_dir: Path) -> List[Tuple[str, str, List[str]]]:
    """Return list of (name, ecosystem, command_prefix) ready to run."""
    engines: List[Tuple[str, str, List[str]]] = []

    py_script = BENCH_DIR / "competitors" / "python_fail2ban.py"
    engines.append(("python_fail2ban_re", "Python 3.14 (fail2ban re)", [sys.executable, str(py_script)]))

    c_re_bin = work_dir / "c_regex_ban"
    if c_re_bin.exists():
        engines.append(("c_regex_posix", "C gcc -O3 (POSIX regex.h)", [str(c_re_bin)]))

    c_fast_bin = work_dir / "c_fast_ban"
    if c_fast_bin.exists():
        engines.append(("c_fast_memmem", "C gcc -O3 (hand-tuned memmem)", [str(c_fast_bin)]))

    go_bin = work_dir / "go_re2_ban"
    if go_bin.exists():
        engines.append(("go_re2_regexp", "Go 1.24 (RE2 regexp/netip)", [str(go_bin)]))

    rust_bin = work_dir / "rust_regex_ban"
    if rust_bin.exists():
        engines.append(("rust_regex_dfa", "Rust 1.90 (regex DFA/RegexSet)", [str(rust_bin)]))

    # Include clotwall binary if present
    clotwall_candidates = [
        REPO_ROOT / "clotwall",
        REPO_ROOT / "target" / "release" / "clotwall",
        work_dir / "clotwall",
    ]
    for cw in clotwall_candidates:
        if cw.exists() and os.access(cw, os.X_OK):
            engines.append(("clotwall_blood", "Blood (clotwall)", [str(cw), "bench-corpus"]))
            break

    return engines


def warmup_cache(path: Path) -> None:
    """Read file once sequentially to warm OS page cache uniformly for all engines."""
    with path.open("rb") as f:
        while f.read(4 * 1024 * 1024):
            pass


def run_once(cmd: List[str], timeout_s: float) -> Tuple[Optional[dict], float, Optional[int], Optional[str]]:
    full_cmd = [TIME_BIN, "-v", *cmd] if Path(TIME_BIN).exists() else cmd
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, timeout_s * 1000.0, None, f"TIMEOUT>{timeout_s}s"
    wall_ms = (time.perf_counter_ns() - t0) / 1e6

    rss_kb: Optional[int] = None
    m = RSS_RE.search(proc.stderr)
    if m:
        rss_kb = int(m.group(1))

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip().splitlines()
        return None, wall_ms, rss_kb, f"RC={proc.returncode}: {err[-1] if err else 'unknown'}"

    payload: Optional[dict] = None
    for line in reversed(proc.stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                payload = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    if payload is None:
        return None, wall_ms, rss_kb, "NO_JSON_OUTPUT"
    return payload, wall_ms, rss_kb, None


def check_parity(payload: dict, truth: dict) -> Tuple[bool, str]:
    keys = ("lines", "matched", "ignored", "banned_unique", "total_bans")
    mismatches = []
    for k in keys:
        got = payload.get(k)
        exp = truth.get(k)
        if got != exp:
            mismatches.append(f"{k}:{got}!={exp}")
    if mismatches:
        return False, ",".join(mismatches)
    return True, "PASS"


def bench_suite(
    suite_name: str,
    corpus: Path,
    truth_path: Path,
    engines: List[Tuple[str, str, List[str]]],
    runs: int,
    timeout_s: float,
) -> List[dict]:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    lines = int(truth["lines"])
    total_bytes = int(truth["bytes"])
    mb = total_bytes / (1024 * 1024)

    print(f"\n=== {suite_name}: {corpus} ({lines:,} lines, {mb:.2f} MiB) ===")
    print(f"Truth: matched={truth['matched']:,} ignored={truth['ignored']:,} "
          f"banned_unique={truth['banned_unique']:,} total_bans={truth['total_bans']:,}")

    warmup_cache(corpus)
    results: List[dict] = []

    for name, label, prefix in engines:
        cmd = [*prefix, str(corpus)]
        wall_samples: List[float] = []
        parse_samples: List[float] = []
        rss_samples: List[int] = []
        last_payload: Optional[dict] = None
        err: Optional[str] = None

        # Untimed warmup for fast engines (skip extra warmup for python on main corpus to save time if desired? keep 1 run for fairness if fast)
        wp, _, _, werr = run_once(cmd, timeout_s)
        if werr is not None:
            print(f"  [{name}] ERROR/SKIP: {werr}")
            results.append({
                "suite": suite_name,
                "engine": name,
                "label": label,
                "status": werr,
            })
            continue
        last_payload = wp
        ok, parity_msg = check_parity(wp, truth)

        for _ in range(runs):
            p, wall_ms, rss_kb, rerr = run_once(cmd, timeout_s)
            if rerr is not None:
                err = rerr
                break
            wall_samples.append(wall_ms)
            if p is not None:
                last_payload = p
                if "parse_ms" in p:
                    parse_samples.append(float(p["parse_ms"]))
            if rss_kb is not None:
                rss_samples.append(rss_kb)

        if err is not None:
            print(f"  [{name}] ERROR: {err}")
            results.append({"suite": suite_name, "engine": name, "label": label, "status": err})
            continue

        med_wall_ms = statistics.median(wall_samples)
        med_parse_ms = statistics.median(parse_samples) if parse_samples else med_wall_ms
        med_rss_kb = int(statistics.median(rss_samples)) if rss_samples else 0
        lines_per_s = lines / (med_parse_ms / 1000.0) if med_parse_ms > 0 else 0.0
        ns_per_line = (med_parse_ms * 1e6) / lines if lines > 0 else 0.0
        mb_per_s = mb / (med_parse_ms / 1000.0) if med_parse_ms > 0 else 0.0

        row = {
            "suite": suite_name,
            "engine": name,
            "label": label,
            "status": parity_msg,
            "parity_ok": ok,
            "runs": runs,
            "wall_ms_median": round(med_wall_ms, 2),
            "wall_ms_min": round(min(wall_samples), 2),
            "wall_ms_max": round(max(wall_samples), 2),
            "parse_ms_median": round(med_parse_ms, 2),
            "lines_per_sec": round(lines_per_s),
            "ns_per_line": round(ns_per_line, 1),
            "mib_per_sec": round(mb_per_s, 1),
            "peak_rss_kb": med_rss_kb,
            "matched": last_payload.get("matched") if last_payload else None,
            "ignored": last_payload.get("ignored") if last_payload else None,
            "banned_unique": last_payload.get("banned_unique") if last_payload else None,
            "total_bans": last_payload.get("total_bans") if last_payload else None,
        }
        results.append(row)
        print(
            f"  [{name:20s}] {parity_msg:5s} | parse={med_parse_ms:8.2f} ms "
            f"(wall={med_wall_ms:8.2f} ms) | {lines_per_s:11,.0f} lines/s | "
            f"{ns_per_line:7.1f} ns/line | {mb_per_s:7.1f} MiB/s | RSS={med_rss_kb/1024:6.2f} MiB"
        )

    return results


def render_markdown(all_results: List[dict]) -> str:
    lines: List[str] = []
    suites = []
    for r in all_results:
        if r["suite"] not in suites:
            suites.append(r["suite"])
    for suite in suites:
        lines.append(f"\n### {suite}\n")
        lines.append("| Engine | Parity | Parse (ms) | Wall (ms) | Lines/sec | ns/line | MiB/s | Peak RSS |")
        lines.append("| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        srows = [r for r in all_results if r["suite"] == suite]
        srows.sort(key=lambda x: x.get("parse_ms_median", float("inf")))
        for r in srows:
            if "parse_ms_median" not in r:
                lines.append(f"| {r['label']} | {r['status']} | — | — | — | — | — | — |")
                continue
            lines.append(
                f"| {r['label']} | {r['status']} | {r['parse_ms_median']:.2f} | "
                f"{r['wall_ms_median']:.2f} | {r['lines_per_sec']:,} | "
                f"{r['ns_per_line']:.1f} | {r['mib_per_sec']:.1f} | "
                f"{r['peak_rss_kb']/1024:.2f} MiB |"
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run clotwall cross-language benchmarks")
    parser.add_argument("--work-dir", default=str(DEFAULT_WORK))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--redos-timeout", type=float, default=30.0)
    parser.add_argument("--only", choices=["main", "redos", "all"], default="all")
    parser.add_argument("--engine", action="append", help="Filter engine name (repeatable)")
    parser.add_argument("--clotwall-bin", help="Explicit path to clotwall binary")
    parser.add_argument("--out-json", default=str(DEFAULT_WORK / "results.json"))
    args = parser.parse_args()

    work_dir = Path(args.work_dir)
    engines = build_competitors(work_dir)
    if args.clotwall_bin:
        engines = [e for e in engines if e[0] != "clotwall_blood"]
        engines.append(("clotwall_blood", "Blood (clotwall)", [args.clotwall_bin, "bench-corpus"]))
    if args.engine:
        want = set(args.engine)
        engines = [e for e in engines if e[0] in want]

    all_results: List[dict] = []
    if args.only in ("main", "all"):
        all_results.extend(
            bench_suite(
                "1M OpenSSH 9.8+ Corpus",
                work_dir / "corpus_1m.log",
                work_dir / "corpus_1m.truth.json",
                engines,
                args.runs,
                args.timeout,
            )
        )
    if args.only in ("redos", "all"):
        all_results.extend(
            bench_suite(
                "ReDoS 10k x 16 KB Adversarial",
                work_dir / "corpus_redos.log",
                work_dir / "corpus_redos.truth.json",
                engines,
                args.runs,
                args.redos_timeout,
            )
        )

    md = render_markdown(all_results)
    print(md)
    out_json = Path(args.out_json)
    out_json.write_text(json.dumps(all_results, indent=2) + "\n", encoding="utf-8")
    print(f"Saved JSON results to {out_json}")

    # Note if fail2ban-regex is installed
    f2b = shutil.which("fail2ban-regex")
    if f2b:
        print(f"Note: real fail2ban-regex detected at {f2b}; run manually for filter comparison.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
