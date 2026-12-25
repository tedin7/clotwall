# clotwall Cross-Language Benchmark Suite

Apples-to-apples, parity-verified benchmark suite comparing `clotwall` (Blood) against all major fail2ban-class ecosystems on a deterministic 1,000,000-line OpenSSH 9.8+ log corpus and a 10,000-line × 16 KB ReDoS adversarial corpus.

## Competitors

| File | Ecosystem | Engine Model |
| :--- | :--- | :--- |
| `competitors/python_fail2ban.py` | Python 3.14 | CPython `re` (backtracking NFA) + `ipaddress` CIDR (models `fail2ban`) |
| `competitors/c_regex_ban.c` | C (`gcc -O3 -march=native`) | glibc `<regex.h>` POSIX ERE + `inet_pton` + open-addressing hash table |
| `competitors/c_fast_ban.c` | C (`gcc -O3 -march=native`) | Hand-tuned `memmem`/right-anchored byte scan + `inet_pton` + open-addressing hash table (hardest C baseline) |
| `competitors/go_re2_ban.go` | Go 1.24 | Stdlib `regexp` (RE2 linear-time) + `net/netip` CIDR (models `crowdsec` / Go ban tools) |
| `competitors/rust_regex_ban/` | Rust 1.90 (`--release`, `-C target-cpu=native`) | `regex` crate (`RegexSet` + DFA/PikeVM) + `std::net::IpAddr` (models `reaction`) |

Compiled binaries and generated multi-MB corpora live under `/tmp/clotwall-bench/` (never committed).

## Exact Canonical Rules (100% Parity Required)

Every competitor MUST match `*.truth.json` on `lines`, `matched`, `ignored`, `banned_unique`, and `total_bans`:
- **Daemon prefix:** `sshd[pid]: ` or `sshd-session[pid]: ` (Debian 13 / Ubuntu 24.04 OpenSSH 9.8+).
- **5 attack patterns:** `Invalid user`, `Failed password`, `Connection closed by (invalid|authenticating) user`, `Unable to negotiate with`, `Did not receive identification string from`.
- **Spoof resistance:** greedy/right-anchored extraction prevents IP injection inside usernames (including double-`from` attacks).
- **Allowlist (`ignoreip`):** `127.0.0.0/8`, `::1/128`, `100.64.0.0/10`, `192.0.2.0/24`.
- **Sliding window:** `maxretry=5`, `findtime=600` seconds; timestamps `< ts - findtime` pruned; window cleared after emitting a ban event (fail2ban reset semantics).
- **Output contract:** single JSON line on stdout with `engine`, `lines`, `bytes`, `matched`, `ignored`, `banned_unique`, `total_bans`, `parse_ms`.

## Reproduce

```bash
# 1. Generate deterministic corpora + ground-truth JSON
python3 bench/gen_corpus.py --out-dir /tmp/clotwall-bench

# 2. Build C, Go, and Rust competitors
gcc -O3 -march=native -o /tmp/clotwall-bench/c_regex_ban bench/competitors/c_regex_ban.c
gcc -O3 -march=native -o /tmp/clotwall-bench/c_fast_ban bench/competitors/c_fast_ban.c
go build -o /tmp/clotwall-bench/go_re2_ban bench/competitors/go_re2_ban.go
RUSTFLAGS="-C target-cpu=native" cargo build --release \
  --manifest-path bench/competitors/rust_regex_ban/Cargo.toml \
  --target-dir /tmp/clotwall-bench/rust-target
cp /tmp/clotwall-bench/rust-target/release/rust_regex_ban /tmp/clotwall-bench/rust_regex_ban

# 3. Run benchmark (3× warm after page-cache warmup)
python3 bench/run_bench.py --work-dir /tmp/clotwall-bench --runs 3

# 4. Include clotwall once built (must support `clotwall bench-corpus <file>`)
python3 bench/run_bench.py --work-dir /tmp/clotwall-bench --runs 3 --clotwall-bin /path/to/clotwall
```

## Real-World OSS Daemon Notes

Neither `fail2ban` (`1.1.0-8` in Debian trixie apt) nor `sshguard` (`2.4.3-1` in Debian trixie apt) is installed on this host, and no system daemons were installed during benchmarking.
If `fail2ban-regex` is available on another host, compare directly with:
```bash
fail2ban-regex /tmp/clotwall-bench/corpus_1m.log /etc/fail2ban/filter.d/sshd.conf
```
