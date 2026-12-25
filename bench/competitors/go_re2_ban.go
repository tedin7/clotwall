// go_re2_ban.go — Go regexp (RE2 linear-time engine) + net/netip CIDR + map sliding window.
// Represents CrowdSec / Go fail2ban-clone regex+IP engine performance.
// Compile: go build -o /tmp/clotwall-bench/go_re2_ban bench/competitors/go_re2_ban.go
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"time"
)

type entry struct {
	banned bool
	ts     []int64
}

type result struct {
	Engine       string  `json:"engine"`
	Lines        uint64  `json:"lines"`
	Bytes        uint64  `json:"bytes"`
	Matched      uint64  `json:"matched"`
	Ignored      uint64  `json:"ignored"`
	BannedUnique uint64  `json:"banned_unique"`
	TotalBans    uint64  `json:"total_bans"`
	ParseMs      float64 `json:"parse_ms"`
}

var ignorePrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
}

func isIgnored(addr netip.Addr) bool {
	for _, p := range ignorePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseISOUTC(b []byte) int64 {
	y := int64(b[0]-'0')*1000 + int64(b[1]-'0')*100 + int64(b[2]-'0')*10 + int64(b[3]-'0')
	m := int64(b[5]-'0')*10 + int64(b[6]-'0')
	d := int64(b[8]-'0')*10 + int64(b[9]-'0')
	hh := int64(b[11]-'0')*10 + int64(b[12]-'0')
	mm := int64(b[14]-'0')*10 + int64(b[15]-'0')
	ss := int64(b[17]-'0')*10 + int64(b[18]-'0')
	if m <= 2 {
		y--
	}
	era := y / 400
	if y < 0 {
		era = (y - 399) / 400
	}
	yoe := y - era*400
	mp := m - 3
	if m <= 2 {
		mp = m + 9
	}
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	days := era*146097 + doe - 719468
	return days*86400 + hh*3600 + mm*60 + ss
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go_re2_ban <logfile> [--maxretry N] [--findtime S]")
		os.Exit(2)
	}
	path := os.Args[1]
	maxretry := 5
	findtime := int64(600)
	for i := 2; i < len(os.Args); i++ {
		if os.Args[i] == "--maxretry" && i+1 < len(os.Args) {
			i++
			v, err := strconv.Atoi(os.Args[i])
			if err == nil {
				maxretry = v
			}
		} else if os.Args[i] == "--findtime" && i+1 < len(os.Args) {
			i++
			v, err := strconv.ParseInt(os.Args[i], 10, 64)
			if err == nil {
				findtime = v
			}
		}
	}

	rules := []*regexp.Regexp{
		regexp.MustCompile(`sshd(?:-session)?\[[0-9]+\]: Invalid user .* from ([0-9a-fA-F:.]+) port [0-9]+`),
		regexp.MustCompile(`sshd(?:-session)?\[[0-9]+\]: Failed password for (?:invalid user )?.* from ([0-9a-fA-F:.]+) port [0-9]+`),
		regexp.MustCompile(`sshd(?:-session)?\[[0-9]+\]: Connection closed by (?:invalid|authenticating) user .* ([0-9a-fA-F:.]+) port [0-9]+`),
		regexp.MustCompile(`sshd(?:-session)?\[[0-9]+\]: Unable to negotiate with ([0-9a-fA-F:.]+) port [0-9]+:`),
		regexp.MustCompile(`sshd(?:-session)?\[[0-9]+\]: Did not receive identification string from ([0-9a-fA-F:.]+) port [0-9]+`),
	}

	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 1024*1024)
	state := make(map[netip.Addr]*entry, 32768)

	t0 := time.Now()
	var lines, totalBytes, matched, ignored, bannedUnique, totalBans uint64
	var lastTS [20]byte
	var lastTSVal int64

	for {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// Handle lines longer than 1 MB safely by accumulating chunks.
			var full []byte
			full = append(full, line...)
			for err == bufio.ErrBufferFull {
				line, err = br.ReadSlice('\n')
				full = append(full, line...)
			}
			line = full
		}
		if len(line) > 0 {
			lines++
			totalBytes += uint64(len(line))
			var ipBytes []byte
			for _, re := range rules {
				m := re.FindSubmatch(line)
				if m != nil {
					ipBytes = m[1]
					break
				}
			}
			if ipBytes != nil {
				addr, perr := netip.ParseAddr(string(ipBytes))
				if perr == nil {
					matched++
					if isIgnored(addr) {
						ignored++
					} else {
						if len(line) >= 20 && !bytes.Equal(lastTS[:], line[:20]) {
							copy(lastTS[:], line[:20])
							lastTSVal = parseISOUTC(line[:20])
						}
						ts := lastTSVal
						cutoff := ts - findtime
						e, ok := state[addr]
						if !ok {
							e = &entry{ts: make([]int64, 0, maxretry)}
							state[addr] = e
						}
						keep := e.ts[:0]
						for _, t := range e.ts {
							if t >= cutoff {
								keep = append(keep, t)
							}
						}
						e.ts = append(keep, ts)
						if len(e.ts) >= maxretry {
							totalBans++
							if !e.banned {
								e.banned = true
								bannedUnique++
							}
							e.ts = e.ts[:0]
						}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	out := result{
		Engine:       "go_re2_regexp",
		Lines:        lines,
		Bytes:        totalBytes,
		Matched:      matched,
		Ignored:      ignored,
		BannedUnique: bannedUnique,
		TotalBans:    totalBans,
		ParseMs:      elapsedMs,
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}
