/*
 * c_fast_ban.c — Hand-tuned C baseline (memmem/byte-scan + right-anchored IP extraction
 * + inet_pton + open-addressing hash table + CIDR ignoreip).
 * The hardest possible single-threaded C baseline for clotwall to race against.
 * Compile: gcc -O3 -march=native -o /tmp/clotwall-bench/c_fast_ban bench/competitors/c_fast_ban.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint8_t is_v6;
    uint8_t bytes[16];
} IpKey;

typedef struct {
    IpKey key;
    uint64_t hash;
    uint8_t used;
    uint8_t banned;
    uint32_t count;
    int64_t ts[8];
} Entry;

typedef struct {
    Entry *slots;
    size_t cap;
    size_t len;
} IpTable;

static inline uint64_t hash_ip(const IpKey *k) {
    if (!k->is_v6) {
        uint32_t v;
        memcpy(&v, k->bytes, 4);
        uint64_t x = (uint64_t)v * 0x9E3779B97F4A7C15ULL;
        return x ^ (x >> 32);
    }
    uint64_t a, b;
    memcpy(&a, k->bytes, 8);
    memcpy(&b, k->bytes + 8, 8);
    uint64_t x = (a ^ 0xBF58476D1CE4E5B9ULL) * 0x94D049BB133111EBULL;
    x ^= (b + 0x9E3779B97F4A7C15ULL);
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    return x ^ (x >> 31);
}

static inline int ip_eq(const IpKey *a, const IpKey *b) {
    if (a->is_v6 != b->is_v6) return 0;
    return a->is_v6 ? memcmp(a->bytes, b->bytes, 16) == 0 : memcmp(a->bytes, b->bytes, 4) == 0;
}

static void table_init(IpTable *t, size_t cap) {
    t->cap = cap;
    t->len = 0;
    t->slots = (Entry *)calloc(cap, sizeof(Entry));
    if (!t->slots) { perror("calloc"); exit(1); }
}

static void table_grow(IpTable *t) {
    size_t new_cap = t->cap * 2;
    Entry *ns = (Entry *)calloc(new_cap, sizeof(Entry));
    if (!ns) { perror("calloc"); exit(1); }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < t->cap; i++) {
        if (!t->slots[i].used) continue;
        size_t idx = (size_t)(t->slots[i].hash & mask);
        while (ns[idx].used) idx = (idx + 1) & mask;
        ns[idx] = t->slots[i];
    }
    free(t->slots);
    t->slots = ns;
    t->cap = new_cap;
}

static inline Entry *table_get_or_insert(IpTable *t, const IpKey *k) {
    if (__builtin_expect((t->len + 1) * 10 >= t->cap * 7, 0)) table_grow(t);
    uint64_t h = hash_ip(k);
    size_t mask = t->cap - 1;
    size_t idx = (size_t)(h & mask);
    while (t->slots[idx].used) {
        if (t->slots[idx].hash == h && ip_eq(&t->slots[idx].key, k)) {
            return &t->slots[idx];
        }
        idx = (idx + 1) & mask;
    }
    Entry *e = &t->slots[idx];
    e->used = 1;
    e->key = *k;
    e->hash = h;
    e->banned = 0;
    e->count = 0;
    t->len++;
    return e;
}

static inline int is_ip_char(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F') || c == '.' || c == ':';
}

static inline int parse_ip_span(const char *s, size_t len, IpKey *out) {
    char buf[64];
    if (len == 0 || len >= sizeof(buf)) return 0;
    memcpy(buf, s, len);
    buf[len] = '\0';
    if (memchr(buf, ':', len) != NULL) {
        out->is_v6 = 1;
        return inet_pton(AF_INET6, buf, out->bytes) == 1;
    }
    memset(out->bytes, 0, 16);
    out->is_v6 = 0;
    return inet_pton(AF_INET, buf, out->bytes) == 1;
}

static inline int is_ignored_ip(const IpKey *k) {
    if (!k->is_v6) {
        const uint8_t *b = k->bytes;
        if (b[0] == 127) return 1;
        if (b[0] == 100 && (b[1] & 0xC0) == 64) return 1;
        if (b[0] == 192 && b[1] == 0 && b[2] == 2) return 1;
        return 0;
    }
    static const uint8_t loop6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return memcmp(k->bytes, loop6, 16) == 0;
}

static inline int has_digits_after(const char *p, const char *end, int require_colon) {
    if (p >= end || (unsigned char)*p < '0' || (unsigned char)*p > '9') return 0;
    while (p < end && (unsigned char)*p >= '0' && (unsigned char)*p <= '9') p++;
    if (require_colon) return p < end && *p == ':';
    return 1;
}

/* Search backwards for needle within [lo, hi) so spoofed tokens inside usernames are never selected. */
static inline const char *rmemmem_ip_port(const char *lo, const char *hi,
                                          const char *needle, size_t nlen,
                                          int require_colon, IpKey *out) {
    const char *p = hi;
    while ((size_t)(p - lo) >= nlen) {
        const char *hit = NULL;
        /* Scan backward for needle's last occurrence before p */
        const char *scan = p - nlen;
        while (scan >= lo) {
            if (*scan == needle[0] && memcmp(scan, needle, nlen) == 0) {
                hit = scan;
                break;
            }
            scan--;
        }
        if (!hit) return NULL;
        const char *ip_start = hit + nlen;
        const char *q = ip_start;
        while (q < hi && is_ip_char((unsigned char)*q)) q++;
        if (q > ip_start && (size_t)(hi - q) >= 7 && memcmp(q, " port ", 6) == 0) {
            if (has_digits_after(q + 6, hi, require_colon) &&
                parse_ip_span(ip_start, (size_t)(q - ip_start), out)) {
                return hit;
            }
        }
        p = hit;
    }
    return NULL;
}

static inline int extract_ip(const char *line, size_t len, IpKey *out) {
    const char *end = line + len;
    /* Find "sshd" prefix and verify sshd[digits]: or sshd-session[digits]: */
    const char *sp = (const char *)memmem(line, len, "sshd", 4);
    if (!sp) return 0;
    const char *p = sp + 4;
    if ((size_t)(end - p) >= 8 && memcmp(p, "-session", 8) == 0) p += 8;
    if (p >= end || *p != '[') return 0;
    p++;
    const char *dstart = p;
    while (p < end && (unsigned char)*p >= '0' && (unsigned char)*p <= '9') p++;
    if (p == dstart || (size_t)(end - p) < 4 || p[0] != ']' || p[1] != ':' || p[2] != ' ') return 0;
    const char *msg = p + 3;
    size_t mlen = (size_t)(end - msg);
    if (mlen < 20) return 0;

    switch (msg[0]) {
    case 'I':
        if (mlen >= 13 && memcmp(msg, "Invalid user ", 13) == 0) {
            return rmemmem_ip_port(msg + 12, end, " from ", 6, 0, out) != NULL;
        }
        return 0;
    case 'F':
        if (mlen >= 20 && memcmp(msg, "Failed password for ", 20) == 0) {
            const char *after = msg + 20;
            if ((size_t)(end - after) >= 13 && memcmp(after, "invalid user ", 13) == 0) after += 13;
            if (after > msg) after--; /* allow " from " immediately after prefix if empty user */
            return rmemmem_ip_port(after, end, " from ", 6, 0, out) != NULL;
        }
        return 0;
    case 'C':
        if (mlen >= 21 && memcmp(msg, "Connection closed by ", 21) == 0) {
            const char *after = msg + 21;
            if ((size_t)(end - after) >= 13 && memcmp(after, "invalid user ", 13) == 0) after += 13;
            else if ((size_t)(end - after) >= 20 && memcmp(after, "authenticating user ", 20) == 0) after += 20;
            else return 0;
            return rmemmem_ip_port(after - 1, end, " ", 1, 0, out) != NULL;
        }
        return 0;
    case 'U':
        if (mlen >= 25 && memcmp(msg, "Unable to negotiate with ", 25) == 0) {
            const char *ip_start = msg + 25;
            const char *q = ip_start;
            while (q < end && is_ip_char((unsigned char)*q)) q++;
            if (q > ip_start && (size_t)(end - q) >= 8 && memcmp(q, " port ", 6) == 0 &&
                has_digits_after(q + 6, end, 1)) {
                return parse_ip_span(ip_start, (size_t)(q - ip_start), out);
            }
        }
        return 0;
    case 'D':
        if (mlen >= 43 && memcmp(msg, "Did not receive identification string from ", 43) == 0) {
            const char *ip_start = msg + 43;
            const char *q = ip_start;
            while (q < end && is_ip_char((unsigned char)*q)) q++;
            if (q > ip_start && (size_t)(end - q) >= 7 && memcmp(q, " port ", 6) == 0 &&
                has_digits_after(q + 6, end, 0)) {
                return parse_ip_span(ip_start, (size_t)(q - ip_start), out);
            }
        }
        return 0;
    default:
        return 0;
    }
}

static inline int64_t parse_iso_utc(const char *s) {
    int64_t y = (s[0]-'0')*1000 + (s[1]-'0')*100 + (s[2]-'0')*10 + (s[3]-'0');
    int64_t m = (s[5]-'0')*10 + (s[6]-'0');
    int64_t d = (s[8]-'0')*10 + (s[9]-'0');
    int64_t hh = (s[11]-'0')*10 + (s[12]-'0');
    int64_t mm = (s[14]-'0')*10 + (s[15]-'0');
    int64_t ss = (s[17]-'0')*10 + (s[18]-'0');
    y -= (m <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t mp = m > 2 ? m - 3 : m + 9;
    int64_t doy = (153 * mp + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    return days * 86400 + hh * 3600 + mm * 60 + ss;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <logfile> [--maxretry N] [--findtime S]\n", argv[0]);
        return 2;
    }
    const char *path = argv[1];
    uint32_t maxretry = 5;
    int64_t findtime = 600;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--maxretry") == 0 && i + 1 < argc) {
            maxretry = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--findtime") == 0 && i + 1 < argc) {
            findtime = strtoll(argv[++i], NULL, 10);
        }
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) { perror("fopen"); return 1; }
    static char io_buf[2 * 1024 * 1024];
    setvbuf(fp, io_buf, _IOFBF, sizeof(io_buf));

    IpTable table;
    table_init(&table, 32768);

    double t0 = now_ms();
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    uint64_t lines = 0, total_bytes = 0, matched = 0, ignored = 0, banned_unique = 0, total_bans = 0;
    char last_ts[20] = {0};
    int64_t last_ts_val = 0;

    while ((nread = getline(&line, &cap, fp)) != -1) {
        lines++;
        total_bytes += (uint64_t)nread;
        IpKey ip;
        if (!extract_ip(line, (size_t)nread, &ip)) continue;

        matched++;
        if (is_ignored_ip(&ip)) {
            ignored++;
            continue;
        }
        if (nread >= 20 && memcmp(last_ts, line, 20) != 0) {
            memcpy(last_ts, line, 20);
            last_ts_val = parse_iso_utc(line);
        }
        int64_t ts = last_ts_val;
        int64_t cutoff = ts - findtime;
        Entry *e = table_get_or_insert(&table, &ip);
        uint32_t keep = 0;
        for (uint32_t j = 0; j < e->count; j++) {
            if (e->ts[j] >= cutoff) e->ts[keep++] = e->ts[j];
        }
        if (keep < 8) e->ts[keep++] = ts;
        e->count = keep;
        if (e->count >= maxretry) {
            total_bans++;
            if (!e->banned) {
                e->banned = 1;
                banned_unique++;
            }
            e->count = 0;
        }
    }

    double elapsed_ms = now_ms() - t0;
    printf("{\"engine\":\"c_fast_memmem\",\"lines\":%llu,\"bytes\":%llu,\"matched\":%llu,"
           "\"ignored\":%llu,\"banned_unique\":%llu,\"total_bans\":%llu,\"parse_ms\":%.3f}\n",
           (unsigned long long)lines, (unsigned long long)total_bytes,
           (unsigned long long)matched, (unsigned long long)ignored,
           (unsigned long long)banned_unique, (unsigned long long)total_bans,
           elapsed_ms);

    free(line);
    free(table.slots);
    fclose(fp);
    return 0;
}
