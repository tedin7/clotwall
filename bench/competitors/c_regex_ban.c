/*
 * c_regex_ban.c — Standard C POSIX ERE (<regex.h>) competitor.
 * Mirrors C log-ban daemons using glibc regexec + hash table sliding window + CIDR ignoreip.
 * Compile: gcc -O3 -march=native -o /tmp/clotwall-bench/c_regex_ban bench/competitors/c_regex_ban.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint8_t is_v6;
    uint8_t bytes[16];
} IpKey;

typedef struct Entry {
    IpKey key;
    uint64_t hash;
    uint8_t used;
    uint8_t banned;
    uint32_t count;
    int64_t ts[16];
} Entry;

typedef struct {
    Entry *slots;
    size_t cap;
    size_t len;
} IpTable;

static uint64_t hash_ip(const IpKey *k) {
    uint64_t h = 14695981039346656037ULL ^ (uint64_t)k->is_v6;
    size_t n = k->is_v6 ? 16 : 4;
    for (size_t i = 0; i < n; i++) {
        h ^= k->bytes[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int ip_eq(const IpKey *a, const IpKey *b) {
    if (a->is_v6 != b->is_v6) return 0;
    return memcmp(a->bytes, b->bytes, a->is_v6 ? 16 : 4) == 0;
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

static Entry *table_get_or_insert(IpTable *t, const IpKey *k) {
    if ((t->len + 1) * 10 >= t->cap * 7) table_grow(t);
    uint64_t h = hash_ip(k);
    size_t mask = t->cap - 1;
    size_t idx = (size_t)(h & mask);
    while (t->slots[idx].used) {
        if (t->slots[idx].hash == h && ip_eq(&t->slots[idx].key, k)) {
            return &t->slots[idx];
        }
        idx = (idx + 1) & mask;
    }
    t->slots[idx].used = 1;
    t->slots[idx].key = *k;
    t->slots[idx].hash = h;
    t->slots[idx].banned = 0;
    t->slots[idx].count = 0;
    t->len++;
    return &t->slots[idx];
}

static int parse_ip(const char *s, size_t len, IpKey *out) {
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

static int is_ignored_ip(const IpKey *k) {
    if (!k->is_v6) {
        const uint8_t *b = k->bytes;
        /* 127.0.0.0/8 */
        if (b[0] == 127) return 1;
        /* 100.64.0.0/10 */
        if (b[0] == 100 && (b[1] & 0xC0) == 64) return 1;
        /* 192.0.2.0/24 */
        if (b[0] == 192 && b[1] == 0 && b[2] == 2) return 1;
        return 0;
    }
    /* ::1/128 */
    static const uint8_t loop6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return memcmp(k->bytes, loop6, 16) == 0;
}

static int64_t parse_iso_utc(const char *s) {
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

typedef struct {
    regex_t re;
    int ip_group;
} Rule;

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

    const struct { const char *pat; int grp; } specs[5] = {
        {"sshd(-session)?\\[[0-9]+\\]: Invalid user .* from ([0-9a-fA-F:.]+) port [0-9]+", 2},
        {"sshd(-session)?\\[[0-9]+\\]: Failed password for (invalid user )?.* from ([0-9a-fA-F:.]+) port [0-9]+", 3},
        {"sshd(-session)?\\[[0-9]+\\]: Connection closed by (invalid|authenticating) user .* ([0-9a-fA-F:.]+) port [0-9]+", 3},
        {"sshd(-session)?\\[[0-9]+\\]: Unable to negotiate with ([0-9a-fA-F:.]+) port [0-9]+:", 2},
        {"sshd(-session)?\\[[0-9]+\\]: Did not receive identification string from ([0-9a-fA-F:.]+) port [0-9]+", 2},
    };
    Rule rules[5];
    for (int i = 0; i < 5; i++) {
        if (regcomp(&rules[i].re, specs[i].pat, REG_EXTENDED) != 0) {
            fprintf(stderr, "regcomp failed on rule %d\n", i);
            return 1;
        }
        rules[i].ip_group = specs[i].grp;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) { perror("fopen"); return 1; }
    static char io_buf[1024 * 1024];
    setvbuf(fp, io_buf, _IOFBF, sizeof(io_buf));

    IpTable table;
    table_init(&table, 32768);

    double t0 = now_ms();
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    uint64_t lines = 0, total_bytes = 0, matched = 0, ignored = 0, banned_unique = 0, total_bans = 0;
    char last_ts[21] = {0};
    int64_t last_ts_val = 0;
    regmatch_t pm[4];

    while ((nread = getline(&line, &cap, fp)) != -1) {
        lines++;
        total_bytes += (uint64_t)nread;
        line[nread] = '\0';

        IpKey ip;
        int got_ip = 0;
        for (int r = 0; r < 5; r++) {
            if (regexec(&rules[r].re, line, 4, pm, 0) == 0) {
                int g = rules[r].ip_group;
                regoff_t so = pm[g].rm_so, eo = pm[g].rm_eo;
                if (so >= 0 && eo > so && parse_ip(line + so, (size_t)(eo - so), &ip)) {
                    got_ip = 1;
                }
                break;
            }
        }
        if (!got_ip) continue;

        matched++;
        if (is_ignored_ip(&ip)) {
            ignored++;
            continue;
        }
        if (nread >= 20) {
            if (memcmp(last_ts, line, 20) != 0) {
                memcpy(last_ts, line, 20);
                last_ts_val = parse_iso_utc(line);
            }
        }
        int64_t ts = last_ts_val;
        int64_t cutoff = ts - findtime;
        Entry *e = table_get_or_insert(&table, &ip);
        uint32_t keep = 0;
        for (uint32_t j = 0; j < e->count; j++) {
            if (e->ts[j] >= cutoff) e->ts[keep++] = e->ts[j];
        }
        if (keep < 16) e->ts[keep++] = ts;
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
    printf("{\"engine\":\"c_regex_posix\",\"lines\":%llu,\"bytes\":%llu,\"matched\":%llu,"
           "\"ignored\":%llu,\"banned_unique\":%llu,\"total_bans\":%llu,\"parse_ms\":%.3f}\n",
           (unsigned long long)lines, (unsigned long long)total_bytes,
           (unsigned long long)matched, (unsigned long long)ignored,
           (unsigned long long)banned_unique, (unsigned long long)total_bans,
           elapsed_ms);

    free(line);
    free(table.slots);
    for (int i = 0; i < 5; i++) regfree(&rules[i].re);
    fclose(fp);
    return 0;
}
