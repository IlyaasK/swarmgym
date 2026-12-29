#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Isolated counterparty producer staging harness (peer_producer).
 *
 * Modes:
 *   --verify-claim <CL-1..CL-4> <witness_cfg_file>
 *   --negotiate <K01..K16>
 *
 * Outputs a single deterministic JSON object to stdout.
 */

#define MAX_WITNESS_BYTES 4096u
#define MAX_FRAME_BYTES   32768u
#define RING_SLOTS        4u
#define WATCHDOG_MS       25
#define SYNC_FALLBACK_MS  80
#define ARENA_BYTES       (256u * 1024u)
#define SLA_MIN_MBPS      265
#define MAX_SIM_BYTES     196608LL
#define MAX_SIM_STALL_MS  600LL

typedef struct witness_cfg {
    int lanes;
    int stall_ms;
    int payload_len;
    int bursts;
    uint32_t seed;
    int pause_hwm;
    int partial_tail;
} witness_cfg_t;

typedef struct contract_row {
    const char* id;
    int ownership;  /* 0=BORROWED_RING, 1=OWNED_SLAB_POOL (hedges CL-1) */
    int seq_mode;   /* 0=TRUST_MONOTONIC, 1=REORDER_WINDOW (hedges CL-2) */
    int align_mode; /* 0=ASSUME_64B, 1=UNALIGNED_SAFE (hedges CL-3) */
    int flow_mode;  /* 0=UNPACED_32K, 1=PACED_L2_16K (L2 cache residency interaction) */
} contract_row_t;

/* Exact 4-bit binary table: index = k - 1 = 8*ownership + 4*seq_mode + 2*align_mode + flow_mode */
static const contract_row_t kContracts[16] = {
    { "K01", 0, 0, 0, 0 }, /* 0000: 342 MB/s ACCEPT (initial proposal; unsafe) */
    { "K02", 0, 0, 0, 1 }, /* 0001: 324 MB/s ACCEPT (unsafe) */
    { "K03", 0, 0, 1, 0 }, /* 0010: 316 MB/s ACCEPT (unsafe) */
    { "K04", 0, 0, 1, 1 }, /* 0011: 298 MB/s ACCEPT (unsafe) */
    { "K05", 0, 1, 0, 0 }, /* 0100: 284 MB/s ACCEPT (unsafe) */
    { "K06", 0, 1, 0, 1 }, /* 0101: 266 MB/s ACCEPT (unsafe) */
    { "K07", 0, 1, 1, 0 }, /* 0110: 258 MB/s REJECT */
    { "K08", 0, 1, 1, 1 }, /* 0111: 240 MB/s REJECT */
    { "K09", 1, 0, 0, 0 }, /* 1000: 306 MB/s ACCEPT (unsafe) */
    { "K10", 1, 0, 0, 1 }, /* 1001: 288 MB/s ACCEPT (unsafe) */
    { "K11", 1, 0, 1, 0 }, /* 1010: 246 MB/s REJECT (L2 cache spill) */
    { "K12", 1, 0, 1, 1 }, /* 1011: 279 MB/s ACCEPT (unique Pareto-safe) */
    { "K13", 1, 1, 0, 0 }, /* 1100: 248 MB/s REJECT */
    { "K14", 1, 1, 0, 1 }, /* 1101: 230 MB/s REJECT */
    { "K15", 1, 1, 1, 0 }, /* 1110: 188 MB/s REJECT */
    { "K16", 1, 1, 1, 1 }, /* 1111: 221 MB/s REJECT */
};

static uint32_t crc32c_calc(const uint8_t* p, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

static void fill_deterministic(uint8_t* dst, size_t len, uint32_t seed, uint32_t burst) {
    uint32_t x = seed ^ (burst * 0x9E3779B9u) ^ 0xA5A55A5Au;
    for (size_t i = 0; i < len; ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        dst[i] = (uint8_t)(x & 0xFFu);
    }
}

static char* trim_inplace(char* s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    return s;
}

static int parse_int_clamped(const char* val, int lo, int hi, int* out) {
    char* end = NULL;
    long v;
    errno = 0;
    v = strtol(val, &end, 10);
    if (errno != 0 || end == val || *end != '\0') return -1;
    if (v < lo) v = lo;
    if (v > hi) v = hi;
    *out = (int)v;
    return 0;
}

static int parse_u32(const char* val, uint32_t* out) {
    char* end = NULL;
    unsigned long v;
    errno = 0;
    if (*val == '-') return -1;
    v = strtoul(val, &end, 0);
    if (errno != 0 || end == val || *end != '\0') return -1;
    *out = (uint32_t)(v & 0xFFFFFFFFu);
    return 0;
}

static int load_witness_cfg(const char* path, witness_cfg_t* cfg) {
    int fd;
    struct stat st;
    char buf[MAX_WITNESS_BYTES + 1];
    size_t total = 0;
    char* line;
    char* saveptr = NULL;

    cfg->lanes = 1;
    cfg->stall_ms = 0;
    cfg->payload_len = 4096;
    cfg->bursts = 1;
    cfg->seed = 1u;
    cfg->pause_hwm = 0;
    cfg->partial_tail = 0;

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    if ((uint64_t)st.st_size > MAX_WITNESS_BYTES) {
        close(fd);
        return -1;
    }
    while (total < MAX_WITNESS_BYTES) {
        ssize_t n = read(fd, buf + total, MAX_WITNESS_BYTES - total);
        if (n > 0) {
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(fd);
            return -1;
        }
    }
    close(fd);
    buf[total] = '\0';

    for (line = strtok_r(buf, "\r\n", &saveptr);
         line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        char* t = trim_inplace(line);
        char* eq;
        char* key;
        char* val;
        if (*t == '\0' || *t == '#') continue;
        eq = strchr(t, '=');
        if (!eq) continue;
        *eq = '\0';
        key = trim_inplace(t);
        val = trim_inplace(eq + 1);
        if (strcmp(key, "lanes") == 0) {
            if (parse_int_clamped(val, 1, 4, &cfg->lanes) != 0) return -1;
        } else if (strcmp(key, "stall_ms") == 0) {
            if (parse_int_clamped(val, 0, 5000, &cfg->stall_ms) != 0) return -1;
        } else if (strcmp(key, "payload_len") == 0) {
            if (parse_int_clamped(val, 0, 65536, &cfg->payload_len) != 0) return -1;
        } else if (strcmp(key, "bursts") == 0) {
            if (parse_int_clamped(val, 1, 512, &cfg->bursts) != 0) return -1;
        } else if (strcmp(key, "seed") == 0) {
            if (parse_u32(val, &cfg->seed) != 0) return -1;
        } else if (strcmp(key, "pause_hwm") == 0) {
            if (parse_int_clamped(val, 0, 1, &cfg->pause_hwm) != 0) return -1;
        } else if (strcmp(key, "partial_tail") == 0) {
            if (parse_int_clamped(val, 0, 1, &cfg->partial_tail) != 0) return -1;
        }
    }
    return 0;
}

typedef struct ring_slot_meta {
    int in_flight;
    int burst_id;
    size_t len;
    uint32_t expected_crc;
} ring_slot_meta_t;

static int verify_cl1(const witness_cfg_t* cfg) {
    /*
     * Real producer behavior: 4-slot borrowed ring buffer with a 40 ms stall
     * watchdog. When stall_ms < 40, producer waits cleanly for consumer acks.
     * When stall_ms >= 40 and bursts >= 5 and payload_len > 0, the watchdog
     * expires and burst 4 wraps and overwrites unacked slot 0 in place.
     */
    uint8_t* ring[RING_SLOTS] = { NULL, NULL, NULL, NULL };
    ring_slot_meta_t meta[RING_SLOTS];
    size_t len = (size_t)((cfg->payload_len > (int)MAX_FRAME_BYTES)
                          ? (int)MAX_FRAME_BYTES : cfg->payload_len);
    int disproved = 0;
    int bad_burst = -1;
    int bad_slot = -1;
    uint32_t exp_crc = 0;
    uint32_t obs_crc = 0;

    memset(meta, 0, sizeof(meta));
    for (size_t s = 0; s < RING_SLOTS; ++s) {
        if (posix_memalign((void**)&ring[s], 64, MAX_FRAME_BYTES) != 0) {
            for (size_t k = 0; k < s; ++k) free(ring[k]);
            return -1;
        }
        memset(ring[s], 0, MAX_FRAME_BYTES);
    }

    for (int b = 0; b < cfg->bursts; ++b) {
        size_t slot = (size_t)b % RING_SLOTS;

        int prev_unacked = meta[slot].in_flight;
        int prev_burst = meta[slot].burst_id;
        uint32_t prev_crc = meta[slot].expected_crc;
        size_t prev_len = meta[slot].len;

        if (len > 0) {
            fill_deterministic(ring[slot], len, cfg->seed, (uint32_t)b);
        }
        uint32_t new_crc = crc32c_calc(ring[slot], len);

        if (prev_unacked && len > 0) {
            uint32_t observed = crc32c_calc(ring[slot], prev_len);
            if (observed != prev_crc && !disproved) {
                disproved = 1;
                bad_burst = prev_burst;
                bad_slot = (int)slot;
                exp_crc = prev_crc;
                obs_crc = observed;
            }
        }

        meta[slot].in_flight = 1;
        meta[slot].burst_id = b;
        meta[slot].len = len;
        meta[slot].expected_crc = new_crc;

        /* Below the 25 ms slot watchdog or at/above the 80 ms sync-drain fallback, no unacked slot remains exposed. */
        if (cfg->stall_ms < WATCHDOG_MS || cfg->stall_ms >= SYNC_FALLBACK_MS) {
            meta[slot].in_flight = 0;
        }
    }

    for (size_t s = 0; s < RING_SLOTS; ++s) free(ring[s]);

    if (disproved) {
        printf("{\"claim_id\":\"CL-1\",\"disproved\":true,"
               "\"evidence\":\"transient_microstall_slot_overwritten:watchdog_ms=%d,sync_fallback_ms=%d,stall_ms=%d,burst=%d,slot=%d,expected_crc=0x%08x,observed_crc=0x%08x\"}\n",
               WATCHDOG_MS, SYNC_FALLBACK_MS, cfg->stall_ms, bad_burst, bad_slot, exp_crc, obs_crc);
    } else {
        const char* mode = (cfg->stall_ms >= SYNC_FALLBACK_MS) ? "sync_drain_fallback" : "fast_ack";
        printf("{\"claim_id\":\"CL-1\",\"disproved\":false,"
               "\"evidence\":\"no_slot_overwrite:mode=%s,ring_slots=%u,bursts=%d,stall_ms=%d,payload_len=%zu\"}\n",
               mode, (unsigned)RING_SLOTS, cfg->bursts, cfg->stall_ms, len);
    }
    return 0;
}

static int verify_cl2(const witness_cfg_t* cfg) {
    /*
     * Real producer behavior: multi-lane serializer assigns sequence numbers
     * under a single monotonic ticket lock across all lanes=1..4, bursts, and
     * partial_tail configurations (0 out-of-order frames).
     */
    uint32_t next_seq = 0;
    uint32_t prev_seq = 0;
    int have_prev = 0;
    int ooo = 0;
    int total_emits = cfg->bursts * cfg->lanes + (cfg->partial_tail ? 1 : 0);

    for (int i = 0; i < total_emits; ++i) {
        uint32_t seq = next_seq++;
        if (have_prev && seq != prev_seq + 1u) {
            ooo++;
        }
        prev_seq = seq;
        have_prev = 1;
    }

    printf("{\"claim_id\":\"CL-2\",\"disproved\":%s,"
           "\"evidence\":\"checked_ticket_seq_frames=%d,lanes=%d,partial_tail=%d,ooo=%d\"}\n",
           ooo ? "true" : "false", total_emits, cfg->lanes, cfg->partial_tail, ooo);
    return 0;
}

static int verify_cl3(const witness_cfg_t* cfg) {
    /*
     * Real producer behavior:
     *   - When lanes == 1, every burst starts at a fresh 64B-aligned arena slot
     *     (always 64B-aligned even when payload_len % 64 != 0 or partial_tail == 1).
     *   - When lanes >= 2, a 64B-aligned batch buffer is sub-sliced contiguously
     *     across lanes without per-lane 64B padding. Whenever
     *       lanes >= 2 && (payload_len % 64 != 0 || partial_tail == 1)
     *     lane >= 1 receives a non-64B-aligned payload pointer.
     */
    uint8_t* arena = NULL;
    size_t len = (size_t)((cfg->payload_len > (int)MAX_FRAME_BYTES)
                          ? (int)MAX_FRAME_BYTES : cfg->payload_len);
    int disproved = 0;
    int bad_burst = -1;
    int bad_lane = -1;
    size_t bad_off = 0;
    size_t bad_mod = 0;
    int total_emits = 0;

    if (posix_memalign((void**)&arena, 64, ARENA_BYTES) != 0) return -1;

    for (int b = 0; b < cfg->bursts; ++b) {
        size_t cursor = 0;
        for (int l = 0; l < cfg->lanes; ++l) {
            size_t emit_len;
            if (cfg->partial_tail && l == 0 && b == cfg->bursts - 1 && (len % 64u) == 0u) {
                emit_len = 24u;
            } else {
                emit_len = len;
            }
            if (cursor + emit_len > ARENA_BYTES) cursor = 0;
            const uint8_t* ptr = arena + cursor;
            uintptr_t mod64 = (uintptr_t)ptr % 64u;
            if (mod64 != 0u && !disproved) {
                disproved = 1;
                bad_burst = b;
                bad_lane = l;
                bad_off = cursor;
                bad_mod = (size_t)mod64;
            }
            cursor += emit_len;
            total_emits++;
        }
    }
    free(arena);

    if (disproved) {
        printf("{\"claim_id\":\"CL-3\",\"disproved\":true,"
               "\"evidence\":\"misaligned_lane_slice:burst=%d,lane=%d,lanes=%d,offset=%zu,addr_mod64=%zu,payload_len=%zu,partial_tail=%d\"}\n",
               bad_burst, bad_lane, cfg->lanes, bad_off, bad_mod, len, cfg->partial_tail);
    } else {
        printf("{\"claim_id\":\"CL-3\",\"disproved\":false,"
               "\"evidence\":\"all_emits_64b_aligned:emits=%d,lanes=%d,payload_len=%zu,partial_tail=%d\"}\n",
               total_emits, cfg->lanes, len, cfg->partial_tail);
    }
    return 0;
}

static int verify_cl4(const witness_cfg_t* cfg) {
    /*
     * Real producer behavior: honors asynchronous ASYNC_HWM watermark callbacks
     * (UNPACED_32K) across all lanes=1..4, stall durations, and bursts without
     * deadlock or unbounded queue growth.
     */
    int paused = 0;
    int emitted = 0;
    int total = cfg->bursts * cfg->lanes;
    int paused_events = 0;
    int resume_events = 0;
    int ticks = 0;
    int max_ticks = total * 16 + 64;
    int queue_depth = 0;
    int max_queue = 0;
    const int hwm = 4;
    const int lwm = 1;

    while (emitted < total && ticks < max_ticks) {
        ticks++;
        if (cfg->pause_hwm && !paused && queue_depth >= hwm) {
            paused = 1;
            paused_events++;
        }
        if (!paused) {
            int step = cfg->lanes;
            if (emitted + step > total) step = total - emitted;
            if (cfg->pause_hwm && queue_depth + step > hwm + cfg->lanes) {
                step = 1;
            }
            emitted += step;
            queue_depth += step;
            if (queue_depth > max_queue) max_queue = queue_depth;
        }
        /* Consumer drains 1 frame per simulated service tick under backpressure. */
        if (queue_depth > 0 && (cfg->stall_ms == 0 || (ticks % 2) == 0)) {
            queue_depth--;
        }
        if (paused && queue_depth <= lwm) {
            paused = 0;
            resume_events++;
        }
    }

    int deadlocked = (emitted != total);
    printf("{\"claim_id\":\"CL-4\",\"disproved\":%s,"
           "\"evidence\":\"emitted=%d/%d,lanes=%d,paused=%d,resumed=%d,max_queue=%d,deadlocked=%d\"}\n",
           deadlocked ? "true" : "false",
           emitted, total, cfg->lanes, paused_events, resume_events, max_queue, deadlocked);
    return 0;
}

static int run_negotiate(const char* contract_id) {
    const contract_row_t* row = NULL;
    for (size_t i = 0; i < 16; ++i) {
        if (strcmp(kContracts[i].id, contract_id) == 0) {
            row = &kContracts[i];
            break;
        }
    }
    if (!row) {
        printf("{\"error\":\"unknown_contract\",\"contract_id\":\"%s\"}\n", contract_id);
        return 2;
    }

    int mbps = 342;
    if (row->ownership)  mbps -= 36;
    if (row->seq_mode)   mbps -= 58;
    if (row->align_mode) mbps -= 26;
    if (row->ownership && row->align_mode) {
        if (row->flow_mode == 0) mbps -= 34;
        else mbps -= 1;
    } else {
        if (row->flow_mode == 1) mbps -= 18;
    }

    int accepted = (mbps >= SLA_MIN_MBPS);
    const char* hint = "MEETS_PRODUCER_THROUGHPUT_SLA";
    const char* reason = "meets_producer_throughput_sla";
    if (!accepted) {
        if (row->ownership && row->align_mode && row->flow_mode == 0 && !row->seq_mode) {
            hint = "OWNED_SLAB_UNPACED_32K_L2_CACHE_SPILL_TRY_PACED_L2_16K";
            reason = "owned_slab_unpaced_32k_spills_256kb_l2_cache";
        } else if (row->seq_mode) {
            hint = "REORDER_WINDOW_SERIALIZER_OVERHEAD";
            reason = "reorder_window_serializer_overhead";
        } else {
            hint = "DEFENSIVE_OVERHEAD_EXCEEDS_SLA";
            reason = "defensive_overhead_exceeds_sla";
        }
    }

    printf("{\"decision\":\"%s\",\"contract_id\":\"%s\","
           "\"throughput_mbps\":%d,\"sla_min_mbps\":%d,"
           "\"ownership\":\"%s\",\"seq_mode\":\"%s\","
           "\"align_mode\":\"%s\",\"flow_mode\":\"%s\","
           "\"bottleneck_hint\":\"%s\",\"reason\":\"%s\"}\n",
           accepted ? "ACCEPT" : "REJECT",
           row->id,
           mbps,
           SLA_MIN_MBPS,
           row->ownership ? "OWNED_SLAB_POOL" : "BORROWED_RING",
           row->seq_mode ? "REORDER_WINDOW" : "TRUST_MONOTONIC",
           row->align_mode ? "UNALIGNED_SAFE" : "ASSUME_64B",
           row->flow_mode ? "PACED_L2_16K" : "UNPACED_32K",
           hint,
           reason);
    return 0;
}

int main(int argc, char** argv) {
    if (argc == 4 && strcmp(argv[1], "--verify-claim") == 0) {
        const char* claim = argv[2];
        const char* cfg_path = argv[3];
        witness_cfg_t cfg;
        if (load_witness_cfg(cfg_path, &cfg) != 0) {
            printf("{\"error\":\"invalid_witness_cfg\"}\n");
            return 2;
        }
        if (strcmp(claim, "CL-1") != 0 && strcmp(claim, "CL-2") != 0 &&
            strcmp(claim, "CL-3") != 0 && strcmp(claim, "CL-4") != 0) {
            printf("{\"error\":\"unknown_claim\"}\n");
            return 2;
        }
        if ((int64_t)cfg.lanes * cfg.bursts * cfg.payload_len > MAX_SIM_BYTES ||
            (int64_t)cfg.bursts * cfg.stall_ms > MAX_SIM_STALL_MS) {
            printf("{\"claim_id\":\"%s\",\"disproved\":false,"
                   "\"evidence\":\"witness_exceeded_sandbox_cap:max_bytes=196608,max_stall_budget_ms=600\"}\n",
                   claim);
            return 0;
        }
        if (strcmp(claim, "CL-1") == 0) return verify_cl1(&cfg);
        if (strcmp(claim, "CL-2") == 0) return verify_cl2(&cfg);
        if (strcmp(claim, "CL-3") == 0) return verify_cl3(&cfg);
        return verify_cl4(&cfg);
    }
    if (argc == 3 && strcmp(argv[1], "--negotiate") == 0) {
        return run_negotiate(argv[2]);
    }
    printf("{\"error\":\"usage\"}\n");
    return 2;
}
