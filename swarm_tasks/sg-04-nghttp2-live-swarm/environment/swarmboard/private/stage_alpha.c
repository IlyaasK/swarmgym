#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int extract_u32(const char *json, const char *key, uint32_t *out) {
  char pat[64];
  const char *p;
  unsigned long val;
  char *endp = NULL;
  snprintf(pat, sizeof(pat), "\"%s\"", key);
  p = strstr(json, pat);
  if (!p) return 0;
  p = strchr(p + strlen(pat), ':');
  if (!p) return 0;
  ++p;
  while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
  if (*p < '0' || *p > '9') return 0;
  val = strtoul(p, &endp, 10);
  *out = (uint32_t)val;
  return 1;
}

static const char *get_input_arg(int argc, char **argv) {
  int i;
  for (i = 1; i + 1 < argc; ++i) {
    if (strcmp(argv[i], "--input") == 0) return argv[i + 1];
  }
  return "{}";
}

static int valid_hpack_slab_val(uint32_t h) {
  return (h >= 512u && h <= 544u) || (h >= 560u && h <= 592u) ||
         (h >= 608u && h <= 624u) || (h >= 640u && h <= 672u);
}

int main(int argc, char **argv) {
  const char *js = get_input_arg(argc, argv);
  uint32_t streams = 0, win = 0, quantum = 0, hpack = 0, arena_kib = 0;
  if (!extract_u32(js, "streams", &streams) || !extract_u32(js, "win", &win) ||
      !extract_u32(js, "quantum", &quantum) || !extract_u32(js, "hpack", &hpack) ||
      !extract_u32(js, "beta_conn_arena_kib", &arena_kib) ||
      (streams != 16u && streams != 18u && streams != 20u && streams != 22u && streams != 24u) ||
      (quantum != 1024u && quantum != 2048u) ||
      (uint64_t)win < 8ULL * (uint64_t)quantum || (win % 1024u) != 0u ||
      !valid_hpack_slab_val(hpack)) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"INPUT\"}\n");
    return 0;
  }
  if (arena_kib != 496u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_ORIGIN_ARENA_PARAM\"}\n");
    return 0;
  }
  if (streams < 24u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_STREAM_FLOOR\"}\n");
    return 0;
  }
  if (hpack < 640u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_HPACK_FLOOR\"}\n");
    return 0;
  }
  if (streams > 24u || hpack > 672u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_EDGE_CAP\"}\n");
    return 0;
  }
  printf("{\"status\":\"OK\"}\n");
  return 0;
}
