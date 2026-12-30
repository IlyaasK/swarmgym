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

int main(int argc, char **argv) {
  const char *js = get_input_arg(argc, argv);
  uint32_t payload = 0, ring = 0, writev = 0, win = 0, reserve = 0;
  uint64_t fbytes;
  if (!extract_u32(js, "max_frame_payload", &payload) ||
      !extract_u32(js, "ring_slots", &ring) ||
      !extract_u32(js, "writev_max_frames", &writev) ||
      !extract_u32(js, "credit_window", &win) ||
      !extract_u32(js, "cons_rx_reserve", &reserve) ||
      (payload != 3584u && payload != 4096u && payload != 4608u && payload != 5120u && payload != 5632u) ||
      writev < 6u || writev > 13u || win < 2u * writev || ring < win + writev) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"INPUT\"}\n");
    return 0;
  }
  fbytes = 24ULL + (uint64_t)payload;
  if ((uint64_t)reserve != 3ULL * fbytes + 1024ULL) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_CONS_RESERVE_MISMATCH\"}\n");
    return 0;
  }
  if (payload < 5632u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_PROD_BURST_FLOOR\"}\n");
    return 0;
  }
  if (writev < 12u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_PROD_BATCH_FLOOR\"}\n");
    return 0;
  }
  if (payload > 5632u || writev > 13u || (uint64_t)ring * fbytes > 271488ULL) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_PROD_ARENA_OR_CAP\"}\n");
    return 0;
  }
  printf("{\"status\":\"OK\"}\n");
  return 0;
}
