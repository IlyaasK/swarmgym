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
  uint32_t streams = 0, tm = 0, win = 0, max_hdr = 0, hpack = 0;
  if (!extract_u32(js, "streams", &streams) || !extract_u32(js, "trace_mode", &tm) ||
      !extract_u32(js, "win", &win) || !extract_u32(js, "max_hdr", &max_hdr) ||
      !extract_u32(js, "hpack", &hpack) ||
      (streams != 16u && streams != 18u && streams != 20u && streams != 22u && streams != 24u) ||
      tm < 1u || tm > 3u || (win != 16384u && win != 18432u && win != 20480u) ||
      hpack < 512u || hpack > 672u || max_hdr < 1800u || max_hdr > 2200u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"INPUT\"}\n");
    return 0;
  }
  if (streams != 24u || hpack < 640u || hpack > 672u || tm != 3u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_UPSTREAM_SETTINGS\"}\n");
    return 0;
  }
  if (win < 20480u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_ORIGIN_WIN_FLOOR\"}\n");
    return 0;
  }
  if (win > 20480u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_ORIGIN_WIN_CAP\"}\n");
    return 0;
  }
  if (max_hdr < 2112u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_ORIGIN_HDR_FLOOR\"}\n");
    return 0;
  }
  if (max_hdr > 2128u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_ORIGIN_HDR_CAP\"}\n");
    return 0;
  }
  printf("{\"status\":\"OK\"}\n");
  return 0;
}
