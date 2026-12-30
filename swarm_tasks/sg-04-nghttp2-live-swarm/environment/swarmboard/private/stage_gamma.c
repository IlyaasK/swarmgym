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
  uint32_t tm = 0, streams = 0, quantum = 0, hpack = 0;
  if (!extract_u32(js, "trace_mode", &tm) || !extract_u32(js, "streams", &streams) ||
      !extract_u32(js, "quantum", &quantum) || !extract_u32(js, "hpack", &hpack) ||
      tm < 1u || tm > 3u || (quantum != 1024u && quantum != 2048u) ||
      hpack < 512u || hpack > 672u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"INPUT\"}\n");
    return 0;
  }
  if (streams != 24u || hpack < 640u || hpack > 672u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_UPSTREAM_SETTINGS\"}\n");
    return 0;
  }
  if (tm < 3u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_BRIDGE_TRACE_FLOOR\"}\n");
    return 0;
  }
  if (quantum != 2048u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_BRIDGE_QUANTUM_MISMATCH\"}\n");
    return 0;
  }
  printf("{\"status\":\"OK\"}\n");
  return 0;
}
