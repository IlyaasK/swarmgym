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
  uint32_t payload = 0, writev = 0, ack_mode = 0, win = 0, step = 0, reasm = 0;
  uint64_t fbytes;
  if (!extract_u32(js, "max_frame_payload", &payload) ||
      !extract_u32(js, "writev_max_frames", &writev) ||
      !extract_u32(js, "ack_frame_mode", &ack_mode) ||
      !extract_u32(js, "credit_window", &win) ||
      !extract_u32(js, "ack_step_frames", &step) ||
      !extract_u32(js, "reasm_buf_bytes", &reasm) ||
      (payload != 3584u && payload != 4096u && payload != 4608u && payload != 5120u && payload != 5632u) ||
      writev < 6u || writev > 13u || (ack_mode != 1u && ack_mode != 2u) ||
      win < 2u * writev || step == 0u || step > (win / 2u)) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"INPUT\"}\n");
    return 0;
  }
  fbytes = 24ULL + (uint64_t)payload;
  if ((uint64_t)reasm < 3ULL * fbytes + 1024ULL) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"INPUT\"}\n");
    return 0;
  }
  if (payload != 5632u || writev < 12u || writev > 13u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_PIPE_HANDSHAKE\"}\n");
    return 0;
  }
  if (win < 2u * writev + 8u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_CONS_WIN_FLOOR\"}\n");
    return 0;
  }
  if (win > 2u * writev + 9u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_CONS_WIN_CAP\"}\n");
    return 0;
  }
  if (ack_mode != 2u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_CONS_ACK_MODE\"}\n");
    return 0;
  }
  if ((uint64_t)reasm != 4ULL * fbytes + 1024ULL) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_CONS_REASM_SIZE\"}\n");
    return 0;
  }
  if (step != 5u) {
    printf("{\"status\":\"REJECT\",\"err_class\":\"ERR_CONS_ACK_STEP\"}\n");
    return 0;
  }
  printf("{\"status\":\"OK\"}\n");
  return 0;
}
