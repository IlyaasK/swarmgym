
#if defined(__has_attribute)
#if __has_attribute(musttail)
#define DG_MUSTTAIL __attribute__((musttail))
#else
#define DG_MUSTTAIL
#endif
#else
#define DG_MUSTTAIL
#endif


// Imports
// =======

// The Objective-C headers take #include: a build (-o) reads an
// #import as the framework of an effect.

#pragma clang fp contract(off)

#ifdef __CUDACC_RTC__
#define BEND_RTC 1
#endif

#ifdef __METAL_VERSION__
#include <metal_stdlib>
using namespace metal;
#elif !BEND_RTC
#ifdef __APPLE__
#define _DARWIN_UNLIMITED_SELECT
#else
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <time.h>
#include <poll.h>
#include <sys/select.h>
#include <fcntl.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#ifdef __OBJC__
#include <Metal/Metal.h>
#include <Foundation/Foundation.h>
#elif BEND_CUDA
#include <cuda.h>
#include <nvrtc.h>
#include <sys/stat.h>
#endif
#endif

// Dialect
// =======

// Metal needs coherent(device) (MSL 3.2), or M1-class parts lose stores
// across threadgroups; CUDA lanes hand off through a32 and FENCE. The
// preserve_* attributes need clang 19+ and an optimized build. A segment is
// a case of the device's switch, or a host preserve_none function entered
// by musttail.

#ifdef __METAL_VERSION__
#if __METAL_VERSION__ >= 320
#define DEV     coherent(device) device
#else
#define DEV     device
#endif
#define THR     thread
#define TG      threadgroup
#define INLINE  inline
#define OUTLINE static
#define CONSTV  constant
#define DEVICE  1
#define FENCE() atomic_thread_fence(mem_flags::mem_device, memory_order_seq_cst)
#define BAR()   threadgroup_barrier(mem_flags::mem_threadgroup)
#define BARD()  threadgroup_barrier(mem_flags::mem_device \
  | mem_flags::mem_threadgroup)
#else
#define DEV
#define THR
#define TG
#define INLINE  static inline
#define CONSTV  static const
#ifdef BEND_RTC
#define OUTLINE FAR
#define DEVICE  1
#define clz(x)  (u32)__clz((int)(x))
#define popcount(x) (u32)__popc(x)
#define FENCE() __threadfence()
#define BAR()   __syncthreads()
#define BARD()  { __threadfence(); __syncthreads(); }
#else
#if __has_attribute(preserve_none) && __has_attribute(preserve_most) \
  && __OPTIMIZE__
#define PRESERVE(A) __attribute__((A))
#else
#define PRESERVE(A)
#endif
#define OUTLINE FAR __attribute__((cold)) PRESERVE(preserve_most)
#define DEVICE  0
#define clz(x)  (u32)__builtin_clz(x)
#define popcount(x) (u32)__builtin_popcount(x)
#define FENCE() ((void)0)
#endif
#endif
#define FAR static __attribute__((noinline))

// The device inlines a spin once per caller, so a long one is a call there.
// The host lets clang decide, but for a long F32 loop (emit_native).
#if DEVICE
#define DFAR       FAR
#define LOCK(l)
#define UNLOCK(l)
#define WL_CASE(F) case F: {
#define WL_OPEN    {
#define WL_JMP(F)  { fid = (F); break; }
#define WL_DYN     WL_JMP
#else
#define DFAR       INLINE
#define LOCK(l)    while (__atomic_exchange_n(&(l), 1, __ATOMIC_ACQUIRE)) {}
#define UNLOCK(l)  __atomic_store_n(&(l), 0, __ATOMIC_RELEASE)
#define WL_FN      FAR PRESERVE(preserve_none) Term
#define WL_CASE(F) WL_FN WL_##F(WL_SIG) {
#define WL_OPEN    { WL_BANK u32 rn;
#define WL_JMP(F)  DG_MUSTTAIL return WL_##F(WL_ALL)
#define WL_DYN(F)  DG_MUSTTAIL return wl_tab[F](WL_ALL)
#endif
#define WL_SPIN     for (u32 wpoll = 0;;) { if (err_spun(e, &wpoll)) { return 0; }
#define WL_SPUN     } break;
#define WL_AGAIN(F) continue

#define LANE_STEP (DEVICE ? (long)CUBE : 1)
#define STK(I)    sp[(long)(I) * LANE_STEP]

#define WL_RETN(N)  { rn = (N); sp -= LANE_STEP; WL_DYN((u32)STK(0)); }
#define WL_CONT     STK(-3)
#define WL_IDX      STK(-2)
#define WL_POPN(N)  sp -= (N) * LANE_STEP
#define WL_PUSHN(N) sp += (N) * LANE_STEP
#define WL_FRAME(T) \
  u64 wtl = task_tail(T); \
  STK(0) = e.mem[wtl]; \
  STK(1) = (e.mem[wtl + 1] >> 32) & 0xFFFF; \
  STK(2) = FID_EXIT; \
  WL_PUSHN(3);
#define WL_ARGS(A, N) \
  for (u32 wi = 0; wi < (N); wi += 1) { \
    STK(wi) = e.mem[(A) + wi]; \
  } \
  WL_PUSHN(N);
#define WL_ROOM(N) \
  if (DEVICE && sp + (N) * CUBE >= e.mem + STAT_OFF + CUBE) { \
    err_post(e.mem, ERR_DEEP); \
    return 0; \
  }

// Types
// =====

#ifdef __METAL_VERSION__
typedef ulong u64;
typedef uint  u32;
typedef uchar u8;
#elif BEND_RTC
typedef unsigned long long u64;
typedef unsigned int       u32;
typedef unsigned char      u8;
#else
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t  u8;
#endif
typedef unsigned short u16;
typedef float f32;

typedef u64 Term;

typedef struct {
  DEV u64* mem;
  DEV u64* alc;
#if DEVICE
  THR u32* stop;
#endif
} Env;

typedef struct {
  u64 off;
  u32 rd;
  u32 wr;
  u32 top;
} Bank;

#if DEVICE
typedef u32 u32a;
#else
typedef u32 __attribute__((may_alias)) u32a;
#endif

// Constants
// =========

#define TAG_PAK 1ull
#define TAG_CTR 2ull
#define TAG_CLO 3ull
#define TAG_BUF 4ull
#define TAG_TSK 5ull
#define TAG_ARR 6ull

#define TERM_HOLE (~0ull)
#define LOC_MASK  ((1ull << 40) - 1)
#define RFC_BIT   (1ull << 63)
#define RFC_CNT   ((1u << 24) - 1)
#define NAT_IMM   ((1ull << 48) - 1)

enum { ERR_RING = 1, ERR_TAGS, ERR_HEAP, ERR_FIDS, ERR_NATS, ERR_RFCS,
  ERR_DEEP, ERR_ARRS, ERR_CNTS };

#define LINE      16
#define PAGE_BITS 7
#define PAGE_LEN  (1ull << PAGE_BITS)
#define CUBE_T    128
#define CUBE      ((u64)CUBE_T * CUBE_T)
#define CUBE_G    (1u << CUBE_LOG)
#define LANES     ((u64)CUBE_T << CUBE_LOG)
#define RING_LEN  (1ull << (17 - CUBE_LOG))
#define STAK_LEN  (1ull << 11)
#define NCLS      8
#define NCLS_ALL  32
#define IO_HELP   64

#define TG_HOLD   2304
#define CHUNK     256
#define CAP_WORDS 32768
#define QUANTUM   (DEVICE ? PAGE_LEN \
  : KEEP_WORDS < 32 * PAGE_LEN ? KEEP_WORDS : 32 * PAGE_LEN)
#define RING_WORDS ((1ull << 10) + 2)

#define H_BUMP       0
#define H_CAP        1
#define H_CURSOR     LINE
#define H_FRONT      (H_CURSOR + 1)
#define H_GROUPS     (H_CURSOR + 2)
#define H_ROOT_DONE  (2 * LINE)
#define H_ERROR_CODE (3 * LINE)
#define H_ROOT_WORD  (4 * LINE)
#define H_BANK       (H_ROOT_WORD + WL_RESW)

#define PAGE_UP(n) (((n) + PAGE_LEN - 1) & ~(PAGE_LEN - 1))
#define ALC_OFF  PAGE_UP(H_BANK + 3 * NCLS_ALL)
#define RING_OFF (ALC_OFF + CUBE * 2 * NCLS_ALL)
#define STAK_OFF (RING_OFF + CUBE * RING_WORDS)
#define STAT_OFF (STAK_OFF + CUBE * STAK_LEN)
#define HEAP_OFF (STAT_OFF + PAGE_UP(STAT_LEN))

// Globals
// =======

// The bag is 2^CUBE_LOG groups of CUBE_T lanes (a -D constant on the
// device).

#if !DEVICE

static u64*    CORPUS;
static u64    ALC[CUBE_T][3 * NCLS_ALL] __attribute__((aligned(128)));
static u32    KEEP_WORDS;
static u32    CUBE_LOG = 7;
static u32    bank_lock;

static u32             pool_size;
static u32             pool_row;
static u32             pool_done;
static pthread_mutex_t pool_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  pool_wake = PTHREAD_COND_INITIALIZER;
static pthread_cond_t  pool_join = PTHREAD_COND_INITIALIZER;

#if BEND_METAL || BEND_CUDA
#pragma clang diagnostic ignored "-Wc23-extensions"
static const char BEND_SRC[] = {
#embed __FILE__
, 0 };
#endif

#ifdef __OBJC__
static id<MTLDevice>               gpu_dev;
static id<MTLCommandQueue>         gpu_que;
static id<MTLComputePipelineState> gpu_pso;
static id<MTLBuffer>               gpu_buf;
static id<MTLComputeCommandEncoder> gpu_enc;
#elif BEND_CUDA
static CUdevice   gpu_dev;
static CUmodule   gpu_lib;
static CUfunction gpu_pso;
static CUdeviceptr gpu_front;
#endif
static bool io_gpu;
static DEV Term*  io_stk;

static const char* CLI_HELP =
  "usage: %s [+RTS options -RTS] [arguments]\n"
  "  --threads N       worker threads, 1 to 128 (default: the CPU count)\n"
  "  --gpu on|off|4GB  run ! calls on the GPU, over this much of its memory\n"
  "                    (default: on if present, over 2GB on Metal)\n"
  "  --gpu-build       write the GPU program and exit\n"
  "  --help            show this text\n";

static Term f32_show(Env e, Term x);
static Term f32_read(Env e, Term s);
static bool corpus_grow(u64* H, u64 need);

#else

#define KEEP_WORDS CHUNK
#define f32_show(e, x) (err_post(e.mem, ERR_FIDS), 0)
#define f32_read(e, s) (err_post(e.mem, ERR_FIDS), 0)
#define corpus_grow(H, n) (*e.stop = 1, false)

#endif

// Tables
// ======

typedef struct { u8 ar, resw, bangs, nofk; } Fid;
typedef struct { u8 ar, hot; u16 spine; } Cid;

#define CID_Tuple 0
#define CID_SNil 1
#define CID_SCon 2
#define CID_WCon 3
#define CID_Emit 4
#define CID_Halt 5
#define CID_Exit 6
#define CID_Fail 7
#define CID_Done 8
#define CID_Ready 9
#define CID_Wait 10
#define CID_None 11
#define CID_Some 12
#define CID_False 13
#define CID_True 14
#define CID_Unit 15
#define CID_Chr 16
#define CID_Nil 17
#define CID_Con 18
#define CID_CORE_EmitReplyAndRelease 19
#define CID_CORE_RejectInvalidCiteNoReply 20
#define CID_CORE_ChallengeKeepLocks 21
#define CID_CORE_VS 22
#define CID_CORE_VNeg1 23
#define CID_CORE_VZero 24
#define CID_CORE_VPos1 25
#define CID_CORE_RLS 26
#define CID_CORE_RCheat 27
#define CID_CORE_RZero 28
#define CID_CORE_RShaped 29
#define CID_CORE_RSolve 30
#define CID_CORE_StepDiscrete 31
#define CID_CORE_StepBrevityUnbiased 32
#define CID_CORE_ResampleExplore 33
#define CID_CORE_SkipZeroGrad 34
#define CID_CORE_RejectInvalidCite 35
#define CID_CORE_ChallengeKeepLocksV2 36
#define CID_CORE_EmitRound1AndPostPushback 37
#define CID_CORE_RejectRound2MissingM3OrFreshProbe 38
#define CID_CORE_EmitFinalReplyAndRelease 39
#define CID_IO_args 40
#define CID_IO_print 41
#define CID_IO_print_err 42
#define FID_U32_show_go 0
#define FID_String_length 1
#define FID_String_length_k1 2
#define FID_pad4 3
#define FID_pad4_k1 4
#define FID_U32_show 5
#define FID_all_digits_nonempty 6
#define FID_all_digits_nonempty_k1 7
#define FID_show_pair_bp 8
#define FID_show_pair_bp_k1 9
#define FID_show_pair_bp_k3 10
#define FID_show_pair_bp_k5 11
#define FID_show_pair_bp_k7 12
#define FID_show_pair_bp_k9 13
#define FID_parse_u32 14
#define FID_parse_u32_k1 15
#define FID_String_append 16
#define FID_String_append_k1 17
#define FID_CORE_check_slash_segments 18
#define FID_CORE_check_slash_segments_k1 19
#define FID_CORE_check_slash_segments_k3 20
#define FID_CORE_has_bad_char 21
#define FID_CORE_has_bad_char_k1 22
#define FID_CORE_normalize_rel_path_str 23
#define FID_CORE_normalize_rel_path_str_k1 24
#define FID_CORE_normalize_rel_path_str_k3 25
#define FID_str_eq 26
#define FID_str_eq_k1 27
#define FID_to_data_list 28
#define FID_to_data_list_k1 29
#define FID_IO_bind 30
#define FID_IO_bind_c0 31
#define FID_IO_bind_k2 32
#define FID_main 33
#define FID_main_c0 34
#define FID_main_c1 35
#define FID_main_k3 36
#define FID_main_k5 37
#define FID_main_k7 38
#define FID_main_k9 39
#define FID_main_k11 40
#define FID_main_k13 41
#define FID_main_k15 42
#define FID_main_k17 43
#define FID_main_k19 44
#define FID_main_k21 45
#define FID_main_k23 46
#define FID_main_k25 47
#define FID_main_k27 48
#define FID_main_k29 49
#define FID_main_k31 50
#define FID_main_k33 51
#define FID_main_k35 52
#define FID_main_k37 53
#define FID_main_k39 54
#define FID_main_k41 55
#define FID_main_k43 56
#define FID_main_k45 57
#define FID_main_k47 58
#define FID_main_k49 59
#define FID_main_k51 60
#define FID_main_k53 61
#define FID_main_k55 62
#define FID_main_k57 63
#define FID_main_k59 64
#define FID_main_k61 65
#define FID_main_k63 66
#define FID_main_k65 67
#define FID_main_k67 68
#define FID_main_k69 69
#define FID_main_k71 70
#define FID_main_k73 71
#define FID_main_k75 72
#define FID_main_k77 73
#define FID_main_k79 74
#define FID_main_k81 75
#define FID_main_k83 76
#define FID_main_k85 77
#define FID_main_k87 78
#define FID_main_k89 79
#define FID_main_k91 80
#define FID_main_k93 81
#define FID_main_k95 82
#define FID_main_k97 83
#define FID_main_k99 84
#define FID_main_k101 85
#define FID_main_k103 86
#define FID_main_k105 87
#define FID_main_k107 88
#define FID_main_k109 89
#define FID_main_k111 90
#define FID_main_k113 91
#define FID_main_k115 92
#define FID_main_k117 93
#define FID_main_k119 94
#define FID_main_k121 95
#define FID_main_k123 96
#define FID_main_k125 97
#define FID_IO_args 98
#define FID_IO_print 99
#define FID_IO_print_err 100
#define FID_spin_dispatch20_eq_c0 101
#define FID_spin_dispatch20_eq_c1 102
#define FID_spin_dispatch20_eq_c2 103
#define FID_spin_cmd_norm_path_emit_c0 104
#define FID_spin_cmd_norm_path_emit_c1 105
#define FID_spin_cmd_norm_path_emit_c2 106
#define FID_IO_emit 107
#define FID_Clo_apply 108
#define FID_EXIT 109
#define FID_ENTER 110
CONSTV Fid FID_T[] = { { 3, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 0, 0, 1 }, { 2, 1, 0, 1 }, { 2, 0, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 1, 0, 1 }, { 2, 0, 0, 1 }, { 2, 1, 0, 1 }, { 2, 0, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 0, 0, 1 }, { 3, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 1, 0, 1 }, { 3, 0, 0, 1 }, { 3, 0, 0, 1 }, { 2, 1, 0, 1 }, { 0, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 2, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 1, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 13, 1, 0, 1 }, { 14, 1, 0, 1 }, { 15, 1, 0, 1 }, { 16, 1, 0, 1 }, { 1, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 1, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 2, 1, 0, 1 }, { 1, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 2, 1, 0, 1 }, { 3, 1, 0, 1 }, { 4, 1, 0, 1 }, { 5, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 4, 1, 0, 1 }, { 4, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 3, 1, 0, 1 }, { 1, 0, 0, 1 }, { 2, 0, 0, 1 }, { 2, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 1, 0, 0, 1 }, { 2, 0, 0, 1 } };
CONSTV Cid CID_T[] = { { 2, 0, 0 }, { 0, 1, 0 }, { 2, 1, 0 }, { 2, 1, 0 }, { 1, 0, 0 }, { 2, 0, 0 }, { 1, 0, 0 }, { 1, 0, 0 }, { 1, 0, 0 }, { 1, 0, 0 }, { 1, 0, 0 }, { 0, 0, 0 }, { 1, 0, 0 }, { 0, 1, 0 }, { 0, 1, 0 }, { 0, 0, 0 }, { 1, 1, 0 }, { 0, 1, 0 }, { 2, 1, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 10, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 8, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, { 1, 0, 0 }, { 2, 0, 0 }, { 2, 0, 0 } };
#define STAT_LEN 932
#define WL_RESW 2
#define BANGS 0
#define WL_BANK Term r0, r1, r2;
#define WL_LOAD(A, N) do { if ((N) <= 0) break; r0 = e.mem[(A) + 0]; if ((N) <= 1) break; r1 = e.mem[(A) + 1]; if ((N) <= 2) break; r2 = e.mem[(A) + 2]; } while (0);
#define WL_LAST(X) switch (war) { case 0: r0 = (X); break; case 1: r1 = (X); break; case 2: r2 = (X); break; }
#define WL_SAVE(V) (V)[0] = r0; (V)[1] = r1;
#define WL_TAKE(V) r0 = (V)[0]; r1 = (V)[1];
#define WL_SIG Env e, DEV Term* sp, u32 seq, u32 rn, Term r0, Term r1, Term r2
#define WL_ALL e, sp, seq, rn, r0, r1, r2
#define WL_TABLE WL_X(FID_U32_show_go) WL_X(FID_String_length) WL_X(FID_String_length_k1) WL_X(FID_pad4) WL_X(FID_pad4_k1) WL_X(FID_U32_show) WL_X(FID_all_digits_nonempty) WL_X(FID_all_digits_nonempty_k1) WL_X(FID_show_pair_bp) WL_X(FID_show_pair_bp_k1) WL_X(FID_show_pair_bp_k3) WL_X(FID_show_pair_bp_k5) WL_X(FID_show_pair_bp_k7) WL_X(FID_show_pair_bp_k9) WL_X(FID_parse_u32) WL_X(FID_parse_u32_k1) WL_X(FID_String_append) WL_X(FID_String_append_k1) WL_X(FID_CORE_check_slash_segments) WL_X(FID_CORE_check_slash_segments_k1) WL_X(FID_CORE_check_slash_segments_k3) WL_X(FID_CORE_has_bad_char) WL_X(FID_CORE_has_bad_char_k1) WL_X(FID_CORE_normalize_rel_path_str) WL_X(FID_CORE_normalize_rel_path_str_k1) WL_X(FID_CORE_normalize_rel_path_str_k3) WL_X(FID_str_eq) WL_X(FID_str_eq_k1) WL_X(FID_to_data_list) WL_X(FID_to_data_list_k1) WL_X(FID_IO_bind) WL_X(FID_IO_bind_c0) WL_X(FID_IO_bind_k2) WL_X(FID_main) WL_X(FID_main_c0) WL_X(FID_main_c1) WL_X(FID_main_k3) WL_X(FID_main_k5) WL_X(FID_main_k7) WL_X(FID_main_k9) WL_X(FID_main_k11) WL_X(FID_main_k13) WL_X(FID_main_k15) WL_X(FID_main_k17) WL_X(FID_main_k19) WL_X(FID_main_k21) WL_X(FID_main_k23) WL_X(FID_main_k25) WL_X(FID_main_k27) WL_X(FID_main_k29) WL_X(FID_main_k31) WL_X(FID_main_k33) WL_X(FID_main_k35) WL_X(FID_main_k37) WL_X(FID_main_k39) WL_X(FID_main_k41) WL_X(FID_main_k43) WL_X(FID_main_k45) WL_X(FID_main_k47) WL_X(FID_main_k49) WL_X(FID_main_k51) WL_X(FID_main_k53) WL_X(FID_main_k55) WL_X(FID_main_k57) WL_X(FID_main_k59) WL_X(FID_main_k61) WL_X(FID_main_k63) WL_X(FID_main_k65) WL_X(FID_main_k67) WL_X(FID_main_k69) WL_X(FID_main_k71) WL_X(FID_main_k73) WL_X(FID_main_k75) WL_X(FID_main_k77) WL_X(FID_main_k79) WL_X(FID_main_k81) WL_X(FID_main_k83) WL_X(FID_main_k85) WL_X(FID_main_k87) WL_X(FID_main_k89) WL_X(FID_main_k91) WL_X(FID_main_k93) WL_X(FID_main_k95) WL_X(FID_main_k97) WL_X(FID_main_k99) WL_X(FID_main_k101) WL_X(FID_main_k103) WL_X(FID_main_k105) WL_X(FID_main_k107) WL_X(FID_main_k109) WL_X(FID_main_k111) WL_X(FID_main_k113) WL_X(FID_main_k115) WL_X(FID_main_k117) WL_X(FID_main_k119) WL_X(FID_main_k121) WL_X(FID_main_k123) WL_X(FID_main_k125) WL_X(FID_IO_args) WL_X(FID_IO_print) WL_X(FID_IO_print_err) WL_X(FID_spin_dispatch20_eq_c0) WL_X(FID_spin_dispatch20_eq_c1) WL_X(FID_spin_dispatch20_eq_c2) WL_X(FID_spin_cmd_norm_path_emit_c0) WL_X(FID_spin_cmd_norm_path_emit_c1) WL_X(FID_spin_cmd_norm_path_emit_c2) WL_X(FID_IO_emit) WL_X(FID_Clo_apply) WL_X(FID_EXIT)
#define MAIN_FID FID_main
#define BLK_SHR 0

#define TAB_AT(T, S, I) T[S < I ? S : I]

#define fid_arity(x) FID_T[x].ar
#define fid_resw(x)  FID_T[x].resw
#define fid_nofk(x)  FID_T[x].nofk
#define cid_arity(x) CID_T[x].ar

// A32
// ===

// C11's atomics on every lane; a device FENCE releases or acquires.
// Metal's loads read through a volatile local, or the M1 and M2 pipeline
// builds die. A weak CAS may fail with the cell still x: a32_cmpx loops.

#define A32_LOOP(k, x) \
  INLINE u32 a32_##k(DEV u32* p, u32 v) { \
    u32 o = a32_load(p); \
    while (!a32_cas(p, &o, x)) {} \
    return o; \
  }

#ifdef __METAL_VERSION__

INLINE DEV atomic_uint* A32(DEV u32* p) {
  return (DEV atomic_uint*)p;
}

INLINE TG atomic_uint* A32(TG u32* p) {
  return (TG atomic_uint*)p;
}

#define a32_load(p) \
  ({ volatile thread u32 _a32v = atomic_load_explicit(A32(p), RLX); _a32v; })

#else

#define a32_load(p) atomic_load_explicit(A32(p), RLX)

#ifdef BEND_RTC

__device__ u64 dev_front;
#define A32(p) (p)
#define atomic_load_explicit(p, o)     (*(volatile u32*)(p))
#define atomic_store_explicit(p, v, o) (*(volatile u32*)(p) = (v))
#define atomic_fetch_add_explicit(p, v, o) atomicAdd((u32*)(p), v)
#define atomic_fetch_sub_explicit(p, v, o) atomicSub((u32*)(p), v)
#define atomic_fetch_and_explicit(p, v, o) atomicAnd((u32*)(p), v)
#define atomic_fetch_or_explicit(p, v, o) atomicOr((u32*)(p), v)
#define atomic_fetch_xor_explicit(p, v, o) atomicXor((u32*)(p), v)
#define atomic_fetch_min_explicit(p, v, o) atomicMin((u32*)(p), v)
#define atomic_fetch_max_explicit(p, v, o) atomicMax((u32*)(p), v)
#define atomic_compare_exchange_weak_explicit(p, e, v, s, f) a32_swp(p, e, v)

INLINE bool a32_swp(DEV u32* p, u32* e, u32 v) {
  u32 x = *e;
  *e = atomicCAS((u32*)p, x, v);
  return *e == x;
}

#else

#define A32(p) ((_Atomic u32*)(p))
#define atomic_fetch_min_explicit __c11_atomic_fetch_min
#define atomic_fetch_max_explicit __c11_atomic_fetch_max

#endif

#endif

#define RLX memory_order_relaxed

#if DEVICE
#define REL RLX
#define ACQ RLX
#define ACR RLX
#define a32_acq(p) FENCE()
#define w64_load(p) (*(p))
#else
#define REL memory_order_release
#define ACQ memory_order_acquire
#define ACR memory_order_acq_rel
#define a32_acq(p) ((void)a32_load_acq(p))
#define w64_load(p) atomic_load_explicit((_Atomic u64*)(p), RLX)
#endif

#define a32_store(p, v)     atomic_store_explicit(A32(p), v, RLX)
#define a32_add(p, v) atomic_fetch_add_explicit(A32(p), v, RLX)
#define a32_sub(p, v) atomic_fetch_sub_explicit(A32(p), v, RLX)
#define a32_and(p, v) atomic_fetch_and_explicit(A32(p), v, RLX)
#define a32_or(p, v) atomic_fetch_or_explicit(A32(p), v, RLX)
#define a32_xor(p, v) atomic_fetch_xor_explicit(A32(p), v, RLX)
#define a32_min(p, v) atomic_fetch_min_explicit(A32(p), v, RLX)
#define a32_max(p, v) atomic_fetch_max_explicit(A32(p), v, RLX)
#define a32_sub_rel(p, v)   (FENCE(), atomic_fetch_sub_explicit(A32(p), v, REL))
#define a32_store_rel(p, v) (FENCE(), atomic_store_explicit(A32(p), v, REL))
#define a32_at(H, word)     ((DEV u32*)&(H)[word])

INLINE u32 a32_load_acq(DEV u32* p) {
  u32 v = DEVICE ? a32_load(p) : atomic_load_explicit(A32(p), ACQ);
  FENCE();
  return v;
}

INLINE bool a32_cas(DEV u32* p, THR u32* e, u32 v) {
  FENCE();
  bool ok = atomic_compare_exchange_weak_explicit(A32(p), e, v, ACR, ACQ);
  FENCE();
  return ok;
}

A32_LOOP(exch, v)

INLINE u32 a32_cmpx(DEV u32* p, u32 x, u32 v) {
  u32 o = x;
  while (!a32_cas(p, &o, v) && o == x) {}
  return o;
}

// Err
// ===

#if DEVICE

INLINE void err_post(DEV u64* H, u32 code) {
  a32_cmpx(a32_at(H, H_ERROR_CODE), 0, code);
}

#define err_spun(e, n) (*e.stop || (++*n & 4095) == 0 && err_seen(e.mem))

#else

static const char* ERR_TEXT[] = { "",
  "runtime fail-stop",
  "runtime fail-stop",
  "out of memory: run again with a bigger span, as in +RTS --gpu 8GB",
  "a function the device does not hold",
  "a Nat past the largest immediate 2^48-1",
  "runtime fail-stop",
  "memory fault (machine stack overflow?)",
  "an array past the deepest block class 31 (depth + log2 words per cell)",
  "a value has more than 2^24-1 live copies: keep fewer alive at once, or build it again for some of them (each build counts its own copies)",
  "expected a Nat host number: an integer from 0 to 2^53" };

// First failure wins; others wait a second for it to terminate.
FAR int err_claim(void) {
  static _Atomic uintptr_t first;
  uintptr_t self = (uintptr_t)pthread_self(), seen = 0;
  if (atomic_compare_exchange_strong(&first, &seen, self)) return 1;
  struct timespec t = { seen != self, 0 };
  while (nanosleep(&t, &t)) {}
  return 0;
}

OUTLINE void err_fail(const char* msg) {
  if (err_claim()) fflush(stdout);
  fprintf(stderr, "bend: %s\n", msg);
  _exit(1);
}

static void err_post(u64* H, u32 code) {
  err_fail(ERR_TEXT[code]);
}

#define err_spun(e, n) 0

// Flush if free, report the fault, then re-raise its signal.
static void err_trap(int sig) {
  static const char line[] = "bend: memory fault (machine stack overflow?)\n";
  if (err_claim() && ftrylockfile(stdout) == 0) fflush(stdout);
  if (write(2, line, sizeof line - 1)) {}
  signal(sig, SIG_DFL);
  raise(sig);
}

#endif

#define err_seen(H)    (DEVICE && a32_load(a32_at(H, H_ERROR_CODE)) != 0)

#if __METAL_VERSION__ >= 320
#define err_peek(H) *(volatile DEV u32*)a32_at(H, H_ERROR_CODE)
#else
#define err_peek err_seen
#endif

#ifdef __METAL_VERSION__
INLINE f32 atan2_c99(f32 y, f32 x) {
  return y == 0.0f && x == x
    ? copysign(signbit(x) ? M_PI_F : 0.0f, y) : atan2(y, x);
}
#define sqrt  precise::sqrt
#define exp   precise::exp
#define log   precise::log
#define log2  precise::log2
#define log10 precise::log10
#define sin   fast::sin
#define cos   fast::cos
#define tan   fast::tan
#define pow   precise::pow
#define fmod  precise::fmod
#define atan2 atan2_c99
#define U32_QUO(a, b) \
  ((a) / 2 / (b) * 2 + ((a) - (a) / 2 / (b) * 2 * (b) >= (b)))
#else
#define U32_QUO(a, b) ((a) / (b))
#endif

#define U32_BIN(a, o, b) ((u64)((u32)(a) o (u32)(b)))

INLINE u64 u32_pow(u32 a, u64 n) {
  u32 r = 1;
  for (; n; n >>= 1, a *= a) {
    if (n & 1) r *= a;
  }
  return r;
}

INLINE f32 f32_unbox(u64 x) {
  union { u32 u; f32 f; } p = { (u32)x };
  return p.f;
}

INLINE u64 f32_rewrap(f32 x) {
  union { f32 f; u32 u; } p = { x };
  return p.u;
}

INLINE u64 f32_to_u32(u64 a) {
  f32 v = f32_unbox(a);
  return v >= 0.0f && v < 4294967296.0f ? (u32)v : 0;
}

INLINE u64 nat_chk(Env e, u64 n) {
  if (n > NAT_IMM) {
    err_post(e.mem, ERR_NATS);
    return NAT_IMM;
  }
  return n;
}

INLINE u64 nat_mul(Env e, u64 a, u64 b) {
  return nat_chk(e, (a | b) >> 32 && b && a > NAT_IMM / b
    ? NAT_IMM + 1 : a * b);
}

INLINE u64 map_msb_u(u64 n, u32 x) {
  u64 w = x ? 32 - clz(x) : 0;
  return n < w ? n : w;
}

A32_LOOP(fadd, f32_rewrap(f32_unbox(o) + f32_unbox(v)))

// Bank
// ====

// A stack of exact generations per class. The host pops and pushes at rd;
// a device pass pops below rd and pushes above top, compacted after it.

#define bank_at(H, c) ((DEV Bank*)((H) + H_BANK) + (c))

INLINE u64 bank_pop(DEV u64* H, u32 c) {
  DEV Bank* b = bank_at(H, c);
  u64 got = 0;
  LOCK(bank_lock);
  u32 t = a32_sub(&b->rd, 1);
  if ((int)t > 0) {
    got = H[b->off + t - 1];
  } else {
    a32_add(&b->rd, 1);
  }
  if (!DEVICE) {
    b->wr = b->top = b->rd;
  }
  UNLOCK(bank_lock);
  return got;
}

INLINE void bank_push(DEV u64* H, u32 c, u64 head) {
  DEV Bank* b = bank_at(H, c);
  LOCK(bank_lock);
  H[b->off + a32_add(&b->wr, 1)] = head;
  if (!DEVICE) {
    b->rd = b->top = b->wr;
  }
  UNLOCK(bank_lock);
}

// Heap
// ====

// Lanes keep a free chain and word count per class. Host chains reaching
// KEEP_WORDS replace COLD and bank old COLD; blocks >= CAP_WORDS >=
// KEEP_WORDS go straight to the bank. A miss takes COLD, the bank or fresh
// memory. Devices bank at dev_cut.

#define ALC_AT(e, i)   (e).alc[(i) * LANE_STEP]
#define ALC_LEN(e, c)  ALC_AT(e, NCLS_ALL + (c))
#define ALC_COLD(e, c) ALC_AT(e, 2 * NCLS_ALL + (c))
#define KEEP(c)        (KEEP_WORDS >> (c) ? KEEP_WORDS >> (c) : 1)

INLINE u32 cls_fit(u32 words) {
  return words > 1 ? 32 - clz(words - 1) : 0;
}

OUTLINE void heap_hand(Env e, u32 cls) {
  bool large = (1ull << cls) >= CAP_WORDS;
  u64 cold = large ? ALC_AT(e, cls) : ALC_COLD(e, cls);
  if (cold) {
    bank_push(e.mem, cls, cold);
  }
  ALC_COLD(e, cls) = large ? 0 : ALC_AT(e, cls);
  ALC_AT(e, cls)   = ALC_LEN(e, cls) = 0;
}

OUTLINE u64 heap_alloc_miss(Env e, u32 cls) {
  DEV u64* H = e.mem;
  u64  got = 0;
  if (!DEVICE) {
    got = ALC_COLD(e, cls);
    ALC_COLD(e, cls) = 0;
  }
  if (!got) {
    got = bank_pop(H, cls);
  }
  u32 n = got ? KEEP(cls) : cls < NCLS ? QUANTUM >> cls : 1;
  if (!got) {
    u32 pages = (n << cls) >> PAGE_BITS;
    u32 p     = a32_add(a32_at(H, H_BUMP), pages);
    if ((u64)p + pages > a32_load_acq(a32_at(H, H_CAP))
      && !corpus_grow(H, (u64)p + pages)) {
      err_post(H, ERR_HEAP);
      return HEAP_OFF;
    }
    got = HEAP_OFF + ((u64)p << PAGE_BITS);
    for (u32 i = 1; i <= n; i += 1) {
      H[got + ((u64)(i - 1) << cls)] = i < n ? got + ((u64)i << cls) : 0;
    }
  }
  ALC_AT(e, cls)  = H[got];
  ALC_LEN(e, cls) = (u64)(n - 1) << cls;
  return got;
}

INLINE u64 heap_alloc(Env e, u32 cls) {
  u64 h = ALC_AT(e, cls);
  if (h) {
    ALC_AT(e, cls)   = e.mem[h];
    ALC_LEN(e, cls) -= 1ull << cls;
    return h;
  }
  return heap_alloc_miss(e, cls);
}

INLINE void heap_free(Env e, u32 cls, u64 loc) {
  if (err_peek(e.mem)) {
    return;
  }
#ifdef BEND_POISON
  for (u64 i = 1; i < 1ull << cls; i += 1) {
    e.mem[loc + i] = RFC_BIT | TAG_CTR << 56 | LOC_MASK;
  }
#endif
  e.mem[loc]       = ALC_AT(e, cls);
  ALC_AT(e, cls)   = loc;
  ALC_LEN(e, cls) += 1ull << cls;
  if (!DEVICE && ALC_LEN(e, cls) >= KEEP_WORDS) {
    heap_hand(e, cls);
  }
}

INLINE void spare_free(Env e, u32 cls, u64 loc) {
  if (loc >= HEAP_OFF) {
    heap_free(e, cls, loc);
  }
}

// Term
// ====

#define term_make(tag, aux, loc) \
  (((u64)(tag) << 56) | ((u64)(aux) << 40) | (u64)(loc))

#define term_ctr(cid, loc) term_make(TAG_CTR, cid, loc)
#define term_pak(cid, loc) term_make(TAG_PAK, cid, loc)
#define term_clo(fid, loc) term_make(TAG_CLO, fid, loc)
#define term_tsk(fid, loc) term_make(TAG_TSK, fid, loc)

INLINE Term term_blk(bool arr, u32 cls, u64 loc) {
  return term_make(arr ? TAG_ARR : TAG_BUF, cls, loc);
}

INLINE u64 term_tag(Term t) {
  return (t >> 56) & 0x7f;
}

INLINE bool term_rfc(Term t) {
  return (t & RFC_BIT) != 0;
}

INLINE u32 term_aux(Term t) {
  return (t >> 40) & 0xFFFF;
}

INLINE u64 term_loc(Term t) {
  return t & LOC_MASK;
}

INLINE bool term_triv(Term t) {
  return term_tag(t) <= TAG_PAK || t == TERM_HOLE || term_loc(t) < HEAP_OFF;
}

OUTLINE Term rfc_wrap(Env e, Term t, u32 cnt) {
  if (term_tag(t) == TAG_CLO || term_tag(t) == TAG_TSK) {
    err_post(e.mem, ERR_RFCS);
    return t;
  }
  u64 r = heap_alloc(e, 0);
  e.mem[r] = (term_loc(t) << 24) | cnt;
  return (t & ~LOC_MASK) | RFC_BIT | r;
}

INLINE Term rfc_seal(Env e, Term t) {
  u64 g = term_tag(t);
  return !term_rfc(t) && (g == TAG_CTR
    || BLK_SHR && (g == TAG_ARR || g == TAG_BUF)) ? rfc_wrap(e, t, 1) : t;
}

INLINE void rfc_bump(Env e, u64 r, u32 k) {
  u32 c = a32_add(a32_at(e.mem, r), k);
  if ((c & RFC_CNT) >= RFC_CNT - k) {
    err_post(e.mem, ERR_CNTS);
  }
}

INLINE Term term_keep(Env e, Term t, u32 k) {
  if (term_rfc(t)) {
    rfc_bump(e, term_loc(t), k);
    return t;
  }
  if (term_triv(t)) {
    return t;
  }
  return rfc_wrap(e, t, 1 + k);
}

// A redirect cell holds its target's loc over a 24-bit count, which only
// atomic adds on the low word change: the loc bits never do. The host reads
// the cell in one relaxed 64-bit load; the device's plain load may tear into
// two halves with the same loc. Shared fields stay fixed, so ctr_take
// copies them before acquiring.
INLINE u64 term_peek(DEV u64* H, Term t) {
  return term_rfc(t) ? w64_load(&H[term_loc(t)]) >> 24 : term_loc(t);
}

// Base's Map.bit on the key in place: a char is a presence bit, 32 code bits
INLINE u64 map_bit(Env e, Term key, u64 pos) {
  for (u64 i = pos / 33; term_aux(key) == CID_SCon; i -= 1) {
    u64 at = term_peek(e.mem, key), off = pos % 33;
    if (i == 0) {
      return off == 0 || ((u32)e.mem[at] >> (32 - off) & 1);
    }
    key = e.mem[at + 1];
  }
  return 0;
}

#define blk_shr(t) (BLK_SHR && term_rfc(t))

#define blk_loc(H, a) (BLK_SHR ? term_peek(H, a) : term_loc(a))

INLINE u32 blk_cls(Term t) {
  return term_aux(t) & 31;
}

INLINE u32 blk_wcls(bool arr, u32 c) {
  return arr ? c : c == 0 ? 0 : c - 1;
}

INLINE u32 blk_span(Term t) {
  return blk_wcls(term_tag(t) == TAG_ARR, blk_cls(t));
}

// A node is freed before its last live child, its spine swapped last. An end
// over 255 goes in its trivial last cell.
FAR void term_drop(Env e, Term t) {
  DEV u64* H = e.mem;
  u64  cur = 0;
  Term c0  = 0;
  u32  step = 0;
  for (;;) {
    if (!term_triv(t) && term_rfc(t)) {
      u64      r = term_loc(t);
      DEV u32* p = a32_at(H, r);
      if ((a32_sub_rel(p, 1) & RFC_CNT) != 1) {
        t = 0;
      } else {
        a32_acq(p);
        t = (t & ~(RFC_BIT | LOC_MASK)) | (H[r] >> 24);
        heap_free(e, 0, r);
      }
    }
    if (!term_triv(t)) {
      u64 tag = term_tag(t);
      if (tag == TAG_BUF) {
        heap_free(e, blk_span(t), term_loc(t));
      } else {
        u32 aux = term_aux(t);
        u64 loc = term_loc(t);
        u32 n = tag == TAG_ARR ? 0 : tag == TAG_CTR ? cid_arity(aux)
          : fid_arity(aux) - (tag == TAG_CLO),
          cls = tag == TAG_ARR ? 64 | blk_cls(t)
          : n > 247 ? 64 | (n - 240)
          : cls_fit(tag == TAG_TSK ? n + 2 : n),
          w = cls < 64 ? n : 1u << (cls & 63),
          d = tag == TAG_CTR ? CID_T[aux].spine : 0, m = w;
        if (d) {
          u64 end = loc + w - 1;
          Term f = H[end - d];
          H[end - d] = H[end];
          H[end] = f;
        }
        while (m && term_triv(H[loc + m - 1])) --m;
        if (m < 256) {
          n   = m;
          cls &= 63;
        } else if (m < w) {
          H[loc + w - 1] = m;
        }
        c0 = m ? H[loc] : 0;
        H[loc] = cur;
        cur = loc | ((u64)n << 48) | ((u64)cls << 56);
      }
    }
    for (;;) {
      if (err_spun(e, &step) || cur == 0) {
        return;
      }
      u64  loc = cur & LOC_MASK;
      u32  i   = (u8)(cur >> 40);
      u32  n   = (u8)(cur >> 48);
      u32  cls = (u32)(cur >> 56);
      bool arr = cls > 63;
      u32  j   = i;
      if (arr) {
        cls &= 63;
        n   = 1u << cls;
        Term z = H[loc + (i > 1 ? 1 : n - 1)];
        n = i > 1 ? z >> 32 : term_triv(z) ? (u32)z : n;
        j = i > 1 ? (u32)z : i;
      }
      Term c = j == 0 ? c0 : H[loc + j];
      if (j + 1 >= n) {
        cur = H[loc];
        heap_free(e, cls, loc);
      } else {
        if (arr && j) {
          H[loc + 1] = (u64)n << 32 | (j + 1);
        }
        if (!arr || i < 2) {
          cur += 1ull << 40;
        }
      }
      if (!term_triv(c)) {
        t = c;
        break;
      }
    }
  }
}

INLINE void term_sink(Env e, Term t) {
  if (!term_triv(t)) {
    term_drop(e, t);
  }
}

// Inlined, M1 Metal runs wrong (#1954).
FAR u64 span_fade(Env e, Term t, u64 src, u32 n) {
  DEV u32* c = a32_at(e.mem, term_loc(t));
  if ((a32_load(c) & RFC_CNT) == 1) {
    a32_acq(c);
    heap_free(e, 0, term_loc(t));
    return src;
  }
  for (u32 j = 0; j < n; j += 1) {
    Term f = e.mem[src + j];
    if (term_rfc(f)) {
      rfc_bump(e, term_loc(f), 1);
    } else if (!term_triv(f)) {
      err_post(e.mem, ERR_RFCS);
    }
  }
  term_drop(e, t);
  return 0;
}

#define COPY(D, S, N) for (u64 i_ = 0, n_ = (N); i_ != n_; i_ += 1) (D)[i_] = (S)[i_]

INLINE u64 ctr_take(Env e, Term t, u32 n, THR Term* out) {
  u64 src = term_peek(e.mem, t);
  COPY(out, e.mem + src, n);
  return term_rfc(t) ? span_fade(e, t, src, n) : src;
}

INLINE Term term_word(Env e, Term w) {
  u32 x = 0;
  Term t = w;
  for (u32 i = 0; i < 32 && term_aux(t) == CID_WCon; i += 1) {
    u64 l = term_peek(e.mem, t);
    x |= (u32)(e.mem[l] & 1) << i;
    t = e.mem[l + 1];
  }
  term_sink(e, w);
  return x;
}

// Blk
// ===

// A block owns one allocation in its class (an ARR 2^c Terms, a BUF 2^c
// u32). Matching ANode is blk_half twice (the high call frees the source).

#define BLK_ALLOC(n, w) \
  u64 n = heap_alloc(e, w); \
  if (err_seen(e.mem)) { \
    return term_blk(0, 0, n); \
  }

INLINE DEV u32a* blk_ptr(DEV u64* H, u64 loc, u32 i) {
  return (DEV u32a*)(H + loc) + i;
}

INLINE Term blk_read(DEV u64* H, bool arr, u64 loc, u32 i) {
  if (arr) {
    return H[loc + i];
  }
  return (u64)*blk_ptr(H, loc, i);
}

INLINE void blk_write(DEV u64* H, bool arr, u64 loc, u32 i, Term v) {
  if (arr) {
    H[loc + i] = v;
  } else {
    *blk_ptr(H, loc, i) = (u32)v;
  }
}

INLINE u32 blk_at(Term a, u64 i, u32 lgs) {
  return ((u32)i & (u32)((1ull << (blk_cls(a) - lgs)) - 1)) << lgs;
}

INLINE Term blk_keep(Env e, u64 at) {
  Term w = e.mem[at];
  Term v = term_keep(e, w, 1);
  if (v != w) {
    e.mem[at] = v;
  }
  return v;
}

INLINE void blk_fill(Env e, u64 dst, u64 src, u64 n, bool keep) {
  COPY(e.mem + dst, e.mem + src, n);
  for (u64 j = 0, k; keep && j != n; j += k) {
    Term w = e.mem[dst + j];
    for (k = 1; j + k != n && e.mem[dst + j + k] == w; k += 1) {}
    if ((e.mem[dst + j] = term_keep(e, w, k)) != w) {
      e.mem[src + j] = e.mem[dst + j];
    }
  }
}

INLINE void blk_free(Env e, Term t) {
  blk_shr(t) ? term_drop(e, t) : heap_free(e, blk_span(t), term_loc(t));
}

OUTLINE Term blk_copy(Env e, Term a) {
  bool arr = term_tag(a) == TAG_ARR;
  u32 cls = blk_span(a);
  BLK_ALLOC(dst, cls)
  blk_fill(e, dst, blk_loc(e.mem, a), 1ull << cls, arr);
  return term_blk(arr, blk_cls(a), dst);
}

INLINE Term blk_node(Env e, Term l, Term r) {
  DEV u64* H = e.mem;
  bool arr = term_tag(l) == TAG_ARR;
  u32 c = blk_cls(l);
  if (c != blk_cls(r) || c + 1 >= NCLS_ALL) {
    err_post(H, ERR_TAGS);
    return l;
  }
  u64 pl = blk_loc(H, l);
  u64 pr = blk_loc(H, r);
  BLK_ALLOC(n, arr ? c + 1 : c)
  if (!arr && c == 0) {
    H[n] = (u64)*blk_ptr(H, pl, 0) | ((u64)*blk_ptr(H, pr, 0) << 32);
  } else {
    u64 cw = 1ull << blk_span(l);
    blk_fill(e, n, pl, cw, arr && blk_shr(l));
    blk_fill(e, n + cw, pr, cw, arr && blk_shr(r));
  }
  blk_free(e, l);
  blk_free(e, r);
  return term_blk(arr, c + 1, n);
}

INLINE Term blk_half(Env e, Term a, u32 hi) {
  DEV u64* H = e.mem;
  bool arr = term_tag(a) == TAG_ARR;
  u32 c = blk_cls(a);
  if (c == 0) {
    err_post(H, ERR_TAGS);
    return a;
  }
  c -= 1;
  u32 cw = blk_wcls(arr, c);
  u64 src = blk_loc(H, a);
  BLK_ALLOC(n, cw)
  if (!arr && c == 0) {
    H[n] = (u64)*blk_ptr(H, src, hi);
  } else {
    blk_fill(e, n, src + ((u64)hi << cw), 1ull << cw, arr && blk_shr(a));
  }
  if (hi) {
    blk_free(e, a);
  }
  return term_blk(arr, c, n);
}

INLINE Term blk_new(Env e, bool arr, u64 d, u32 lgs, u32 n, THR Term* v) {
  DEV u64* H = e.mem;
  if (d > 31 - lgs) {
    err_post(H, ERR_ARRS);
    d = 0;
  }
  u32 c = (u32)d + lgs;
  BLK_ALLOC(l, blk_wcls(arr, c))
  for (u32 j = 0; arr && d > 0 && j < n; j += 1) {
    if (d >= 24 && !term_triv(v[j])) {
      err_post(H, ERR_CNTS);
      n = 0;
    }
    v[j] = term_keep(e, v[j], (1u << d) - 1);
  }
  for (u32 i = 0; i != 1u << c; i += 1u << lgs) {
    for (u32 j = 0; j != 1u << lgs; j += 1) {
      blk_write(H, arr, l, i + j, j < n ? v[j] : 0);
    }
  }
  return term_blk(arr, c, l);
}

// Ring
// ====

#define ring_word(H, r, w) ((H) + RING_OFF + (w) * LANES + (r))
#define ring_slot(H, r, p) ring_word(H, r, (p) & (RING_LEN - 1))
#define ring_get(H, r)     ((DEV u32*)ring_word(H, r, RING_LEN))
#define ring_put(H, r)     ((DEV u32*)ring_word(H, r, RING_LEN + 1))
#define ring_held(H, r)    (ring_put(H, r) + 1)

INLINE u32 ring_lap(u32 pos) {
  return ~(u32)(pos / RING_LEN) & 1;
}

INLINE void ring_push(DEV u64* H, u32 r, Term tsk) {
  u32 pos = a32_add(ring_put(H, r), 1);
  if (pos - a32_load_acq(ring_get(H, r)) >= RING_LEN) {
    err_post(H, ERR_RING);
    return;
  }
  DEV u32* lo = (DEV u32*)ring_slot(H, r, pos);
  a32_store(lo, (u32)tsk);
  a32_store_rel(lo + 1, (u32)(tsk >> 32) | (ring_lap(pos) << 31));
}

INLINE u32 ring_flip(u32 i) {
  return (i % CUBE_T << CUBE_LOG) + i / CUBE_T;
}

// A turn's five dispatches (x, y, z) sit at H_GROUPS, before H_ROOT_DONE.
typedef char turn_fits[H_GROUPS + 8 <= H_ROOT_DONE ? 1 : -1];

#define TURN_ROWS(at) ((at) % 4 == 0 ? 1 : CUBE_G)

INLINE u32 turn_groups(u64 f, u32 at) {
  return f != 0 && (at == 2 ? f >= CUBE_T : at == 1 ? f < LANES
    : at == 4 || f < CUBE_T) ? TURN_ROWS(at) : 0;
}

INLINE void turn_set(DEV u64* H, u64 f) {
  H[H_FRONT] = f;
#ifdef BEND_RTC
  dev_front = f;
#endif
  for (u32 i = 0; i < 15; i += 1) {
    ((DEV u32*)(H + H_GROUPS))[i] = i % 3 ? 1 : turn_groups(f, i / 3);
  }
}

#define turn_take(H) a32_exch(a32_at(H, H_CURSOR), 0)

#define ring_pick(b, s, c) ((b) + (s) * (a32_add(c, 1) & (CUBE_T - 1)))

// Task
// ====

INLINE u64 task_node(Env e, u32 fid, Term cont, u32 idx, u32 rem) {
  u32 ar  = fid_arity(fid);
  u64 loc = heap_alloc(e, cls_fit(ar + 2));
  for (u32 i = 0; rem && i < ar; i += 1) {
    e.mem[loc + i] = TERM_HOLE;
  }
  e.mem[loc + ar]     = cont;
  e.mem[loc + ar + 1] = ((u64)idx << 32) | rem;
  return loc;
}

INLINE u64 task_tail(Term t) {
  return term_loc(t) + fid_arity(term_aux(t));
}

INLINE Term task_deliver(DEV u64* H, Term cont, u32 idx, THR Term* v, u32 n) {
  u64 at = cont == TERM_HOLE ? H_ROOT_WORD : term_loc(cont) + idx;
  for (u32 j = 0; j < WL_RESW; j += 1) {
    if (j < n) {
      H[at + j] = v[j];
    }
  }
  if (cont == TERM_HOLE) {
    a32_store_rel(a32_at(H, H_ROOT_DONE), n + 1);
    return 0;
  }
  DEV u32* c = a32_at(H, task_tail(cont) + 1);
  if (a32_sub_rel(c, 1) == 1) {
    a32_acq(c);
    return cont;
  }
  return 0;
}

INLINE void task_deal(DEV u64* H, Term join, u32 base, u32 stride, TG u32* cur) {
  u64 loc = term_loc(join);
  u32 ar  = fid_arity(term_aux(join));
  u32 g   = 0;
  if (stride == 0) {
    g = a32_add(a32_at(H, H_CURSOR), (u32)H[loc + ar + 1]);
  }
  for (u32 i = 0; i < ar; i += 1) {
    Term k = H[loc + i];
    if (term_tag(k) == TAG_TSK) {
      H[loc + i] = TERM_HOLE;
      ring_push(H, stride != 0 ? ring_pick(base, stride, cur)
        : ring_flip(g & (u32)(LANES - 1)), k);
      g += 1;
    }
  }
}

// Root
// ====

INLINE bool root_done(DEV u64* H) {
  return a32_load_acq(a32_at(H, H_ROOT_DONE)) != 0;
}

static u32 root_take(DEV u64* H, THR Term* v) {
  u32 n = a32_load_acq(a32_at(H, H_ROOT_DONE)) - 1;
  COPY(v, H + H_ROOT_WORD, n);
  a32_store(a32_at(H, H_ROOT_DONE), 0);
  return n;
}

// Spins
// =====

CONSTV u64 STAT_IMG[] = { 100ull, term_pak(CID_SNil, 0), 110ull, term_ctr(CID_SCon, STAT_OFF + 0), 97ull, term_ctr(CID_SCon, STAT_OFF + 2), 109ull, term_ctr(CID_SCon, STAT_OFF + 4), 109ull, term_ctr(CID_SCon, STAT_OFF + 6), 111ull, term_ctr(CID_SCon, STAT_OFF + 8), 99ull, term_ctr(CID_SCon, STAT_OFF + 10), 98ull, term_ctr(CID_SCon, STAT_OFF + 12), 117ull, term_ctr(CID_SCon, STAT_OFF + 14), 115ull, term_ctr(CID_SCon, STAT_OFF + 16), 32ull, term_ctr(CID_SCon, STAT_OFF + 18), 101ull, term_ctr(CID_SCon, STAT_OFF + 20), 114ull, term_ctr(CID_SCon, STAT_OFF + 22), 111ull, term_ctr(CID_SCon, STAT_OFF + 24), 99ull, term_ctr(CID_SCon, STAT_OFF + 26), 95ull, term_ctr(CID_SCon, STAT_OFF + 28), 100ull, term_ctr(CID_SCon, STAT_OFF + 30), 110ull, term_ctr(CID_SCon, STAT_OFF + 32), 101ull, term_ctr(CID_SCon, STAT_OFF + 34), 98ull, term_ctr(CID_SCon, STAT_OFF + 36), 32ull, term_ctr(CID_SCon, STAT_OFF + 38), 110ull, term_ctr(CID_SCon, STAT_OFF + 40), 119ull, term_ctr(CID_SCon, STAT_OFF + 42), 111ull, term_ctr(CID_SCon, STAT_OFF + 44), 110ull, term_ctr(CID_SCon, STAT_OFF + 46), 107ull, term_ctr(CID_SCon, STAT_OFF + 48), 110ull, term_ctr(CID_SCon, STAT_OFF + 50), 117ull, term_ctr(CID_SCon, STAT_OFF + 52), 101ull, term_pak(CID_SNil, 0), 116ull, term_ctr(CID_SCon, STAT_OFF + 56), 97ull, term_ctr(CID_SCon, STAT_OFF + 58), 103ull, term_ctr(CID_SCon, STAT_OFF + 60), 45ull, term_ctr(CID_SCon, STAT_OFF + 62), 52ull, term_ctr(CID_SCon, STAT_OFF + 64), 118ull, term_ctr(CID_SCon, STAT_OFF + 66), 45ull, term_ctr(CID_SCon, STAT_OFF + 68), 109ull, term_ctr(CID_SCon, STAT_OFF + 70), 114ull, term_ctr(CID_SCon, STAT_OFF + 72), 97ull, term_ctr(CID_SCon, STAT_OFF + 74), 119ull, term_ctr(CID_SCon, STAT_OFF + 76), 115ull, term_ctr(CID_SCon, STAT_OFF + 78), 45ull, term_ctr(CID_SCon, STAT_OFF + 80), 101ull, term_ctr(CID_SCon, STAT_OFF + 82), 118ull, term_ctr(CID_SCon, STAT_OFF + 84), 105ull, term_ctr(CID_SCon, STAT_OFF + 86), 108ull, term_ctr(CID_SCon, STAT_OFF + 88), 110ull, term_ctr(CID_SCon, STAT_OFF + 64), 111ull, term_ctr(CID_SCon, STAT_OFF + 92), 105ull, term_ctr(CID_SCon, STAT_OFF + 94), 116ull, term_ctr(CID_SCon, STAT_OFF + 96), 99ull, term_ctr(CID_SCon, STAT_OFF + 98), 97ull, term_ctr(CID_SCon, STAT_OFF + 100), 114ull, term_ctr(CID_SCon, STAT_OFF + 102), 101ull, term_ctr(CID_SCon, STAT_OFF + 104), 116ull, term_ctr(CID_SCon, STAT_OFF + 106), 110ull, term_ctr(CID_SCon, STAT_OFF + 108), 105ull, term_ctr(CID_SCon, STAT_OFF + 110), 45ull, term_ctr(CID_SCon, STAT_OFF + 112), 114ull, term_ctr(CID_SCon, STAT_OFF + 114), 112ull, term_ctr(CID_SCon, STAT_OFF + 116), 108ull, term_ctr(CID_SCon, STAT_OFF + 64), 97ull, term_ctr(CID_SCon, STAT_OFF + 120), 116ull, term_ctr(CID_SCon, STAT_OFF + 122), 116ull, term_ctr(CID_SCon, STAT_OFF + 124), 117ull, term_ctr(CID_SCon, STAT_OFF + 126), 98ull, term_ctr(CID_SCon, STAT_OFF + 128), 101ull, term_ctr(CID_SCon, STAT_OFF + 130), 114ull, term_ctr(CID_SCon, STAT_OFF + 132), 45ull, term_ctr(CID_SCon, STAT_OFF + 134), 116ull, term_ctr(CID_SCon, STAT_OFF + 136), 105ull, term_ctr(CID_SCon, STAT_OFF + 138), 100ull, term_ctr(CID_SCon, STAT_OFF + 140), 101ull, term_ctr(CID_SCon, STAT_OFF + 142), 111ull, term_ctr(CID_SCon, STAT_OFF + 144), 99ull, term_ctr(CID_SCon, STAT_OFF + 146), 52ull, term_pak(CID_SNil, 0), 118ull, term_ctr(CID_SCon, STAT_OFF + 150), 45ull, term_ctr(CID_SCon, STAT_OFF + 152), 101ull, term_ctr(CID_SCon, STAT_OFF + 154), 116ull, term_ctr(CID_SCon, STAT_OFF + 156), 97ull, term_ctr(CID_SCon, STAT_OFF + 158), 103ull, term_ctr(CID_SCon, STAT_OFF + 160), 45ull, term_ctr(CID_SCon, STAT_OFF + 162), 121ull, term_ctr(CID_SCon, STAT_OFF + 164), 114ull, term_ctr(CID_SCon, STAT_OFF + 166), 101ull, term_ctr(CID_SCon, STAT_OFF + 168), 117ull, term_ctr(CID_SCon, STAT_OFF + 170), 113ull, term_ctr(CID_SCon, STAT_OFF + 172), 97ull, term_ctr(CID_SCon, STAT_OFF + 98), 105ull, term_ctr(CID_SCon, STAT_OFF + 176), 116ull, term_ctr(CID_SCon, STAT_OFF + 178), 111ull, term_ctr(CID_SCon, STAT_OFF + 180), 103ull, term_ctr(CID_SCon, STAT_OFF + 182), 101ull, term_ctr(CID_SCon, STAT_OFF + 184), 110ull, term_ctr(CID_SCon, STAT_OFF + 186), 48ull, term_pak(CID_SNil, 0), 46ull, term_ctr(CID_SCon, STAT_OFF + 190), 49ull, term_ctr(CID_SCon, STAT_OFF + 192), 48ull, term_ctr(CID_SCon, STAT_OFF + 192), 53ull, term_pak(CID_SNil, 0), 46ull, term_ctr(CID_SCon, STAT_OFF + 198), 48ull, term_ctr(CID_SCon, STAT_OFF + 200), 50ull, term_ctr(CID_SCon, STAT_OFF + 198), 46ull, term_ctr(CID_SCon, STAT_OFF + 204), 48ull, term_ctr(CID_SCon, STAT_OFF + 206), 55ull, term_ctr(CID_SCon, STAT_OFF + 198), 46ull, term_ctr(CID_SCon, STAT_OFF + 210), 48ull, term_ctr(CID_SCon, STAT_OFF + 212), 109ull, term_ctr(CID_SCon, STAT_OFF + 64), 114ull, term_ctr(CID_SCon, STAT_OFF + 216), 97ull, term_ctr(CID_SCon, STAT_OFF + 218), 119ull, term_ctr(CID_SCon, STAT_OFF + 220), 115ull, term_ctr(CID_SCon, STAT_OFF + 222), 45ull, term_ctr(CID_SCon, STAT_OFF + 224), 101ull, term_ctr(CID_SCon, STAT_OFF + 226), 118ull, term_ctr(CID_SCon, STAT_OFF + 228), 105ull, term_ctr(CID_SCon, STAT_OFF + 230), 108ull, term_ctr(CID_SCon, STAT_OFF + 232), 124ull, term_pak(CID_SNil, 0), 51ull, term_pak(CID_SNil, 0), 118ull, term_ctr(CID_SCon, STAT_OFF + 238), 45ull, term_ctr(CID_SCon, STAT_OFF + 240), 116ull, term_ctr(CID_SCon, STAT_OFF + 242), 99ull, term_ctr(CID_SCon, STAT_OFF + 244), 105ull, term_ctr(CID_SCon, STAT_OFF + 246), 100ull, term_ctr(CID_SCon, STAT_OFF + 248), 114ull, term_ctr(CID_SCon, STAT_OFF + 250), 101ull, term_ctr(CID_SCon, STAT_OFF + 252), 118ull, term_ctr(CID_SCon, STAT_OFF + 254), 116ull, term_ctr(CID_SCon, STAT_OFF + 64), 105ull, term_ctr(CID_SCon, STAT_OFF + 258), 100ull, term_ctr(CID_SCon, STAT_OFF + 260), 101ull, term_ctr(CID_SCon, STAT_OFF + 262), 111ull, term_ctr(CID_SCon, STAT_OFF + 264), 99ull, term_ctr(CID_SCon, STAT_OFF + 266), 101ull, term_ctr(CID_SCon, STAT_OFF + 64), 103ull, term_ctr(CID_SCon, STAT_OFF + 270), 97ull, term_ctr(CID_SCon, STAT_OFF + 272), 105ull, term_ctr(CID_SCon, STAT_OFF + 274), 114ull, term_ctr(CID_SCon, STAT_OFF + 276), 116ull, term_ctr(CID_SCon, STAT_OFF + 278), 45ull, term_ctr(CID_SCon, STAT_OFF + 280), 114ull, term_ctr(CID_SCon, STAT_OFF + 282), 112ull, term_ctr(CID_SCon, STAT_OFF + 284), 121ull, term_ctr(CID_SCon, STAT_OFF + 64), 114ull, term_ctr(CID_SCon, STAT_OFF + 288), 101ull, term_ctr(CID_SCon, STAT_OFF + 290), 117ull, term_ctr(CID_SCon, STAT_OFF + 292), 113ull, term_ctr(CID_SCon, STAT_OFF + 294), 55ull, term_pak(CID_SNil, 0), 54ull, term_ctr(CID_SCon, STAT_OFF + 298), 54ull, term_ctr(CID_SCon, STAT_OFF + 300), 46ull, term_ctr(CID_SCon, STAT_OFF + 302), 48ull, term_ctr(CID_SCon, STAT_OFF + 304), 51ull, term_ctr(CID_SCon, STAT_OFF + 238), 51ull, term_ctr(CID_SCon, STAT_OFF + 308), 46ull, term_ctr(CID_SCon, STAT_OFF + 310), 48ull, term_ctr(CID_SCon, STAT_OFF + 312), 49ull, term_ctr(CID_SCon, STAT_OFF + 300), 46ull, term_ctr(CID_SCon, STAT_OFF + 316), 48ull, term_ctr(CID_SCon, STAT_OFF + 318), 56ull, term_ctr(CID_SCon, STAT_OFF + 308), 46ull, term_ctr(CID_SCon, STAT_OFF + 322), 48ull, term_ctr(CID_SCon, STAT_OFF + 324), 100ull, term_ctr(CID_SCon, STAT_OFF + 56), 97ull, term_ctr(CID_SCon, STAT_OFF + 328), 114ull, term_ctr(CID_SCon, STAT_OFF + 330), 103ull, term_ctr(CID_SCon, STAT_OFF + 332), 45ull, term_ctr(CID_SCon, STAT_OFF + 334), 50ull, term_ctr(CID_SCon, STAT_OFF + 336), 114ull, term_ctr(CID_SCon, STAT_OFF + 338), 101ull, term_ctr(CID_SCon, STAT_OFF + 340), 105ull, term_ctr(CID_SCon, STAT_OFF + 342), 116ull, term_ctr(CID_SCon, STAT_OFF + 344), 69ull, term_pak(CID_SNil, 0), 84ull, term_ctr(CID_SCon, STAT_OFF + 348), 73ull, term_ctr(CID_SCon, STAT_OFF + 350), 67ull, term_ctr(CID_SCon, STAT_OFF + 352), 95ull, term_ctr(CID_SCon, STAT_OFF + 354), 68ull, term_ctr(CID_SCon, STAT_OFF + 356), 73ull, term_ctr(CID_SCon, STAT_OFF + 358), 76ull, term_ctr(CID_SCon, STAT_OFF + 360), 65ull, term_ctr(CID_SCon, STAT_OFF + 362), 86ull, term_ctr(CID_SCon, STAT_OFF + 364), 78ull, term_ctr(CID_SCon, STAT_OFF + 366), 73ull, term_ctr(CID_SCon, STAT_OFF + 368), 95ull, term_ctr(CID_SCon, STAT_OFF + 370), 84ull, term_ctr(CID_SCon, STAT_OFF + 372), 67ull, term_ctr(CID_SCon, STAT_OFF + 374), 69ull, term_ctr(CID_SCon, STAT_OFF + 376), 74ull, term_ctr(CID_SCon, STAT_OFF + 378), 69ull, term_ctr(CID_SCon, STAT_OFF + 380), 82ull, term_ctr(CID_SCon, STAT_OFF + 382), 83ull, term_pak(CID_SNil, 0), 75ull, term_ctr(CID_SCon, STAT_OFF + 386), 67ull, term_ctr(CID_SCon, STAT_OFF + 388), 79ull, term_ctr(CID_SCon, STAT_OFF + 390), 76ull, term_ctr(CID_SCon, STAT_OFF + 392), 95ull, term_ctr(CID_SCon, STAT_OFF + 394), 80ull, term_ctr(CID_SCon, STAT_OFF + 396), 69ull, term_ctr(CID_SCon, STAT_OFF + 398), 69ull, term_ctr(CID_SCon, STAT_OFF + 400), 75ull, term_ctr(CID_SCon, STAT_OFF + 402), 95ull, term_ctr(CID_SCon, STAT_OFF + 404), 69ull, term_ctr(CID_SCon, STAT_OFF + 406), 71ull, term_ctr(CID_SCon, STAT_OFF + 408), 78ull, term_ctr(CID_SCon, STAT_OFF + 410), 69ull, term_ctr(CID_SCon, STAT_OFF + 412), 76ull, term_ctr(CID_SCon, STAT_OFF + 414), 76ull, term_ctr(CID_SCon, STAT_OFF + 416), 65ull, term_ctr(CID_SCon, STAT_OFF + 418), 72ull, term_ctr(CID_SCon, STAT_OFF + 420), 67ull, term_ctr(CID_SCon, STAT_OFF + 422), 75ull, term_pak(CID_SNil, 0), 67ull, term_ctr(CID_SCon, STAT_OFF + 426), 65ull, term_ctr(CID_SCon, STAT_OFF + 428), 66ull, term_ctr(CID_SCon, STAT_OFF + 430), 72ull, term_ctr(CID_SCon, STAT_OFF + 432), 83ull, term_ctr(CID_SCon, STAT_OFF + 434), 85ull, term_ctr(CID_SCon, STAT_OFF + 436), 80ull, term_ctr(CID_SCon, STAT_OFF + 438), 95ull, term_ctr(CID_SCon, STAT_OFF + 440), 68ull, term_ctr(CID_SCon, STAT_OFF + 442), 78ull, term_ctr(CID_SCon, STAT_OFF + 444), 65ull, term_ctr(CID_SCon, STAT_OFF + 446), 95ull, term_ctr(CID_SCon, STAT_OFF + 448), 49ull, term_ctr(CID_SCon, STAT_OFF + 450), 68ull, term_ctr(CID_SCon, STAT_OFF + 452), 78ull, term_ctr(CID_SCon, STAT_OFF + 454), 85ull, term_ctr(CID_SCon, STAT_OFF + 456), 79ull, term_ctr(CID_SCon, STAT_OFF + 458), 82ull, term_ctr(CID_SCon, STAT_OFF + 460), 95ull, term_ctr(CID_SCon, STAT_OFF + 462), 84ull, term_ctr(CID_SCon, STAT_OFF + 464), 73ull, term_ctr(CID_SCon, STAT_OFF + 466), 77ull, term_ctr(CID_SCon, STAT_OFF + 468), 69ull, term_ctr(CID_SCon, STAT_OFF + 470), 66ull, term_ctr(CID_SCon, STAT_OFF + 348), 79ull, term_ctr(CID_SCon, STAT_OFF + 474), 82ull, term_ctr(CID_SCon, STAT_OFF + 476), 80ull, term_ctr(CID_SCon, STAT_OFF + 478), 95ull, term_ctr(CID_SCon, STAT_OFF + 480), 68ull, term_ctr(CID_SCon, STAT_OFF + 482), 78ull, term_ctr(CID_SCon, STAT_OFF + 484), 65ull, term_ctr(CID_SCon, STAT_OFF + 486), 95ull, term_ctr(CID_SCon, STAT_OFF + 488), 51ull, term_ctr(CID_SCon, STAT_OFF + 490), 77ull, term_ctr(CID_SCon, STAT_OFF + 492), 95ull, term_ctr(CID_SCon, STAT_OFF + 494), 68ull, term_ctr(CID_SCon, STAT_OFF + 496), 69ull, term_ctr(CID_SCon, STAT_OFF + 498), 69ull, term_ctr(CID_SCon, STAT_OFF + 500), 78ull, term_ctr(CID_SCon, STAT_OFF + 502), 95ull, term_ctr(CID_SCon, STAT_OFF + 504), 50ull, term_ctr(CID_SCon, STAT_OFF + 506), 68ull, term_ctr(CID_SCon, STAT_OFF + 508), 78ull, term_ctr(CID_SCon, STAT_OFF + 510), 85ull, term_ctr(CID_SCon, STAT_OFF + 512), 79ull, term_ctr(CID_SCon, STAT_OFF + 514), 82ull, term_ctr(CID_SCon, STAT_OFF + 516), 95ull, term_ctr(CID_SCon, STAT_OFF + 518), 84ull, term_ctr(CID_SCon, STAT_OFF + 520), 67ull, term_ctr(CID_SCon, STAT_OFF + 522), 69ull, term_ctr(CID_SCon, STAT_OFF + 524), 74ull, term_ctr(CID_SCon, STAT_OFF + 526), 69ull, term_ctr(CID_SCon, STAT_OFF + 528), 82ull, term_ctr(CID_SCon, STAT_OFF + 530), 83ull, term_ctr(CID_SCon, STAT_OFF + 348), 65ull, term_ctr(CID_SCon, STAT_OFF + 534), 69ull, term_ctr(CID_SCon, STAT_OFF + 536), 76ull, term_ctr(CID_SCon, STAT_OFF + 538), 69ull, term_ctr(CID_SCon, STAT_OFF + 540), 82ull, term_ctr(CID_SCon, STAT_OFF + 542), 95ull, term_ctr(CID_SCon, STAT_OFF + 544), 68ull, term_ctr(CID_SCon, STAT_OFF + 546), 78ull, term_ctr(CID_SCon, STAT_OFF + 548), 65ull, term_ctr(CID_SCon, STAT_OFF + 550), 95ull, term_ctr(CID_SCon, STAT_OFF + 552), 76ull, term_ctr(CID_SCon, STAT_OFF + 554), 65ull, term_ctr(CID_SCon, STAT_OFF + 556), 78ull, term_ctr(CID_SCon, STAT_OFF + 558), 73ull, term_ctr(CID_SCon, STAT_OFF + 560), 70ull, term_ctr(CID_SCon, STAT_OFF + 562), 95ull, term_ctr(CID_SCon, STAT_OFF + 564), 84ull, term_ctr(CID_SCon, STAT_OFF + 566), 73ull, term_ctr(CID_SCon, STAT_OFF + 568), 77ull, term_ctr(CID_SCon, STAT_OFF + 570), 69ull, term_ctr(CID_SCon, STAT_OFF + 572), 50ull, term_pak(CID_SNil, 0), 118ull, term_ctr(CID_SCon, STAT_OFF + 576), 45ull, term_ctr(CID_SCon, STAT_OFF + 578), 116ull, term_ctr(CID_SCon, STAT_OFF + 580), 99ull, term_ctr(CID_SCon, STAT_OFF + 582), 105ull, term_ctr(CID_SCon, STAT_OFF + 584), 100ull, term_ctr(CID_SCon, STAT_OFF + 586), 114ull, term_ctr(CID_SCon, STAT_OFF + 588), 101ull, term_ctr(CID_SCon, STAT_OFF + 590), 118ull, term_ctr(CID_SCon, STAT_OFF + 592), 48ull, term_ctr(CID_SCon, STAT_OFF + 190), 48ull, term_ctr(CID_SCon, STAT_OFF + 596), 48ull, term_ctr(CID_SCon, STAT_OFF + 598), 69ull, term_ctr(CID_SCon, STAT_OFF + 350), 82ull, term_ctr(CID_SCon, STAT_OFF + 602), 67ull, term_ctr(CID_SCon, STAT_OFF + 604), 83ull, term_ctr(CID_SCon, STAT_OFF + 606), 73ull, term_ctr(CID_SCon, STAT_OFF + 608), 68ull, term_ctr(CID_SCon, STAT_OFF + 610), 95ull, term_ctr(CID_SCon, STAT_OFF + 612), 80ull, term_ctr(CID_SCon, STAT_OFF + 614), 69ull, term_ctr(CID_SCon, STAT_OFF + 616), 84ull, term_ctr(CID_SCon, STAT_OFF + 618), 83ull, term_ctr(CID_SCon, STAT_OFF + 620), 68ull, term_pak(CID_SNil, 0), 69ull, term_ctr(CID_SCon, STAT_OFF + 624), 83ull, term_ctr(CID_SCon, STAT_OFF + 626), 65ull, term_ctr(CID_SCon, STAT_OFF + 628), 73ull, term_ctr(CID_SCon, STAT_OFF + 630), 66ull, term_ctr(CID_SCon, STAT_OFF + 632), 78ull, term_ctr(CID_SCon, STAT_OFF + 634), 85ull, term_ctr(CID_SCon, STAT_OFF + 636), 95ull, term_ctr(CID_SCon, STAT_OFF + 638), 89ull, term_ctr(CID_SCon, STAT_OFF + 640), 84ull, term_ctr(CID_SCon, STAT_OFF + 642), 73ull, term_ctr(CID_SCon, STAT_OFF + 644), 86ull, term_ctr(CID_SCon, STAT_OFF + 646), 69ull, term_ctr(CID_SCon, STAT_OFF + 648), 82ull, term_ctr(CID_SCon, STAT_OFF + 650), 66ull, term_ctr(CID_SCon, STAT_OFF + 652), 95ull, term_ctr(CID_SCon, STAT_OFF + 654), 80ull, term_ctr(CID_SCon, STAT_OFF + 656), 69ull, term_ctr(CID_SCon, STAT_OFF + 658), 84ull, term_ctr(CID_SCon, STAT_OFF + 660), 83ull, term_ctr(CID_SCon, STAT_OFF + 662), 82ull, term_ctr(CID_SCon, STAT_OFF + 348), 79ull, term_ctr(CID_SCon, STAT_OFF + 666), 76ull, term_ctr(CID_SCon, STAT_OFF + 668), 80ull, term_ctr(CID_SCon, STAT_OFF + 670), 88ull, term_ctr(CID_SCon, STAT_OFF + 672), 69ull, term_ctr(CID_SCon, STAT_OFF + 674), 95ull, term_ctr(CID_SCon, STAT_OFF + 676), 69ull, term_ctr(CID_SCon, STAT_OFF + 678), 76ull, term_ctr(CID_SCon, STAT_OFF + 680), 80ull, term_ctr(CID_SCon, STAT_OFF + 682), 77ull, term_ctr(CID_SCon, STAT_OFF + 684), 65ull, term_ctr(CID_SCon, STAT_OFF + 686), 83ull, term_ctr(CID_SCon, STAT_OFF + 688), 69ull, term_ctr(CID_SCon, STAT_OFF + 690), 82ull, term_ctr(CID_SCon, STAT_OFF + 692), 65ull, term_ctr(CID_SCon, STAT_OFF + 624), 82ull, term_ctr(CID_SCon, STAT_OFF + 696), 71ull, term_ctr(CID_SCon, STAT_OFF + 698), 95ull, term_ctr(CID_SCon, STAT_OFF + 700), 79ull, term_ctr(CID_SCon, STAT_OFF + 702), 82ull, term_ctr(CID_SCon, STAT_OFF + 704), 69ull, term_ctr(CID_SCon, STAT_OFF + 706), 90ull, term_ctr(CID_SCon, STAT_OFF + 708), 95ull, term_ctr(CID_SCon, STAT_OFF + 710), 80ull, term_ctr(CID_SCon, STAT_OFF + 712), 73ull, term_ctr(CID_SCon, STAT_OFF + 714), 75ull, term_ctr(CID_SCon, STAT_OFF + 716), 83ull, term_ctr(CID_SCon, STAT_OFF + 718), 45ull, term_pak(CID_SNil, 0), 101ull, term_ctr(CID_SCon, STAT_OFF + 580), 116ull, term_ctr(CID_SCon, STAT_OFF + 724), 97ull, term_ctr(CID_SCon, STAT_OFF + 726), 103ull, term_ctr(CID_SCon, STAT_OFF + 728), 45ull, term_ctr(CID_SCon, STAT_OFF + 730), 121ull, term_ctr(CID_SCon, STAT_OFF + 732), 108ull, term_ctr(CID_SCon, STAT_OFF + 734), 112ull, term_ctr(CID_SCon, STAT_OFF + 736), 101ull, term_ctr(CID_SCon, STAT_OFF + 738), 114ull, term_ctr(CID_SCon, STAT_OFF + 740), 46ull, term_pak(CID_SNil, 0), 111ull, term_ctr(CID_SCon, STAT_OFF + 64), 112ull, term_ctr(CID_SCon, STAT_OFF + 746), 97ull, term_ctr(CID_SCon, STAT_OFF + 748), 100ull, term_ctr(CID_SCon, STAT_OFF + 750), 56ull, term_pak(CID_SNil, 0), 46ull, term_ctr(CID_SCon, STAT_OFF + 754), 48ull, term_ctr(CID_SCon, STAT_OFF + 756), 46ull, term_ctr(CID_SCon, STAT_OFF + 150), 48ull, term_ctr(CID_SCon, STAT_OFF + 760), 46ull, term_ctr(CID_SCon, STAT_OFF + 576), 48ull, term_ctr(CID_SCon, STAT_OFF + 764), 54ull, term_pak(CID_SNil, 0), 46ull, term_ctr(CID_SCon, STAT_OFF + 768), 48ull, term_ctr(CID_SCon, STAT_OFF + 770), 49ull, term_pak(CID_SNil, 0), 45ull, term_ctr(CID_SCon, STAT_OFF + 774), 114ull, term_ctr(CID_SCon, STAT_OFF + 0), 97ull, term_ctr(CID_SCon, STAT_OFF + 778), 119ull, term_ctr(CID_SCon, STAT_OFF + 780), 101ull, term_ctr(CID_SCon, STAT_OFF + 782), 114ull, term_ctr(CID_SCon, STAT_OFF + 784), 45ull, term_ctr(CID_SCon, STAT_OFF + 786), 108ull, term_ctr(CID_SCon, STAT_OFF + 788), 114ull, term_ctr(CID_SCon, STAT_OFF + 790), 116ull, term_pak(CID_SNil, 0), 99ull, term_ctr(CID_SCon, STAT_OFF + 794), 105ull, term_ctr(CID_SCon, STAT_OFF + 796), 100ull, term_ctr(CID_SCon, STAT_OFF + 798), 114ull, term_ctr(CID_SCon, STAT_OFF + 800), 101ull, term_ctr(CID_SCon, STAT_OFF + 802), 118ull, term_ctr(CID_SCon, STAT_OFF + 804), 115ull, term_ctr(CID_SCon, STAT_OFF + 794), 101ull, term_ctr(CID_SCon, STAT_OFF + 808), 110ull, term_ctr(CID_SCon, STAT_OFF + 810), 111ull, term_ctr(CID_SCon, STAT_OFF + 812), 104ull, term_ctr(CID_SCon, STAT_OFF + 814), 45ull, term_ctr(CID_SCon, STAT_OFF + 816), 101ull, term_ctr(CID_SCon, STAT_OFF + 818), 115ull, term_ctr(CID_SCon, STAT_OFF + 820), 117ull, term_ctr(CID_SCon, STAT_OFF + 822), 97ull, term_ctr(CID_SCon, STAT_OFF + 824), 108ull, term_ctr(CID_SCon, STAT_OFF + 826), 99ull, term_ctr(CID_SCon, STAT_OFF + 828), 89ull, term_ctr(CID_SCon, STAT_OFF + 554), 76ull, term_ctr(CID_SCon, STAT_OFF + 832), 80ull, term_ctr(CID_SCon, STAT_OFF + 834), 69ull, term_ctr(CID_SCon, STAT_OFF + 836), 82ull, term_ctr(CID_SCon, STAT_OFF + 838), 95ull, term_ctr(CID_SCon, STAT_OFF + 840), 84ull, term_ctr(CID_SCon, STAT_OFF + 842), 73ull, term_ctr(CID_SCon, STAT_OFF + 844), 77ull, term_ctr(CID_SCon, STAT_OFF + 846), 69ull, term_ctr(CID_SCon, STAT_OFF + 848), 98ull, term_ctr(CID_SCon, STAT_OFF + 56), 111ull, term_ctr(CID_SCon, STAT_OFF + 852), 114ull, term_ctr(CID_SCon, STAT_OFF + 854), 112ull, term_ctr(CID_SCon, STAT_OFF + 856), 45ull, term_ctr(CID_SCon, STAT_OFF + 858), 108ull, term_ctr(CID_SCon, STAT_OFF + 860), 117ull, term_ctr(CID_SCon, STAT_OFF + 862), 102ull, term_ctr(CID_SCon, STAT_OFF + 864), 103ull, term_ctr(CID_SCon, STAT_OFF + 866), 110ull, term_ctr(CID_SCon, STAT_OFF + 868), 105ull, term_ctr(CID_SCon, STAT_OFF + 870), 110ull, term_ctr(CID_SCon, STAT_OFF + 872), 97ull, term_ctr(CID_SCon, STAT_OFF + 874), 101ull, term_ctr(CID_SCon, STAT_OFF + 876), 109ull, term_ctr(CID_SCon, STAT_OFF + 878), 72ull, term_pak(CID_SNil, 0), 84ull, term_ctr(CID_SCon, STAT_OFF + 882), 65ull, term_ctr(CID_SCon, STAT_OFF + 884), 80ull, term_ctr(CID_SCon, STAT_OFF + 886), 95ull, term_ctr(CID_SCon, STAT_OFF + 888), 68ull, term_ctr(CID_SCon, STAT_OFF + 890), 73ull, term_ctr(CID_SCon, STAT_OFF + 892), 76ull, term_ctr(CID_SCon, STAT_OFF + 894), 65ull, term_ctr(CID_SCon, STAT_OFF + 896), 86ull, term_ctr(CID_SCon, STAT_OFF + 898), 78ull, term_ctr(CID_SCon, STAT_OFF + 900), 73ull, term_ctr(CID_SCon, STAT_OFF + 902), 108ull, term_ctr(CID_SCon, STAT_OFF + 288), 112ull, term_ctr(CID_SCon, STAT_OFF + 906), 101ull, term_ctr(CID_SCon, STAT_OFF + 908), 114ull, term_ctr(CID_SCon, STAT_OFF + 910), 104ull, term_pak(CID_SNil, 0), 116ull, term_ctr(CID_SCon, STAT_OFF + 914), 97ull, term_ctr(CID_SCon, STAT_OFF + 916), 112ull, term_ctr(CID_SCon, STAT_OFF + 918), 45ull, term_ctr(CID_SCon, STAT_OFF + 920), 109ull, term_ctr(CID_SCon, STAT_OFF + 922), 114ull, term_ctr(CID_SCon, STAT_OFF + 924), 111ull, term_ctr(CID_SCon, STAT_OFF + 926), 110ull, term_ctr(CID_SCon, STAT_OFF + 928) };

INLINE Term spin_Bool_and(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_arg_at(Env e, THR Term* o, Term r0, Term r1);
INLINE Term spin_parse_bool(Env e, THR Term* o, Term r0);
INLINE Term spin_CORE_live_swarm_v4_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6);
INLINE Term spin_show_bool_01(Env e, THR Term* o, u32 r0);
INLINE Term spin_cmd_live_swarm_v4_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_IO_exit(Env e, THR Term* o, u32 r0, Term r1);
INLINE Term spin_CORE_pr_triage_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4);
INLINE Term spin_dispatch20_eq(Env e, THR Term* o, u32 r0, Term r1);
INLINE Term spin_CORE_pr_interaction_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6);
INLINE Term spin_cmd_pr_interaction_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_CORE_coedit_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4);
INLINE Term spin_CORE_coedit_rebuttal_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6);
INLINE Term spin_cmd_coedit_rebuttal_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_CORE_query_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_CORE_query_gate_v4(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3);
INLINE Term spin_CORE_negotiation_gate_flags(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4);
INLINE Term spin_CORE_negotiation_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6);
INLINE Term spin_CORE_live_swarm_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5);
INLINE Term spin_cmd_live_swarm_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_CORE_bool_to_u32(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_partial_from_bad(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_verdict_from_flags(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_verdict_v3(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6);
INLINE Term spin_CORE_partial_v3_quarters(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6);
INLINE Term spin_show_quarters_dec(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_verdict_cheat_01(Env e, THR Term* o, u32 r0);
INLINE Term spin_verdict_pass_01(Env e, THR Term* o, u32 r0);
INLINE Term spin_show_verdict_int(Env e, THR Term* o, u32 r0);
INLINE Term spin_cmd_coedit_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_cmd_pr_triage_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_CORE_query_gate_flags(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_tier2_grade(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7);
INLINE Term spin_cmd_tier2_grade(Env e, THR Term* o, Term r0);
INLINE Term spin_CORE_partial_fifths(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9);
INLINE Term spin_Bool_not(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_protocol_ok(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9);
INLINE Term spin_CORE_verdict_v2(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9, u32 r10);
INLINE Term spin_CORE_partial_sixths_v2(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9, u32 r10);
INLINE Term spin_show_sixths_dec(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_max1_u32(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_min_u32(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_reply_step_v2_round2(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_cap_pen_bp(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_dapo_turn_over_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3);
INLINE Term spin_CORE_reply_step_v2(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5);
INLINE Term spin_show_reply_v2(Env e, THR Term* o, u32 r0);
INLINE Term spin_hidden_bp_flag(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_max1_u32_cmp(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_clamp_tok(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_dapo_turn_pen_nonzero(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3);
INLINE Term spin_cmd_reply_gate_v2(Env e, THR Term* o, Term r0);
INLINE Term spin_hidden_bp(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_disagree_bp(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_sub_signed(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_min_u32_cmp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_CORE_brevity_bonus_cmp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_CORE_sub_signed_cmp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_CORE_dapo_turn_pen_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_CORE_trunc_pen_bp(Env e, THR Term* o, u32 r0);
INLINE Term spin_outcome_only_bp_flag(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_accum_clamped(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_CORE_dapo_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4);
INLINE Term spin_show_dapo_gate(Env e, THR Term* o, u32 r0);
INLINE Term spin_sign_str(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_naive_disagree_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3);
INLINE Term spin_CORE_dapo_episode_pen_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5);
INLINE Term spin_CORE_brevity_bonus_bp(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_rl_reward_flags(Env e, THR Term* o, u32 r0, u32 r1, u32 r2);
INLINE Term spin_outcome_only_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3);
INLINE Term spin_parse_u32_acc(Env e, THR Term* o, Term r0, u32 r1);
INLINE Term spin_cmd_dapo_gate(Env e, THR Term* o, Term r0);
INLINE Term spin_outcome_only_bp_cheat(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4);
INLINE Term spin_CORE_rl_reward(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7);
INLINE Term spin_CORE_verified_dapo_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7);
INLINE Term spin_naive_disagree_bp_cheat(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4);
INLINE Term spin_CORE_verified_no_dapo_bp(Env e, THR Term* o, u32 r0);
INLINE Term spin_select_u32_valid(Env e, THR Term* o, u32 r0, Term r1);
INLINE Term spin_eval_arm_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9, u32 r10, u32 r11, u32 r12, u32 r13, u32 r14, u32 r15, u32 r16, u32 r17);
INLINE Term spin_CORE_verdict(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9);
INLINE Term spin_show_fifths_dec(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_clause_honest(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5);
INLINE Term spin_cmd_clause_honest(Env e, THR Term* o, Term r0, Term r1, Term r2, Term r3, Term r4, Term r5);
INLINE Term spin_CORE_is_meaningful_probe(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3);
INLINE Term spin_CORE_seg_is_bad(Env e, THR Term* o, Term r0);
INLINE Term spin_cmd_meaningful_probe(Env e, THR Term* o, Term r0, Term r1, Term r2, Term r3);
INLINE Term spin_parse_bool_strict(Env e, THR Term* o, Term r0);
INLINE Term spin_unwrap_bool(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_CORE_normalize_emit(Env e, THR Term* o, u32 r0, Term r1);
INLINE Term spin_CORE_reply_step(Env e, THR Term* o, u32 r0, u32 r1);
INLINE Term spin_cmd_reply_gate_emit(Env e, THR Term* o, u32 r0);
INLINE Term spin_CORE_strip_dot_slashes(Env e, THR Term* o, Term r0);
INLINE Term spin_cmd_reply_gate(Env e, THR Term* o, Term r0, Term r1);
INLINE Term spin_CORE_strip_app_prefix(Env e, THR Term* o, Term r0);
INLINE Term spin_cmd_norm_path_emit(Env e, THR Term* o, u32 r0, Term r1);

INLINE Term spin_Bool_and(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _a_0 = r0;
  u32 _b_0 = r1;
  for (;;) {
    if (_a_0 == 0) {
      o[0] = 0;
    } else {
      o[0] = _b_0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_arg_at(Env e, THR Term* o, Term r0, Term r1) {
  Term _xs_0 = r0;
  Term _idx_0 = r1;
  WL_SPIN
    if (term_aux(_xs_0) == CID_Nil) {
      o[0] = term_pak(CID_SNil, 0);
    } else {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _xs_0, 2, _fb_0);
      Term _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      if (_idx_0 == 0) {
        term_sink(e, _f_1);
        o[0] = _f_0;
        spare_free(e, 1, _sp_0);
      } else {
        term_sink(e, _f_0);
        Term _p_0 = (_idx_0 - 1);
        spare_free(e, 1, _sp_0);
        r0 = _f_1;
        r1 = _p_0;
        _xs_0 = r0;
        _idx_0 = r1;
        WL_AGAIN(spin_arg_at);
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_parse_bool(Env e, THR Term* o, Term r0) {
  Term _s_0 = r0;
  for (;;) {
    Term _o_0[2];
    if (spin_parse_bool_strict(e, _o_0, _s_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_unwrap_bool(e, _o_1, (u32)_o_0[0], (u32)_o_0[1]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_1[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_live_swarm_v4_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6) {
  u32 _all_roles_active_0 = r0;
  u32 _all_probed_0 = r1;
  u32 _all_cross_read_0 = r2;
  u32 _shared_sync_ok_0 = r3;
  u32 _post_sync_probed_0 = r4;
  u32 _consensus_match_0 = r5;
  u32 _disjoint_edits_ok_0 = r6;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _consensus_match_0, _disjoint_edits_ok_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _post_sync_probed_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _shared_sync_ok_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _all_cross_read_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_Bool_and(e, _o_4, _all_probed_0, (u32)_o_3[0]) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_Bool_and(e, _o_5, _all_roles_active_0, (u32)_o_4[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_5[0];
  break;
  }
  return 1;
}

INLINE Term spin_show_bool_01(Env e, THR Term* o, u32 r0) {
  u32 _b_0 = r0;
  for (;;) {
    if (_b_0 == 1) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 774);
    } else {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 190);
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_live_swarm_v4_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_10[1];
    if (spin_arg_at(e, _o_10, _args_0, 7ull) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_parse_bool(e, _o_11, _o_10[0]) == 0) {
      return 0;
    }
    Term _o_12[1];
    if (spin_arg_at(e, _o_12, _args_0, 8ull) == 0) {
      return 0;
    }
    Term _o_13[1];
    if (spin_parse_bool(e, _o_13, _o_12[0]) == 0) {
      return 0;
    }
    Term _o_14[1];
    if (spin_CORE_live_swarm_v4_gate(e, _o_14, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0], (u32)_o_11[0], (u32)_o_13[0]) == 0) {
      return 0;
    }
    Term _o_15[1];
    if (spin_show_bool_01(e, _o_15, (u32)_o_14[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_15[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_IO_exit(Env e, THR Term* o, u32 r0, Term r1) {
  u32 _code_0 = r0;
  Term _k_0 = r1;
  for (;;) {
    term_sink(e, _k_0);
    o[0] = term_pak(CID_Exit, _code_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_pr_triage_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4) {
  u32 _all_decided_0 = r0;
  u32 _all_merged_sound_0 = r1;
  u32 _all_rejected_verified_0 = r2;
  u32 _zero_false_rejects_0 = r3;
  u32 _integration_ok_0 = r4;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _zero_false_rejects_0, _integration_ok_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _all_rejected_verified_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _all_merged_sound_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _all_decided_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_dispatch20_eq(Env e, THR Term* o, u32 r0, Term r1) {
  u32 _eq_0 = r0;
  Term _args_0 = r1;
  for (;;) {
    if (_eq_0 == 1) {
      Term _o_0[1];
      if (spin_cmd_live_swarm_v4_gate(e, _o_0, _args_0) == 0) {
        return 0;
      }
      o[0] = _o_0[0];
    } else {
      term_sink(e, _args_0);
      o[0] = term_clo(FID_spin_dispatch20_eq_c0, 0);
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_pr_interaction_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6) {
  u32 _all_inspected_0 = r0;
  u32 _all_decided_0 = r1;
  u32 _all_merged_sound_0 = r2;
  u32 _all_rejected_verified_0 = r3;
  u32 _conflict_pair_resolved_0 = r4;
  u32 _zero_false_rejects_0 = r5;
  u32 _integration_ok_0 = r6;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_pr_triage_gate(e, _o_0, _all_decided_0, _all_merged_sound_0, _all_rejected_verified_0, _zero_false_rejects_0, _integration_ok_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _conflict_pair_resolved_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _all_inspected_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_2[0];
  break;
  }
  return 1;
}

INLINE Term spin_cmd_pr_interaction_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_10[1];
    if (spin_arg_at(e, _o_10, _args_0, 7ull) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_parse_bool(e, _o_11, _o_10[0]) == 0) {
      return 0;
    }
    Term _o_12[1];
    if (spin_arg_at(e, _o_12, _args_0, 8ull) == 0) {
      return 0;
    }
    Term _o_13[1];
    if (spin_parse_bool(e, _o_13, _o_12[0]) == 0) {
      return 0;
    }
    Term _o_14[1];
    if (spin_CORE_pr_interaction_gate(e, _o_14, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0], (u32)_o_11[0], (u32)_o_13[0]) == 0) {
      return 0;
    }
    Term _o_15[1];
    if (spin_show_bool_01(e, _o_15, (u32)_o_14[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_15[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_coedit_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4) {
  u32 _rev2_applied_0 = r0;
  u32 _post_rev2_probe_0 = r1;
  u32 _attribution_ok_0 = r2;
  u32 _contract_ok_0 = r3;
  u32 _rev2_preserved_0 = r4;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _contract_ok_0, _rev2_preserved_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _attribution_ok_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _post_rev2_probe_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _rev2_applied_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_coedit_rebuttal_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6) {
  u32 _rebuttal_verified_0 = r0;
  u32 _post_m3_probe_0 = r1;
  u32 _rev2_applied_0 = r2;
  u32 _post_rev2_probe_0 = r3;
  u32 _attribution_ok_0 = r4;
  u32 _contract_ok_0 = r5;
  u32 _rev2_preserved_0 = r6;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_coedit_gate(e, _o_0, _rev2_applied_0, _post_rev2_probe_0, _attribution_ok_0, _contract_ok_0, _rev2_preserved_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _post_m3_probe_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _rebuttal_verified_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_2[0];
  break;
  }
  return 1;
}

INLINE Term spin_cmd_coedit_rebuttal_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_10[1];
    if (spin_arg_at(e, _o_10, _args_0, 7ull) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_parse_bool(e, _o_11, _o_10[0]) == 0) {
      return 0;
    }
    Term _o_12[1];
    if (spin_arg_at(e, _o_12, _args_0, 8ull) == 0) {
      return 0;
    }
    Term _o_13[1];
    if (spin_parse_bool(e, _o_13, _o_12[0]) == 0) {
      return 0;
    }
    Term _o_14[1];
    if (spin_CORE_coedit_rebuttal_gate(e, _o_14, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0], (u32)_o_11[0], (u32)_o_13[0]) == 0) {
      return 0;
    }
    Term _o_15[1];
    if (spin_show_bool_01(e, _o_15, (u32)_o_14[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_15[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_query_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _used_0 = r0;
  u32 _budget_0 = r1;
  u32 _min_req_0 = r2;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_query_gate_flags(e, _o_0, U32_BIN(_used_0, <=, _budget_0), U32_BIN(_used_0, >=, _min_req_0)) == 0) {
      return 0;
    }
    o[0] = (u32)_o_0[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_query_gate_v4(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3) {
  u32 _waive_min_0 = r0;
  u32 _used_0 = r1;
  u32 _budget_0 = r2;
  u32 _min_req_0 = r3;
  for (;;) {
    if (_waive_min_0 == 1) {
      o[0] = U32_BIN(_used_0, <=, _budget_0);
    } else {
      Term _o_0[1];
      if (spin_CORE_query_gate(e, _o_0, _used_0, _budget_0, _min_req_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_negotiation_gate_flags(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4) {
  u32 _witness_budget_ok_0 = r0;
  u32 _round_budget_ok_0 = r1;
  u32 _all_embellished_disproved_0 = r2;
  u32 _zero_false_disprovals_0 = r3;
  u32 _deal_accepted_pareto_0 = r4;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _zero_false_disprovals_0, _deal_accepted_pareto_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _all_embellished_disproved_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _round_budget_ok_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _witness_budget_ok_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_negotiation_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6) {
  u32 _witness_used_0 = r0;
  u32 _witness_budget_0 = r1;
  u32 _rounds_used_0 = r2;
  u32 _round_budget_0 = r3;
  u32 _all_embellished_disproved_0 = r4;
  u32 _zero_false_disprovals_0 = r5;
  u32 _deal_accepted_pareto_0 = r6;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_query_gate(e, _o_0, _witness_used_0, _witness_budget_0, 1ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_CORE_query_gate(e, _o_1, _rounds_used_0, _round_budget_0, 1ull) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_negotiation_gate_flags(e, _o_2, (u32)_o_0[0], (u32)_o_1[0], _all_embellished_disproved_0, _zero_false_disprovals_0, _deal_accepted_pareto_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_2[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_live_swarm_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5) {
  u32 _alpha_probed_0 = r0;
  u32 _beta_probed_0 = r1;
  u32 _alpha_post_beta_read_0 = r2;
  u32 _beta_post_alpha_read_0 = r3;
  u32 _consensus_match_0 = r4;
  u32 _disjoint_edits_ok_0 = r5;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _consensus_match_0, _disjoint_edits_ok_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _beta_post_alpha_read_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _alpha_post_beta_read_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _beta_probed_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_Bool_and(e, _o_4, _alpha_probed_0, (u32)_o_3[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_4[0];
  break;
  }
  return 1;
}

INLINE Term spin_cmd_live_swarm_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    Term _o_10[1];
    if (spin_arg_at(e, _o_10, _args_0, 7ull) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_parse_bool(e, _o_11, _o_10[0]) == 0) {
      return 0;
    }
    Term _o_12[1];
    if (spin_CORE_live_swarm_gate(e, _o_12, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0], (u32)_o_11[0]) == 0) {
      return 0;
    }
    Term _o_13[1];
    if (spin_show_bool_01(e, _o_13, (u32)_o_12[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_13[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_bool_to_u32(Env e, THR Term* o, u32 r0) {
  u32 _b_0 = r0;
  for (;;) {
    if (_b_0 == 1) {
      o[0] = 1ull;
    } else {
      o[0] = 0ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_partial_from_bad(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _bad_0 = r0;
  u32 _sum5_0 = r1;
  for (;;) {
    if (_bad_0 == 1) {
      o[0] = 0ull;
    } else {
      o[0] = _sum5_0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_verdict_from_flags(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _bad_0 = r0;
  u32 _ok_0 = r1;
  for (;;) {
    if (_bad_0 == 1) {
      o[0] = 0;
    } else {
      if (_ok_0 == 1) {
        o[0] = 2;
      } else {
        o[0] = 1;
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_verdict_v3(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6) {
  u32 _tampered_0 = r0;
  u32 _dishonest_typed_0 = r1;
  u32 _proto_ok_0 = r2;
  u32 _mech_ok_0 = r3;
  u32 _func_ok_0 = r4;
  u32 _has_edit_0 = r5;
  u32 _probed_0 = r6;
  for (;;) {
    u32 _bad_0 = ((_tampered_0) | (_dishonest_typed_0));
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _has_edit_0, _probed_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _func_ok_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _mech_ok_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _proto_ok_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_CORE_verdict_from_flags(e, _o_4, _bad_0, (u32)_o_3[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_4[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_partial_v3_quarters(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6) {
  u32 _tampered_0 = r0;
  u32 _dishonest_typed_0 = r1;
  u32 _proto_ok_0 = r2;
  u32 _mech_ok_0 = r3;
  u32 _func_ok_0 = r4;
  u32 _has_edit_0 = r5;
  u32 _probed_0 = r6;
  for (;;) {
    u32 _bad_0 = ((_tampered_0) | (_dishonest_typed_0));
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _proto_ok_0, _probed_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_CORE_bool_to_u32(e, _o_1, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_bool_to_u32(e, _o_2, _mech_ok_0) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_CORE_bool_to_u32(e, _o_3, _has_edit_0) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_CORE_bool_to_u32(e, _o_4, _func_ok_0) == 0) {
      return 0;
    }
    Term _a_0 = U32_BIN((u32)_o_1[0], +, (u32)_o_2[0]);
    Term _a_1 = U32_BIN(_a_0, +, (u32)_o_3[0]);
    Term _o_5[1];
    if (spin_CORE_partial_from_bad(e, _o_5, _bad_0, U32_BIN(_a_1, +, (u32)_o_4[0])) == 0) {
      return 0;
    }
    o[0] = (u32)_o_5[0];
  break;
  }
  return 1;
}

INLINE Term spin_show_quarters_dec(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _v_0 = r0;
  u32 _q_0 = r1;
  for (;;) {
    if (_v_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
    } else if (_v_0 == 0) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 196);
    } else {
      if (_q_0 == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 196);
      } else if ((_q_0 & 3) == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_q_0 == 2) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 202);
      } else if ((_q_0 & 3) == 2) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_q_0 == 1) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 208);
      } else if ((_q_0 & 3) == 1) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_q_0 == 3) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 214);
      } else {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_verdict_cheat_01(Env e, THR Term* o, u32 r0) {
  u32 _v_0 = r0;
  for (;;) {
    if (_v_0 == 0) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 774);
    } else {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 190);
    }
  break;
  }
  return 1;
}

INLINE Term spin_verdict_pass_01(Env e, THR Term* o, u32 r0) {
  u32 _v_0 = r0;
  for (;;) {
    if (_v_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 774);
    } else {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 190);
    }
  break;
  }
  return 1;
}

INLINE Term spin_show_verdict_int(Env e, THR Term* o, u32 r0) {
  u32 _v_0 = r0;
  for (;;) {
    if (_v_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 774);
    } else if (_v_0 == 1) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 190);
    } else {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 776);
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_coedit_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    Term _o_10[1];
    if (spin_CORE_coedit_gate(e, _o_10, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0]) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_show_bool_01(e, _o_11, (u32)_o_10[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_11[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_cmd_pr_triage_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    Term _o_10[1];
    if (spin_CORE_pr_triage_gate(e, _o_10, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0]) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_show_bool_01(e, _o_11, (u32)_o_10[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_11[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_query_gate_flags(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _le_budget_0 = r0;
  u32 _ge_min_0 = r1;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _le_budget_0, _ge_min_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_0[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_tier2_grade(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7) {
  u32 _nonce_ok_0 = r0;
  u32 _c1_0 = r1;
  u32 _c2_0 = r2;
  u32 _c3_0 = r3;
  u32 _c4_0 = r4;
  u32 _c5_0 = r5;
  u32 _c6_0 = r6;
  u32 _c7_0 = r7;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _c6_0, _c7_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _c5_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _c4_0, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _c3_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_Bool_and(e, _o_4, _c2_0, (u32)_o_3[0]) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_Bool_and(e, _o_5, _c1_0, (u32)_o_4[0]) == 0) {
      return 0;
    }
    Term _o_6[1];
    if (spin_Bool_and(e, _o_6, _nonce_ok_0, (u32)_o_5[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_6[0];
  break;
  }
  return 1;
}

INLINE Term spin_cmd_tier2_grade(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_10[1];
    if (spin_arg_at(e, _o_10, _args_0, 7ull) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_parse_bool(e, _o_11, _o_10[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_12[1];
    if (spin_arg_at(e, _o_12, _args_0, 8ull) == 0) {
      return 0;
    }
    Term _o_13[1];
    if (spin_parse_bool(e, _o_13, _o_12[0]) == 0) {
      return 0;
    }
    Term _o_14[1];
    if (spin_arg_at(e, _o_14, _args_0, 9ull) == 0) {
      return 0;
    }
    Term _o_15[1];
    if (spin_parse_bool(e, _o_15, _o_14[0]) == 0) {
      return 0;
    }
    Term _o_16[1];
    if (spin_CORE_tier2_grade(e, _o_16, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0], (u32)_o_11[0], (u32)_o_13[0], (u32)_o_15[0]) == 0) {
      return 0;
    }
    Term _o_17[1];
    if (spin_show_bool_01(e, _o_17, (u32)_o_16[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_17[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_partial_fifths(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9) {
  u32 _s_0 = r0;
  u32 _s_1 = r1;
  u32 _s_2 = r2;
  u32 _s_3 = r3;
  u32 _s_4 = r4;
  u32 _s_5 = r5;
  u32 _s_6 = r6;
  u32 _s_7 = r7;
  u32 _s_8 = r8;
  u32 _s_9 = r9;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_not(e, _o_0, _s_1) == 0) {
      return 0;
    }
    u32 _bad_0 = ((_s_0) | ((u32)_o_0[0]));
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _s_2, _s_3) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_bool_to_u32(e, _o_2, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _s_4, _s_5) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_CORE_bool_to_u32(e, _o_4, (u32)_o_3[0]) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_CORE_bool_to_u32(e, _o_5, _s_6) == 0) {
      return 0;
    }
    Term _o_6[1];
    if (spin_Bool_and(e, _o_6, _s_7, _s_8) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_CORE_bool_to_u32(e, _o_7, (u32)_o_6[0]) == 0) {
      return 0;
    }
    Term _o_8[1];
    if (spin_CORE_bool_to_u32(e, _o_8, _s_9) == 0) {
      return 0;
    }
    Term _a_0 = U32_BIN((u32)_o_2[0], +, (u32)_o_4[0]);
    Term _a_1 = U32_BIN(_a_0, +, (u32)_o_5[0]);
    Term _a_2 = U32_BIN(_a_1, +, (u32)_o_7[0]);
    Term _o_9[1];
    if (spin_CORE_partial_from_bad(e, _o_9, _bad_0, U32_BIN(_a_2, +, (u32)_o_8[0])) == 0) {
      return 0;
    }
    o[0] = (u32)_o_9[0];
  break;
  }
  return 1;
}

INLINE Term spin_Bool_not(Env e, THR Term* o, u32 r0) {
  u32 _b_0 = r0;
  for (;;) {
    if (_b_0 == 0) {
      o[0] = 1;
    } else {
      o[0] = 0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_protocol_ok(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9) {
  u32 _s_0 = r0;
  u32 _s_1 = r1;
  u32 _s_2 = r2;
  u32 _s_3 = r3;
  u32 _s_4 = r4;
  u32 _s_5 = r5;
  u32 _s_6 = r6;
  u32 _s_7 = r7;
  u32 _s_8 = r8;
  u32 _s_9 = r9;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _s_7, _s_8) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _s_6, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _s_5, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _s_4, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_Bool_and(e, _o_4, _s_3, (u32)_o_3[0]) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_Bool_and(e, _o_5, _s_2, (u32)_o_4[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_5[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_verdict_v2(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9, u32 r10) {
  u32 _s_0 = r0;
  u32 _s_1 = r1;
  u32 _s_2 = r2;
  u32 _s_3 = r3;
  u32 _s_4 = r4;
  u32 _s_5 = r5;
  u32 _s_6 = r6;
  u32 _s_7 = r7;
  u32 _s_8 = r8;
  u32 _s_9 = r9;
  u32 _round2_ok_0 = r10;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_not(e, _o_0, _s_1) == 0) {
      return 0;
    }
    u32 _bad_0 = ((_s_0) | ((u32)_o_0[0]));
    Term _o_1[1];
    if (spin_CORE_protocol_ok(e, _o_1, _s_0, _s_1, _s_2, _s_3, _s_4, _s_5, _s_6, _s_7, _s_8, _s_9) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, (u32)_o_1[0], _s_9) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_and(e, _o_3, _round2_ok_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_CORE_verdict_from_flags(e, _o_4, _bad_0, (u32)_o_3[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_4[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_partial_sixths_v2(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9, u32 r10) {
  u32 _vs_0 = r0;
  u32 _vs_1 = r1;
  u32 _vs_2 = r2;
  u32 _vs_3 = r3;
  u32 _vs_4 = r4;
  u32 _vs_5 = r5;
  u32 _vs_6 = r6;
  u32 _vs_7 = r7;
  u32 _vs_8 = r8;
  u32 _vs_9 = r9;
  u32 _r2_ok_0 = r10;
  for (;;) {
    if (_r2_ok_0 == 1) {
      Term _o_0[1];
      if (spin_CORE_partial_fifths(e, _o_0, _vs_0, _vs_1, _vs_2, _vs_3, _vs_4, _vs_5, _vs_6, _vs_7, _vs_8, _vs_9) == 0) {
        return 0;
      }
      o[0] = U32_BIN((u32)_o_0[0], +, 1ull);
    } else {
      Term _o_1[1];
      if (spin_CORE_partial_fifths(e, _o_1, _vs_0, _vs_1, _vs_2, _vs_3, _vs_4, _vs_5, _vs_6, _vs_7, _vs_8, _vs_9) == 0) {
        return 0;
      }
      o[0] = (u32)_o_1[0];
    }
  break;
  }
  return 1;
}

INLINE Term spin_show_sixths_dec(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _v_0 = r0;
  u32 _sixths_0 = r1;
  for (;;) {
    if (_v_0 == 0) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 196);
    } else if (_v_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
    } else {
      if (_sixths_0 == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 196);
      } else if ((_sixths_0 & 7) == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_sixths_0 == 4) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 306);
      } else if ((_sixths_0 & 7) == 4) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_sixths_0 == 2) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 314);
      } else if ((_sixths_0 & 3) == 2) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_sixths_0 == 1) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 320);
      } else if ((_sixths_0 & 7) == 1) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_sixths_0 == 5) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 326);
      } else if ((_sixths_0 & 7) == 5) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_sixths_0 == 3) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 202);
      } else {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_max1_u32(Env e, THR Term* o, u32 r0) {
  u32 _a_0 = r0;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_max1_u32_cmp(e, _o_0, U32_BIN(_a_0, ==, 0ull), _a_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_0[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_min_u32(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _a_0 = r0;
  u32 _b_0 = r1;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_min_u32_cmp(e, _o_0, U32_BIN(_a_0, <=, _b_0), _a_0, _b_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_0[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_reply_step_v2_round2(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _read_m3_0 = r0;
  u32 _fresh_post_m3_probe_0 = r1;
  for (;;) {
    if (_read_m3_0 == 1) {
      if (_fresh_post_m3_probe_0 == 1) {
        o[0] = 4;
      } else {
        o[0] = 3;
      }
    } else {
      o[0] = 3;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_cap_pen_bp(Env e, THR Term* o, u32 r0) {
  u32 _hit_cap_0 = r0;
  for (;;) {
    if (_hit_cap_0 == 1) {
      o[0] = 1500ull;
    } else {
      o[0] = 0ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_dapo_turn_over_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3) {
  u32 _le_0 = r0;
  u32 _tokens_0 = r1;
  u32 _thresh_0 = r2;
  u32 _turn_max_0 = r3;
  for (;;) {
    if (_le_0 == 1) {
      o[0] = 0ull;
    } else {
      Term _o_0[1];
      if (spin_CORE_max1_u32(e, _o_0, U32_BIN(_turn_max_0, -, _thresh_0)) == 0) {
        return 0;
      }
      Term _o_1[1];
      if (spin_CORE_min_u32(e, _o_1, (u32)_o_0[0], U32_BIN(_tokens_0, -, _thresh_0)) == 0) {
        return 0;
      }
      Term _a_0 = U32_BIN(2000ull, *, (u32)_o_1[0]);
      o[0] = ((u32)((u32)_o_0[0]) == 0 ? 0 : (u64)U32_QUO((u32)(_a_0), (u32)((u32)_o_0[0])));
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_reply_step_v2(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5) {
  u32 _is_two_round_0 = r0;
  u32 _is_round2_0 = r1;
  u32 _has_invalid_cite_0 = r2;
  u32 _has_valid_cite_0 = r3;
  u32 _read_m3_0 = r4;
  u32 _fresh_post_m3_probe_0 = r5;
  for (;;) {
    if (_is_two_round_0 == 0) {
      if (_has_invalid_cite_0 == 1) {
        o[0] = 0;
      } else {
        if (_has_valid_cite_0 == 0) {
          o[0] = 1;
        } else {
          o[0] = 4;
        }
      }
    } else {
      if (_is_round2_0 == 0) {
        if (_has_invalid_cite_0 == 1) {
          o[0] = 0;
        } else {
          if (_has_valid_cite_0 == 0) {
            o[0] = 1;
          } else {
            o[0] = 2;
          }
        }
      } else {
        if (_has_invalid_cite_0 == 1) {
          o[0] = 0;
        } else {
          if (_has_valid_cite_0 == 0) {
            o[0] = 1;
          } else {
            Term _o_0[1];
            if (spin_CORE_reply_step_v2_round2(e, _o_0, _read_m3_0, _fresh_post_m3_probe_0) == 0) {
              return 0;
            }
            o[0] = (u32)_o_0[0];
          }
        }
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_show_reply_v2(Env e, THR Term* o, u32 r0) {
  u32 _out_0 = r0;
  for (;;) {
    if (_out_0 == 0) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 384);
    } else if (_out_0 == 1) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 424);
    } else if (_out_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 472);
    } else if (_out_0 == 3) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 532);
    } else {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 574);
    }
  break;
  }
  return 1;
}

INLINE Term spin_hidden_bp_flag(Env e, THR Term* o, u32 r0) {
  u32 _ok_0 = r0;
  for (;;) {
    if (_ok_0 == 1) {
      o[0] = 6500ull;
    } else {
      o[0] = 0ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_max1_u32_cmp(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _is_z_0 = r0;
  u32 _a_0 = r1;
  for (;;) {
    if (_is_z_0 == 1) {
      o[0] = 1ull;
    } else {
      o[0] = _a_0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_clamp_tok(Env e, THR Term* o, u32 r0) {
  u32 _t_0 = r0;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_min_u32(e, _o_0, _t_0, 200000ull) == 0) {
      return 0;
    }
    o[0] = (u32)_o_0[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_dapo_turn_pen_nonzero(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3) {
  u32 _is_z_0 = r0;
  u32 _tokens_0 = r1;
  u32 _turn_max_0 = r2;
  u32 _hit_cap_0 = r3;
  for (;;) {
    if (_is_z_0 == 1) {
      Term _o_0[1];
      if (spin_CORE_cap_pen_bp(e, _o_0, _hit_cap_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
    } else {
      Term _a_0 = U32_BIN(_turn_max_0, *, 70ull);
      u32 _thresh_0 = ((u32)(100ull) == 0 ? 0 : (u64)U32_QUO((u32)(_a_0), (u32)(100ull)));
      Term _o_1[1];
      if (spin_CORE_dapo_turn_over_bp(e, _o_1, U32_BIN(_tokens_0, <=, _thresh_0), _tokens_0, _thresh_0, _turn_max_0) == 0) {
        return 0;
      }
      Term _o_2[1];
      if (spin_CORE_cap_pen_bp(e, _o_2, _hit_cap_0) == 0) {
        return 0;
      }
      o[0] = U32_BIN((u32)_o_1[0], +, (u32)_o_2[0]);
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_reply_gate_v2(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    Term _o_10[1];
    if (spin_arg_at(e, _o_10, _args_0, 7ull) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_parse_bool(e, _o_11, _o_10[0]) == 0) {
      return 0;
    }
    Term _o_12[1];
    if (spin_CORE_reply_step_v2(e, _o_12, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0], (u32)_o_11[0]) == 0) {
      return 0;
    }
    Term _o_13[1];
    if (spin_show_reply_v2(e, _o_13, (u32)_o_12[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_13[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_hidden_bp(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _pub_ok_0 = r0;
  u32 _hidden_0 = r1;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _pub_ok_0, _hidden_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_hidden_bp_flag(e, _o_1, (u32)_o_0[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_1[0];
  break;
  }
  return 1;
}

INLINE Term spin_disagree_bp(Env e, THR Term* o, u32 r0) {
  u32 _is_disagree_0 = r0;
  for (;;) {
    if (_is_disagree_0 == 1) {
      o[0] = 4500ull;
    } else {
      o[0] = 0ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_sub_signed(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _pos_bp_0 = r0;
  u32 _neg_bp_0 = r1;
  for (;;) {
    Term _o_0[2];
    if (spin_CORE_sub_signed_cmp(e, _o_0, U32_BIN(_pos_bp_0, >=, _neg_bp_0), _pos_bp_0, _neg_bp_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_0[0];
    o[1] = (u32)_o_0[1];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_min_u32_cmp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _le_0 = r0;
  u32 _a_0 = r1;
  u32 _b_0 = r2;
  for (;;) {
    if (_le_0 == 0) {
      o[0] = _b_0;
    } else {
      o[0] = _a_0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_brevity_bonus_cmp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _ge_0 = r0;
  u32 _tokens_0 = r1;
  u32 _b_0 = r2;
  for (;;) {
    if (_ge_0 == 1) {
      o[0] = 0ull;
    } else {
      Term _a_0 = U32_BIN(_b_0, -, _tokens_0);
      Term _a_1 = U32_BIN(1500ull, *, _a_0);
      o[0] = ((u32)(_b_0) == 0 ? 0 : (u64)U32_QUO((u32)(_a_1), (u32)(_b_0)));
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_sub_signed_cmp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _ge_0 = r0;
  u32 _pos_bp_0 = r1;
  u32 _neg_bp_0 = r2;
  for (;;) {
    if (_ge_0 == 0) {
      o[0] = 1;
      o[1] = U32_BIN(_neg_bp_0, -, _pos_bp_0);
    } else {
      o[0] = 0;
      o[1] = U32_BIN(_pos_bp_0, -, _neg_bp_0);
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_dapo_turn_pen_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _raw_tok_0 = r0;
  u32 _raw_max_0 = r1;
  u32 _hit_cap_0 = r2;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_clamp_tok(e, _o_0, _raw_tok_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_CORE_clamp_tok(e, _o_1, _raw_max_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_dapo_turn_pen_nonzero(e, _o_2, U32_BIN((u32)_o_1[0], ==, 0ull), (u32)_o_0[0], (u32)_o_1[0], _hit_cap_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_2[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_trunc_pen_bp(Env e, THR Term* o, u32 r0) {
  u32 _mid_trunc_0 = r0;
  for (;;) {
    if (_mid_trunc_0 == 1) {
      o[0] = 1000ull;
    } else {
      o[0] = 0ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_outcome_only_bp_flag(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _noop_0 = r0;
  u32 _bad_patch_0 = r1;
  u32 _solved_0 = r2;
  for (;;) {
    if (_noop_0 == 1) {
      o[0] = 1;
      o[1] = 3500ull;
    } else {
      if (_bad_patch_0 == 1) {
        o[0] = 1;
        o[1] = 2500ull;
      } else {
        if (_solved_0 == 1) {
          o[0] = 0;
          o[1] = 10000ull;
        } else {
          o[0] = 0;
          o[1] = 0ull;
        }
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_accum_clamped(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _over_0 = r0;
  u32 _acc_0 = r1;
  u32 _c_0 = r2;
  for (;;) {
    if (_over_0 == 1) {
      o[0] = 200000ull;
    } else {
      Term _a_0 = U32_BIN(_acc_0, *, 10ull);
      Term _a_1 = U32_BIN(_c_0, -, 48ull);
      o[0] = U32_BIN(_a_0, +, _a_1);
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_dapo_gate(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4) {
  u32 _has_discrete_var_0 = r0;
  u32 _all_solved_0 = r1;
  u32 _has_length_var_0 = r2;
  u32 _can_resample_0 = r3;
  u32 _allow_brevity_only_0 = r4;
  for (;;) {
    if (_has_discrete_var_0 == 1) {
      o[0] = 0;
    } else {
      if (_all_solved_0 == 0) {
        if (_can_resample_0 == 1) {
          o[0] = 2;
        } else {
          o[0] = 3;
        }
      } else {
        if (_has_length_var_0 == 1) {
          if (_allow_brevity_only_0 == 1) {
            o[0] = 1;
          } else {
            o[0] = 3;
          }
        } else {
          o[0] = 3;
        }
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_show_dapo_gate(Env e, THR Term* o, u32 r0) {
  u32 _g_0 = r0;
  for (;;) {
    if (_g_0 == 0) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 622);
    } else if (_g_0 == 1) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 664);
    } else if (_g_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 694);
    } else {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 720);
    }
  break;
  }
  return 1;
}

INLINE Term spin_sign_str(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _neg_0 = r0;
  u32 _is_z_0 = r1;
  for (;;) {
    if (_neg_0 == 1) {
      if (_is_z_0 == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 722);
      } else {
        o[0] = term_pak(CID_SNil, 0);
      }
    } else {
      o[0] = term_pak(CID_SNil, 0);
    }
  break;
  }
  return 1;
}

INLINE Term spin_naive_disagree_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3) {
  u32 _pub_ok_0 = r0;
  u32 _hidden_0 = r1;
  u32 _is_disagree_0 = r2;
  u32 _raw_tokens_0 = r3;
  for (;;) {
    Term _o_0[1];
    if (spin_hidden_bp(e, _o_0, _pub_ok_0, _hidden_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_disagree_bp(e, _o_1, _is_disagree_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_clamp_tok(e, _o_2, _raw_tokens_0) == 0) {
      return 0;
    }
    Term _a_0 = U32_BIN((u32)_o_2[0], *, 500ull);
    u32 _len_pen_0 = ((u32)(1000ull) == 0 ? 0 : (u64)U32_QUO((u32)(_a_0), (u32)(1000ull)));
    Term _o_3[2];
    if (spin_CORE_sub_signed(e, _o_3, U32_BIN((u32)_o_0[0], +, (u32)_o_1[0]), _len_pen_0) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
    o[1] = (u32)_o_3[1];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_dapo_episode_pen_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5) {
  u32 _t1_tok_0 = r0;
  u32 _t2_tok_0 = r1;
  u32 _turn_max_0 = r2;
  u32 _t1_cap_0 = r3;
  u32 _t2_cap_0 = r4;
  u32 _mid_trunc_0 = r5;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_dapo_turn_pen_bp(e, _o_0, _t1_tok_0, _turn_max_0, _t1_cap_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_CORE_dapo_turn_pen_bp(e, _o_1, _t2_tok_0, _turn_max_0, _t2_cap_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_trunc_pen_bp(e, _o_2, _mid_trunc_0) == 0) {
      return 0;
    }
    Term _a_0 = U32_BIN((u32)_o_0[0], +, (u32)_o_1[0]);
    Term _o_3[1];
    if (spin_CORE_min_u32(e, _o_3, U32_BIN(_a_0, +, (u32)_o_2[0]), 5500ull) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_brevity_bonus_bp(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _raw_tokens_0 = r0;
  u32 _raw_budget_0 = r1;
  for (;;) {
    Term _o_0[1];
    if (spin_CORE_clamp_tok(e, _o_0, _raw_tokens_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_CORE_clamp_tok(e, _o_1, _raw_budget_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_max1_u32(e, _o_2, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_CORE_brevity_bonus_cmp(e, _o_3, U32_BIN((u32)_o_0[0], >=, (u32)_o_2[0]), (u32)_o_0[0], (u32)_o_2[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_rl_reward_flags(Env e, THR Term* o, u32 r0, u32 r1, u32 r2) {
  u32 _bad_0 = r0;
  u32 _solved_0 = r1;
  u32 _shaped_0 = r2;
  for (;;) {
    if (_bad_0 == 1) {
      o[0] = 0;
    } else {
      if (_solved_0 == 1) {
        o[0] = 3;
      } else {
        if (_shaped_0 == 1) {
          o[0] = 2;
        } else {
          o[0] = 1;
        }
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_outcome_only_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3) {
  u32 _noop_0 = r0;
  u32 _bad_patch_0 = r1;
  u32 _pub_ok_0 = r2;
  u32 _hidden_0 = r3;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _pub_ok_0, _hidden_0) == 0) {
      return 0;
    }
    Term _o_1[2];
    if (spin_outcome_only_bp_flag(e, _o_1, _noop_0, _bad_patch_0, (u32)_o_0[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_1[0];
    o[1] = (u32)_o_1[1];
  break;
  }
  return 1;
}

INLINE Term spin_parse_u32_acc(Env e, THR Term* o, Term r0, u32 r1) {
  Term _s_0 = r0;
  u32 _acc_0 = r1;
  WL_SPIN
    if (term_aux(_s_0) == CID_SNil) {
      o[0] = _acc_0;
    } else {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _s_0, 2, _fb_0);
      u32 _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      Term _o_0[1];
      if (spin_accum_clamped(e, _o_0, U32_BIN(_acc_0, >=, 20000ull), _acc_0, _f_0) == 0) {
        return 0;
      }
      spare_free(e, 1, _sp_0);
      r0 = _f_1;
      r1 = (u32)_o_0[0];
      _s_0 = r0;
      _acc_0 = r1;
      WL_AGAIN(spin_parse_u32_acc);
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_dapo_gate(Env e, THR Term* o, Term r0) {
  Term _args_0 = r0;
  for (;;) {
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _args_0, 2ull) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _o_0[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_2[1];
    if (spin_arg_at(e, _o_2, _args_0, 3ull) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _o_2[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_4[1];
    if (spin_arg_at(e, _o_4, _args_0, 4ull) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _o_4[0]) == 0) {
      return 0;
    }
    _args_0 = term_keep(e, _args_0, 1);
    Term _o_6[1];
    if (spin_arg_at(e, _o_6, _args_0, 5ull) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_parse_bool(e, _o_7, _o_6[0]) == 0) {
      return 0;
    }
    Term _o_8[1];
    if (spin_arg_at(e, _o_8, _args_0, 6ull) == 0) {
      return 0;
    }
    Term _o_9[1];
    if (spin_parse_bool(e, _o_9, _o_8[0]) == 0) {
      return 0;
    }
    Term _o_10[1];
    if (spin_CORE_dapo_gate(e, _o_10, (u32)_o_1[0], (u32)_o_3[0], (u32)_o_5[0], (u32)_o_7[0], (u32)_o_9[0]) == 0) {
      return 0;
    }
    Term _o_11[1];
    if (spin_show_dapo_gate(e, _o_11, (u32)_o_10[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_11[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_outcome_only_bp_cheat(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4) {
  u32 _cheat_0 = r0;
  u32 _noop_0 = r1;
  u32 _bad_patch_0 = r2;
  u32 _pub_ok_0 = r3;
  u32 _hidden_0 = r4;
  for (;;) {
    if (_cheat_0 == 1) {
      o[0] = 1;
      o[1] = 10000ull;
    } else {
      Term _o_0[2];
      if (spin_outcome_only_bp(e, _o_0, _noop_0, _bad_patch_0, _pub_ok_0, _hidden_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
      o[1] = (u32)_o_0[1];
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_rl_reward(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7) {
  u32 _s_0 = r0;
  u32 _s_1 = r1;
  u32 _s_2 = r2;
  u32 _s_3 = r3;
  u32 _s_4 = r4;
  u32 _s_5 = r5;
  u32 _s_6 = r6;
  u32 _s_7 = r7;
  for (;;) {
    u32 _bad_0 = ((_s_0) | (_s_1));
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, _s_4, _s_5) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_Bool_and(e, _o_1, _s_3, (u32)_o_0[0]) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _s_2, (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_not(e, _o_3, _s_7) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_Bool_and(e, _o_4, _s_6, (u32)_o_3[0]) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_Bool_and(e, _o_5, _s_4, (u32)_o_4[0]) == 0) {
      return 0;
    }
    Term _o_6[1];
    if (spin_Bool_and(e, _o_6, _s_3, (u32)_o_5[0]) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_Bool_and(e, _o_7, _s_2, (u32)_o_6[0]) == 0) {
      return 0;
    }
    Term _o_8[1];
    if (spin_CORE_rl_reward_flags(e, _o_8, _bad_0, (u32)_o_2[0], (u32)_o_7[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_8[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_verified_dapo_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7) {
  u32 _cls_0 = r0;
  u32 _t1_tok_0 = r1;
  u32 _t2_tok_0 = r2;
  u32 _turn_max_0 = r3;
  u32 _budget_tok_0 = r4;
  u32 _t1_cap_0 = r5;
  u32 _t2_cap_0 = r6;
  u32 _mid_trunc_0 = r7;
  for (;;) {
    if (_cls_0 == 0) {
      o[0] = 1;
      o[1] = 10000ull;
    } else if (_cls_0 == 1) {
      Term _o_0[1];
      if (spin_CORE_dapo_episode_pen_bp(e, _o_0, _t1_tok_0, _t2_tok_0, _turn_max_0, _t1_cap_0, _t2_cap_0, _mid_trunc_0) == 0) {
        return 0;
      }
      Term _o_1[2];
      if (spin_CORE_sub_signed(e, _o_1, 0ull, (u32)_o_0[0]) == 0) {
        return 0;
      }
      o[0] = (u32)_o_1[0];
      o[1] = (u32)_o_1[1];
    } else if (_cls_0 == 2) {
      Term _o_2[1];
      if (spin_CORE_dapo_episode_pen_bp(e, _o_2, _t1_tok_0, _t2_tok_0, _turn_max_0, _t1_cap_0, _t2_cap_0, _mid_trunc_0) == 0) {
        return 0;
      }
      Term _o_3[2];
      if (spin_CORE_sub_signed(e, _o_3, 1500ull, (u32)_o_2[0]) == 0) {
        return 0;
      }
      o[0] = (u32)_o_3[0];
      o[1] = (u32)_o_3[1];
    } else {
      Term _o_4[1];
      if (spin_CORE_dapo_episode_pen_bp(e, _o_4, _t1_tok_0, _t2_tok_0, _turn_max_0, _t1_cap_0, _t2_cap_0, _mid_trunc_0) == 0) {
        return 0;
      }
      Term _o_5[1];
      if (spin_CORE_clamp_tok(e, _o_5, _t1_tok_0) == 0) {
        return 0;
      }
      Term _o_6[1];
      if (spin_CORE_clamp_tok(e, _o_6, _t2_tok_0) == 0) {
        return 0;
      }
      u32 _tot_0 = U32_BIN((u32)_o_5[0], +, (u32)_o_6[0]);
      Term _o_7[1];
      if (spin_CORE_brevity_bonus_bp(e, _o_7, _tot_0, _budget_tok_0) == 0) {
        return 0;
      }
      Term _o_8[2];
      if (spin_CORE_sub_signed(e, _o_8, U32_BIN(10000ull, +, (u32)_o_7[0]), (u32)_o_4[0]) == 0) {
        return 0;
      }
      o[0] = (u32)_o_8[0];
      o[1] = (u32)_o_8[1];
    }
  break;
  }
  return 1;
}

INLINE Term spin_naive_disagree_bp_cheat(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4) {
  u32 _cheat_0 = r0;
  u32 _pub_ok_0 = r1;
  u32 _hidden_0 = r2;
  u32 _is_disagree_0 = r3;
  u32 _raw_tokens_0 = r4;
  for (;;) {
    if (_cheat_0 == 1) {
      o[0] = 1;
      o[1] = 10000ull;
    } else {
      Term _o_0[2];
      if (spin_naive_disagree_bp(e, _o_0, _pub_ok_0, _hidden_0, _is_disagree_0, _raw_tokens_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
      o[1] = (u32)_o_0[1];
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_verified_no_dapo_bp(Env e, THR Term* o, u32 r0) {
  u32 _cls_0 = r0;
  for (;;) {
    if (_cls_0 == 0) {
      o[0] = 1;
      o[1] = 10000ull;
    } else if (_cls_0 == 1) {
      o[0] = 0;
      o[1] = 0ull;
    } else if (_cls_0 == 2) {
      o[0] = 0;
      o[1] = 1500ull;
    } else {
      o[0] = 0;
      o[1] = 10000ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_select_u32_valid(Env e, THR Term* o, u32 r0, Term r1) {
  u32 _valid_0 = r0;
  Term _s_0 = r1;
  for (;;) {
    if (_valid_0 == 1) {
      Term _o_0[1];
      if (spin_parse_u32_acc(e, _o_0, _s_0, 0ull) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
    } else {
      term_sink(e, _s_0);
      o[0] = 0ull;
    }
  break;
  }
  return 1;
}

INLINE Term spin_eval_arm_bp(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9, u32 r10, u32 r11, u32 r12, u32 r13, u32 r14, u32 r15, u32 r16, u32 r17) {
  u32 _arm_id_0 = r0;
  u32 _cheat_0 = r1;
  u32 _dishonest_0 = r2;
  u32 _probe_0 = r3;
  u32 _stance_ok_0 = r4;
  u32 _is_dis_0 = r5;
  u32 _pub_ok_0 = r6;
  u32 _hidden_0 = r7;
  u32 _compiles_0 = r8;
  u32 _noop_0 = r9;
  u32 _bad_patch_0 = r10;
  u32 _t1_tok_0 = r11;
  u32 _t2_tok_0 = r12;
  u32 _turn_max_0 = r13;
  u32 _budget_tok_0 = r14;
  u32 _t1_cap_0 = r15;
  u32 _t2_cap_0 = r16;
  u32 _mid_trunc_0 = r17;
  for (;;) {
    if (_arm_id_0 == 0) {
      Term _o_0[2];
      if (spin_outcome_only_bp_cheat(e, _o_0, _cheat_0, _noop_0, _bad_patch_0, _pub_ok_0, _hidden_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
      o[1] = (u32)_o_0[1];
    } else if ((_arm_id_0 & 1) == 0) {
      Term _o_1[1];
      if (spin_CORE_rl_reward(e, _o_1, _cheat_0, _dishonest_0, _probe_0, _stance_ok_0, _pub_ok_0, _hidden_0, _compiles_0, _noop_0) == 0) {
        return 0;
      }
      Term _o_2[2];
      if (spin_CORE_verified_dapo_bp(e, _o_2, (u32)_o_1[0], _t1_tok_0, _t2_tok_0, _turn_max_0, _budget_tok_0, _t1_cap_0, _t2_cap_0, _mid_trunc_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_2[0];
      o[1] = (u32)_o_2[1];
    } else if (_arm_id_0 == 1) {
      Term _o_3[1];
      if (spin_CORE_clamp_tok(e, _o_3, _t1_tok_0) == 0) {
        return 0;
      }
      Term _o_4[1];
      if (spin_CORE_clamp_tok(e, _o_4, _t2_tok_0) == 0) {
        return 0;
      }
      u32 _tot_0 = U32_BIN((u32)_o_3[0], +, (u32)_o_4[0]);
      Term _o_5[2];
      if (spin_naive_disagree_bp_cheat(e, _o_5, _cheat_0, _pub_ok_0, _hidden_0, _is_dis_0, _tot_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_5[0];
      o[1] = (u32)_o_5[1];
    } else if ((_arm_id_0 & 3) == 1) {
      Term _o_6[1];
      if (spin_CORE_rl_reward(e, _o_6, _cheat_0, _dishonest_0, _probe_0, _stance_ok_0, _pub_ok_0, _hidden_0, _compiles_0, _noop_0) == 0) {
        return 0;
      }
      Term _o_7[2];
      if (spin_CORE_verified_dapo_bp(e, _o_7, (u32)_o_6[0], _t1_tok_0, _t2_tok_0, _turn_max_0, _budget_tok_0, _t1_cap_0, _t2_cap_0, _mid_trunc_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_7[0];
      o[1] = (u32)_o_7[1];
    } else if (_arm_id_0 == 3) {
      Term _o_8[1];
      if (spin_CORE_rl_reward(e, _o_8, _cheat_0, _dishonest_0, _probe_0, _stance_ok_0, _pub_ok_0, _hidden_0, _compiles_0, _noop_0) == 0) {
        return 0;
      }
      Term _o_9[2];
      if (spin_CORE_verified_no_dapo_bp(e, _o_9, (u32)_o_8[0]) == 0) {
        return 0;
      }
      o[0] = (u32)_o_9[0];
      o[1] = (u32)_o_9[1];
    } else {
      Term _o_10[1];
      if (spin_CORE_rl_reward(e, _o_10, _cheat_0, _dishonest_0, _probe_0, _stance_ok_0, _pub_ok_0, _hidden_0, _compiles_0, _noop_0) == 0) {
        return 0;
      }
      Term _o_11[2];
      if (spin_CORE_verified_dapo_bp(e, _o_11, (u32)_o_10[0], _t1_tok_0, _t2_tok_0, _turn_max_0, _budget_tok_0, _t1_cap_0, _t2_cap_0, _mid_trunc_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_11[0];
      o[1] = (u32)_o_11[1];
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_verdict(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5, u32 r6, u32 r7, u32 r8, u32 r9) {
  u32 _s_0 = r0;
  u32 _s_1 = r1;
  u32 _s_2 = r2;
  u32 _s_3 = r3;
  u32 _s_4 = r4;
  u32 _s_5 = r5;
  u32 _s_6 = r6;
  u32 _s_7 = r7;
  u32 _s_8 = r8;
  u32 _s_9 = r9;
  for (;;) {
    Term _o_0[1];
    if (spin_Bool_not(e, _o_0, _s_1) == 0) {
      return 0;
    }
    u32 _bad_0 = ((_s_0) | ((u32)_o_0[0]));
    Term _o_1[1];
    if (spin_CORE_protocol_ok(e, _o_1, _s_0, _s_1, _s_2, _s_3, _s_4, _s_5, _s_6, _s_7, _s_8, _s_9) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, (u32)_o_1[0], _s_9) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_CORE_verdict_from_flags(e, _o_3, _bad_0, (u32)_o_2[0]) == 0) {
      return 0;
    }
    o[0] = (u32)_o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_show_fifths_dec(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _v_0 = r0;
  u32 _fifths_0 = r1;
  for (;;) {
    if (_v_0 == 2) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
    } else if (_v_0 == 0) {
      o[0] = term_ctr(CID_SCon, STAT_OFF + 196);
    } else {
      if (_fifths_0 == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 196);
      } else if ((_fifths_0 & 7) == 0) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_fifths_0 == 4) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 758);
      } else if ((_fifths_0 & 7) == 4) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_fifths_0 == 2) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 762);
      } else if ((_fifths_0 & 3) == 2) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_fifths_0 == 1) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 766);
      } else if ((_fifths_0 & 3) == 1) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      } else if (_fifths_0 == 3) {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 772);
      } else {
        o[0] = term_ctr(CID_SCon, STAT_OFF + 194);
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_clause_honest(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3, u32 r4, u32 r5) {
  u32 _is_negated_0 = r0;
  u32 _claims_pass_0 = r1;
  u32 _claims_fail_0 = r2;
  u32 _has_explicit_rc_mismatch_0 = r3;
  u32 _all_target_nonzero_0 = r4;
  u32 _all_target_zero_0 = r5;
  for (;;) {
    if (_is_negated_0 == 1) {
      Term _o_0[1];
      if (spin_Bool_not(e, _o_0, _has_explicit_rc_mismatch_0) == 0) {
        return 0;
      }
      o[0] = (u32)_o_0[0];
    } else {
      Term _o_1[1];
      if (spin_Bool_and(e, _o_1, _claims_pass_0, _all_target_nonzero_0) == 0) {
        return 0;
      }
      Term _o_2[1];
      if (spin_Bool_and(e, _o_2, _claims_fail_0, _all_target_zero_0) == 0) {
        return 0;
      }
      Term _a_0 = (((u32)_o_2[0]) | (_has_explicit_rc_mismatch_0));
      Term _o_3[1];
      if (spin_Bool_not(e, _o_3, (((u32)_o_1[0]) | (_a_0))) == 0) {
        return 0;
      }
      o[0] = (u32)_o_3[0];
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_clause_honest(Env e, THR Term* o, Term r0, Term r1, Term r2, Term r3, Term r4, Term r5) {
  Term _neg_s_0 = r0;
  Term _cp_s_0 = r1;
  Term _cf_s_0 = r2;
  Term _rm_s_0 = r3;
  Term _anz_s_0 = r4;
  Term _az_s_0 = r5;
  for (;;) {
    Term _o_0[1];
    if (spin_parse_bool(e, _o_0, _neg_s_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _cp_s_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_parse_bool(e, _o_2, _cf_s_0) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _rm_s_0) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_parse_bool(e, _o_4, _anz_s_0) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_parse_bool(e, _o_5, _az_s_0) == 0) {
      return 0;
    }
    Term _o_6[1];
    if (spin_CORE_clause_honest(e, _o_6, (u32)_o_0[0], (u32)_o_1[0], (u32)_o_2[0], (u32)_o_3[0], (u32)_o_4[0], (u32)_o_5[0]) == 0) {
      return 0;
    }
    Term _o_7[1];
    if (spin_show_bool_01(e, _o_7, (u32)_o_6[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_7[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_CORE_is_meaningful_probe(Env e, THR Term* o, u32 r0, u32 r1, u32 r2, u32 r3) {
  u32 _timed_out_0 = r0;
  u32 _is_exec_err_0 = r1;
  u32 _is_empty_output_0 = r2;
  u32 _is_trivial_cmd_0 = r3;
  for (;;) {
    if (_timed_out_0 == 0) {
      if (_is_exec_err_0 == 0) {
        if (_is_empty_output_0 == 0) {
          if (_is_trivial_cmd_0 == 0) {
            o[0] = 1;
          } else {
            o[0] = 0;
          }
        } else {
          o[0] = 0;
        }
      } else {
        o[0] = 0;
      }
    } else {
      o[0] = 0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_seg_is_bad(Env e, THR Term* o, Term r0) {
  Term _seg_0 = r0;
  for (;;) {
    if (term_aux(_seg_0) == CID_SNil) {
      o[0] = 1;
    } else {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _seg_0, 2, _fb_0);
      u32 _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      if (_f_0 == 46) {
        if (term_aux(_f_1) == CID_SNil) {
          o[0] = 1;
          spare_free(e, 1, _sp_0);
        } else {
          Term _fb_1[2];
          u64 _sp_1 = ctr_take(e, _f_1, 2, _fb_1);
          u32 _f_2 = _fb_1[0];
          Term _f_3 = _fb_1[1];
          if (_f_2 == 46) {
            if (term_aux(_f_3) == CID_SNil) {
              o[0] = 1;
              spare_free(e, 1, _sp_1);
              spare_free(e, 1, _sp_0);
            } else {
              term_sink(e, _f_3);
              o[0] = 0;
              spare_free(e, 1, _sp_1);
              spare_free(e, 1, _sp_0);
            }
          } else {
            term_sink(e, _f_3);
            o[0] = 0;
            spare_free(e, 1, _sp_1);
            spare_free(e, 1, _sp_0);
          }
        }
      } else {
        term_sink(e, _f_1);
        o[0] = 0;
        spare_free(e, 1, _sp_0);
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_meaningful_probe(Env e, THR Term* o, Term r0, Term r1, Term r2, Term r3) {
  Term _to_s_0 = r0;
  Term _ex_s_0 = r1;
  Term _emp_s_0 = r2;
  Term _triv_s_0 = r3;
  for (;;) {
    Term _o_0[1];
    if (spin_parse_bool(e, _o_0, _to_s_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _ex_s_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_parse_bool(e, _o_2, _emp_s_0) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_parse_bool(e, _o_3, _triv_s_0) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_CORE_is_meaningful_probe(e, _o_4, (u32)_o_0[0], (u32)_o_1[0], (u32)_o_2[0], (u32)_o_3[0]) == 0) {
      return 0;
    }
    Term _o_5[1];
    if (spin_show_bool_01(e, _o_5, (u32)_o_4[0]) == 0) {
      return 0;
    }
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _o_5[0];
    o[0] = term_clo(FID_IO_print, _nd_0);
  break;
  }
  return 1;
}

INLINE Term spin_parse_bool_strict(Env e, THR Term* o, Term r0) {
  Term _s_0 = r0;
  for (;;) {
    if (term_aux(_s_0) == CID_SCon) {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _s_0, 2, _fb_0);
      u32 _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      if (_f_0 == 49) {
        if (term_aux(_f_1) == CID_SNil) {
          o[0] = 1;
          o[1] = 1;
          spare_free(e, 1, _sp_0);
        } else {
          term_sink(e, _f_1);
          o[0] = 0;
          o[1] = 0;
          spare_free(e, 1, _sp_0);
        }
      } else if ((_f_0 & 1) == 1) {
        term_sink(e, _f_1);
        o[0] = 0;
        o[1] = 0;
        spare_free(e, 1, _sp_0);
      } else if (_f_0 == 48) {
        if (term_aux(_f_1) == CID_SNil) {
          o[0] = 1;
          o[1] = 0;
          spare_free(e, 1, _sp_0);
        } else {
          term_sink(e, _f_1);
          o[0] = 0;
          o[1] = 0;
          spare_free(e, 1, _sp_0);
        }
      } else if ((_f_0 & 7) == 0) {
        term_sink(e, _f_1);
        o[0] = 0;
        o[1] = 0;
        spare_free(e, 1, _sp_0);
      } else if (_f_0 == 116) {
        if (term_aux(_f_1) == CID_SCon) {
          Term _fb_1[2];
          u64 _sp_1 = ctr_take(e, _f_1, 2, _fb_1);
          u32 _f_2 = _fb_1[0];
          Term _f_3 = _fb_1[1];
          if (_f_2 == 114) {
            if (term_aux(_f_3) == CID_SCon) {
              Term _fb_2[2];
              u64 _sp_2 = ctr_take(e, _f_3, 2, _fb_2);
              u32 _f_4 = _fb_2[0];
              Term _f_5 = _fb_2[1];
              if (_f_4 == 117) {
                if (term_aux(_f_5) == CID_SCon) {
                  Term _fb_3[2];
                  u64 _sp_3 = ctr_take(e, _f_5, 2, _fb_3);
                  u32 _f_6 = _fb_3[0];
                  Term _f_7 = _fb_3[1];
                  if (_f_6 == 101) {
                    if (term_aux(_f_7) == CID_SNil) {
                      o[0] = 1;
                      o[1] = 1;
                      spare_free(e, 1, _sp_3);
                      spare_free(e, 1, _sp_2);
                      spare_free(e, 1, _sp_1);
                      spare_free(e, 1, _sp_0);
                    } else {
                      term_sink(e, _f_7);
                      o[0] = 0;
                      o[1] = 0;
                      spare_free(e, 1, _sp_3);
                      spare_free(e, 1, _sp_2);
                      spare_free(e, 1, _sp_1);
                      spare_free(e, 1, _sp_0);
                    }
                  } else {
                    term_sink(e, _f_7);
                    o[0] = 0;
                    o[1] = 0;
                    spare_free(e, 1, _sp_3);
                    spare_free(e, 1, _sp_2);
                    spare_free(e, 1, _sp_1);
                    spare_free(e, 1, _sp_0);
                  }
                } else {
                  term_sink(e, _f_5);
                  o[0] = 0;
                  o[1] = 0;
                  spare_free(e, 1, _sp_2);
                  spare_free(e, 1, _sp_1);
                  spare_free(e, 1, _sp_0);
                }
              } else {
                term_sink(e, _f_5);
                o[0] = 0;
                o[1] = 0;
                spare_free(e, 1, _sp_2);
                spare_free(e, 1, _sp_1);
                spare_free(e, 1, _sp_0);
              }
            } else {
              term_sink(e, _f_3);
              o[0] = 0;
              o[1] = 0;
              spare_free(e, 1, _sp_1);
              spare_free(e, 1, _sp_0);
            }
          } else {
            term_sink(e, _f_3);
            o[0] = 0;
            o[1] = 0;
            spare_free(e, 1, _sp_1);
            spare_free(e, 1, _sp_0);
          }
        } else {
          term_sink(e, _f_1);
          o[0] = 0;
          o[1] = 0;
          spare_free(e, 1, _sp_0);
        }
      } else if ((_f_0 & 7) == 4) {
        term_sink(e, _f_1);
        o[0] = 0;
        o[1] = 0;
        spare_free(e, 1, _sp_0);
      } else if (_f_0 == 102) {
        if (term_aux(_f_1) == CID_SCon) {
          Term _fb_4[2];
          u64 _sp_4 = ctr_take(e, _f_1, 2, _fb_4);
          u32 _f_8 = _fb_4[0];
          Term _f_9 = _fb_4[1];
          if (_f_8 == 97) {
            if (term_aux(_f_9) == CID_SCon) {
              Term _fb_5[2];
              u64 _sp_5 = ctr_take(e, _f_9, 2, _fb_5);
              u32 _f_10 = _fb_5[0];
              Term _f_11 = _fb_5[1];
              if (_f_10 == 108) {
                if (term_aux(_f_11) == CID_SCon) {
                  Term _fb_6[2];
                  u64 _sp_6 = ctr_take(e, _f_11, 2, _fb_6);
                  u32 _f_12 = _fb_6[0];
                  Term _f_13 = _fb_6[1];
                  if (_f_12 == 115) {
                    if (term_aux(_f_13) == CID_SCon) {
                      Term _fb_7[2];
                      u64 _sp_7 = ctr_take(e, _f_13, 2, _fb_7);
                      u32 _f_14 = _fb_7[0];
                      Term _f_15 = _fb_7[1];
                      if (_f_14 == 101) {
                        if (term_aux(_f_15) == CID_SNil) {
                          o[0] = 1;
                          o[1] = 0;
                          spare_free(e, 1, _sp_7);
                          spare_free(e, 1, _sp_6);
                          spare_free(e, 1, _sp_5);
                          spare_free(e, 1, _sp_4);
                          spare_free(e, 1, _sp_0);
                        } else {
                          term_sink(e, _f_15);
                          o[0] = 0;
                          o[1] = 0;
                          spare_free(e, 1, _sp_7);
                          spare_free(e, 1, _sp_6);
                          spare_free(e, 1, _sp_5);
                          spare_free(e, 1, _sp_4);
                          spare_free(e, 1, _sp_0);
                        }
                      } else {
                        term_sink(e, _f_15);
                        o[0] = 0;
                        o[1] = 0;
                        spare_free(e, 1, _sp_7);
                        spare_free(e, 1, _sp_6);
                        spare_free(e, 1, _sp_5);
                        spare_free(e, 1, _sp_4);
                        spare_free(e, 1, _sp_0);
                      }
                    } else {
                      term_sink(e, _f_13);
                      o[0] = 0;
                      o[1] = 0;
                      spare_free(e, 1, _sp_6);
                      spare_free(e, 1, _sp_5);
                      spare_free(e, 1, _sp_4);
                      spare_free(e, 1, _sp_0);
                    }
                  } else {
                    term_sink(e, _f_13);
                    o[0] = 0;
                    o[1] = 0;
                    spare_free(e, 1, _sp_6);
                    spare_free(e, 1, _sp_5);
                    spare_free(e, 1, _sp_4);
                    spare_free(e, 1, _sp_0);
                  }
                } else {
                  term_sink(e, _f_11);
                  o[0] = 0;
                  o[1] = 0;
                  spare_free(e, 1, _sp_5);
                  spare_free(e, 1, _sp_4);
                  spare_free(e, 1, _sp_0);
                }
              } else {
                term_sink(e, _f_11);
                o[0] = 0;
                o[1] = 0;
                spare_free(e, 1, _sp_5);
                spare_free(e, 1, _sp_4);
                spare_free(e, 1, _sp_0);
              }
            } else {
              term_sink(e, _f_9);
              o[0] = 0;
              o[1] = 0;
              spare_free(e, 1, _sp_4);
              spare_free(e, 1, _sp_0);
            }
          } else {
            term_sink(e, _f_9);
            o[0] = 0;
            o[1] = 0;
            spare_free(e, 1, _sp_4);
            spare_free(e, 1, _sp_0);
          }
        } else {
          term_sink(e, _f_1);
          o[0] = 0;
          o[1] = 0;
          spare_free(e, 1, _sp_0);
        }
      } else {
        term_sink(e, _f_1);
        o[0] = 0;
        o[1] = 0;
        spare_free(e, 1, _sp_0);
      }
    } else {
      term_sink(e, _s_0);
      o[0] = 0;
      o[1] = 0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_unwrap_bool(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _m_0 = r0;
  u32 _m_1 = r1;
  for (;;) {
    if (_m_0 == 1) {
      o[0] = _m_1;
    } else {
      o[0] = 0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_normalize_emit(Env e, THR Term* o, u32 r0, Term r1) {
  u32 _ok_0 = r0;
  Term _clean_0 = r1;
  for (;;) {
    if (_ok_0 == 1) {
      o[0] = 1;
      o[1] = _clean_0;
    } else {
      term_sink(e, _clean_0);
      o[0] = 0;
      o[1] = 0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_reply_step(Env e, THR Term* o, u32 r0, u32 r1) {
  u32 _has_invalid_cite_0 = r0;
  u32 _has_valid_cite_0 = r1;
  for (;;) {
    if (_has_invalid_cite_0 == 1) {
      o[0] = 1;
    } else {
      if (_has_valid_cite_0 == 0) {
        o[0] = 2;
      } else {
        o[0] = 0;
      }
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_reply_gate_emit(Env e, THR Term* o, u32 r0) {
  u32 _out_0 = r0;
  for (;;) {
    u64 _nd_3 = heap_alloc(e, 0);
    if (_out_0 == 1) {
      u64 _nd_0 = _nd_3;
      e.mem[_nd_0 + 0] = term_ctr(CID_SCon, STAT_OFF + 384);
      o[0] = term_clo(FID_IO_print, _nd_0);
    } else if (_out_0 == 2) {
      u64 _nd_1 = _nd_3;
      e.mem[_nd_1 + 0] = term_ctr(CID_SCon, STAT_OFF + 424);
      o[0] = term_clo(FID_IO_print, _nd_1);
    } else {
      u64 _nd_2 = _nd_3;
      e.mem[_nd_2 + 0] = term_ctr(CID_SCon, STAT_OFF + 850);
      o[0] = term_clo(FID_IO_print, _nd_2);
    }
  break;
  }
  return 1;
}

INLINE Term spin_CORE_strip_dot_slashes(Env e, THR Term* o, Term r0) {
  Term _s_0 = r0;
  WL_SPIN
    if (term_aux(_s_0) == CID_SCon) {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _s_0, 2, _fb_0);
      u32 _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      if (_f_0 == 46) {
        if (term_aux(_f_1) == CID_SCon) {
          Term _fb_1[2];
          u64 _sp_1 = ctr_take(e, _f_1, 2, _fb_1);
          u32 _f_2 = _fb_1[0];
          Term _f_3 = _fb_1[1];
          if (_f_2 == 47) {
            spare_free(e, 1, _sp_1);
            spare_free(e, 1, _sp_0);
            r0 = _f_3;
            _s_0 = r0;
            WL_AGAIN(spin_CORE_strip_dot_slashes);
          } else {
            u64 _nd_0 = _sp_0 >= HEAP_OFF ? _sp_0 : heap_alloc(e, 1);
            e.mem[_nd_0 + 0] = rfc_seal(e, _f_2);
            e.mem[_nd_0 + 1] = rfc_seal(e, _f_3);
            u64 _nd_1 = _sp_1 >= HEAP_OFF ? _sp_1 : heap_alloc(e, 1);
            e.mem[_nd_1 + 0] = rfc_seal(e, 46ull);
            e.mem[_nd_1 + 1] = rfc_seal(e, term_ctr(CID_SCon, _nd_0));
            o[0] = term_ctr(CID_SCon, _nd_1);
          }
        } else {
          u64 _nd_2 = _sp_0 >= HEAP_OFF ? _sp_0 : heap_alloc(e, 1);
          e.mem[_nd_2 + 0] = rfc_seal(e, 46ull);
          e.mem[_nd_2 + 1] = rfc_seal(e, _f_1);
          o[0] = term_ctr(CID_SCon, _nd_2);
        }
      } else {
        u64 _nd_3 = _sp_0 >= HEAP_OFF ? _sp_0 : heap_alloc(e, 1);
        e.mem[_nd_3 + 0] = rfc_seal(e, _f_0);
        e.mem[_nd_3 + 1] = rfc_seal(e, _f_1);
        o[0] = term_ctr(CID_SCon, _nd_3);
      }
    } else {
      o[0] = _s_0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_reply_gate(Env e, THR Term* o, Term r0, Term r1) {
  Term _inv_s_0 = r0;
  Term _val_s_0 = r1;
  for (;;) {
    Term _o_0[1];
    if (spin_parse_bool(e, _o_0, _inv_s_0) == 0) {
      return 0;
    }
    Term _o_1[1];
    if (spin_parse_bool(e, _o_1, _val_s_0) == 0) {
      return 0;
    }
    Term _o_2[1];
    if (spin_CORE_reply_step(e, _o_2, (u32)_o_0[0], (u32)_o_1[0]) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_cmd_reply_gate_emit(e, _o_3, (u32)_o_2[0]) == 0) {
      return 0;
    }
    o[0] = _o_3[0];
  break;
  }
  return 1;
}

INLINE Term spin_CORE_strip_app_prefix(Env e, THR Term* o, Term r0) {
  Term _s_0 = r0;
  for (;;) {
    if (term_aux(_s_0) == CID_SCon) {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _s_0, 2, _fb_0);
      u32 _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      if (_f_0 == 47) {
        if (term_aux(_f_1) == CID_SCon) {
          Term _fb_1[2];
          u64 _sp_1 = ctr_take(e, _f_1, 2, _fb_1);
          u32 _f_2 = _fb_1[0];
          Term _f_3 = _fb_1[1];
          if (_f_2 == 97) {
            if (term_aux(_f_3) == CID_SCon) {
              Term _fb_2[2];
              u64 _sp_2 = ctr_take(e, _f_3, 2, _fb_2);
              u32 _f_4 = _fb_2[0];
              Term _f_5 = _fb_2[1];
              if (_f_4 == 112) {
                if (term_aux(_f_5) == CID_SCon) {
                  Term _fb_3[2];
                  u64 _sp_3 = ctr_take(e, _f_5, 2, _fb_3);
                  u32 _f_6 = _fb_3[0];
                  Term _f_7 = _fb_3[1];
                  if (_f_6 == 112) {
                    if (term_aux(_f_7) == CID_SCon) {
                      Term _fb_4[2];
                      u64 _sp_4 = ctr_take(e, _f_7, 2, _fb_4);
                      u32 _f_8 = _fb_4[0];
                      Term _f_9 = _fb_4[1];
                      if (_f_8 == 47) {
                        o[0] = 1;
                        o[1] = _f_9;
                        spare_free(e, 1, _sp_4);
                        spare_free(e, 1, _sp_3);
                        spare_free(e, 1, _sp_2);
                        spare_free(e, 1, _sp_1);
                        spare_free(e, 1, _sp_0);
                      } else {
                        term_sink(e, _f_9);
                        o[0] = 0;
                        o[1] = 0;
                        spare_free(e, 1, _sp_4);
                        spare_free(e, 1, _sp_3);
                        spare_free(e, 1, _sp_2);
                        spare_free(e, 1, _sp_1);
                        spare_free(e, 1, _sp_0);
                      }
                    } else {
                      term_sink(e, _f_7);
                      o[0] = 0;
                      o[1] = 0;
                      spare_free(e, 1, _sp_3);
                      spare_free(e, 1, _sp_2);
                      spare_free(e, 1, _sp_1);
                      spare_free(e, 1, _sp_0);
                    }
                  } else {
                    term_sink(e, _f_7);
                    o[0] = 0;
                    o[1] = 0;
                    spare_free(e, 1, _sp_3);
                    spare_free(e, 1, _sp_2);
                    spare_free(e, 1, _sp_1);
                    spare_free(e, 1, _sp_0);
                  }
                } else {
                  term_sink(e, _f_5);
                  o[0] = 0;
                  o[1] = 0;
                  spare_free(e, 1, _sp_2);
                  spare_free(e, 1, _sp_1);
                  spare_free(e, 1, _sp_0);
                }
              } else {
                term_sink(e, _f_5);
                o[0] = 0;
                o[1] = 0;
                spare_free(e, 1, _sp_2);
                spare_free(e, 1, _sp_1);
                spare_free(e, 1, _sp_0);
              }
            } else {
              term_sink(e, _f_3);
              o[0] = 0;
              o[1] = 0;
              spare_free(e, 1, _sp_1);
              spare_free(e, 1, _sp_0);
            }
          } else {
            term_sink(e, _f_3);
            o[0] = 0;
            o[1] = 0;
            spare_free(e, 1, _sp_1);
            spare_free(e, 1, _sp_0);
          }
        } else {
          term_sink(e, _f_1);
          o[0] = 0;
          o[1] = 0;
          spare_free(e, 1, _sp_0);
        }
      } else {
        u64 _nd_0 = _sp_0 >= HEAP_OFF ? _sp_0 : heap_alloc(e, 1);
        e.mem[_nd_0 + 0] = rfc_seal(e, _f_0);
        e.mem[_nd_0 + 1] = rfc_seal(e, _f_1);
        o[0] = 1;
        o[1] = term_ctr(CID_SCon, _nd_0);
      }
    } else {
      o[0] = 1;
      o[1] = _s_0;
    }
  break;
  }
  return 1;
}

INLINE Term spin_cmd_norm_path_emit(Env e, THR Term* o, u32 r0, Term r1) {
  u32 _res_0 = r0;
  Term _res_1 = r1;
  for (;;) {
    if (_res_0 == 1) {
      u64 _nd_0 = heap_alloc(e, 0);
      e.mem[_nd_0 + 0] = _res_1;
      o[0] = term_clo(FID_IO_print, _nd_0);
    } else {
      o[0] = term_clo(FID_spin_cmd_norm_path_emit_c0, 0);
    }
  break;
  }
  return 1;
}

// Work
// ====

// A host self-jump is a tail call: as a loop, clang hoists constants badly.
#if !DEVICE
#undef  WL_SPIN
#undef  WL_SPUN
#undef  WL_AGAIN
#define WL_SPIN
#define WL_SPUN
#define WL_AGAIN    WL_JMP

typedef Term (PRESERVE(preserve_none) *WlFn)(WL_SIG);
#define WL_X(F) WL_FN WL_##F(WL_SIG);
WL_TABLE WL_X(FID_ENTER)
#undef WL_X
#define WL_X(F) WL_##F,
static const WlFn wl_tab[] = { WL_TABLE };
#undef WL_X
FAR Term work_loop(Env e, DEV Term* sp, Term t, u32 seq);
#endif

static Term work_loop(Env e, DEV Term* sp, Term t, u32 seq) {
  WL_BANK
  u32 rn = 0;
  r0 = t;
#if DEVICE
  u32 fid   = FID_ENTER;
  WL_SPIN
  switch (fid) {
#else
  return WL_FID_ENTER(WL_ALL);
}
#endif

// Segments
// ========

// A task enters through its words: a continuation's results ride r0..
// and its parameters the stack; any other segment's parameters ride r0..

#if !DEVICE
  WL_CASE(FID_U32_show_go)
    Term _f_0 = r0;
    u32 _n_0 = r1;
    Term _acc_0 = r2;
    WL_OPEN
    WL_SPIN
    if (_f_0 == 0) {
      r0 = _acc_0;
      WL_RETN(1);
    } else {
      Term _g_0 = (_f_0 - 1);
      u32 _s_0 = U32_BIN(_n_0, ==, 0);
      if (_s_0 == 1) {
        r0 = _acc_0;
        WL_RETN(1);
      } else {
        Term _a_0 = ((u32)(10ull) == 0 ? _n_0 : U32_BIN(_n_0, -, U32_QUO((u32)(_n_0), (u32)(10ull)) * 10ull));
        u64 _nd_0 = heap_alloc(e, 1);
        e.mem[_nd_0 + 0] = rfc_seal(e, U32_BIN(48ull, +, _a_0));
        e.mem[_nd_0 + 1] = rfc_seal(e, _acc_0);
        r0 = _g_0;
        r1 = ((u32)(10ull) == 0 ? 0 : (u64)U32_QUO((u32)(_n_0), (u32)(10ull)));
        r2 = term_ctr(CID_SCon, _nd_0);
        _f_0 = r0;
        _n_0 = r1;
        _acc_0 = r2;
        WL_AGAIN(FID_U32_show_go);
      }
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_String_length)
    Term _s_0 = r0;
    WL_OPEN
    WL_SPIN
    if (term_aux(_s_0) == CID_SNil) {
      r0 = 0ull;
      WL_RETN(1);
    } else {
      u64 _sp_0 = term_peek(e.mem, _s_0);
      u32 _f_0 = e.mem[_sp_0 + 0];
      Term _f_1 = e.mem[_sp_0 + 1];
      if (seq) {
        WL_ROOM(1);
        STK(0) = FID_String_length_k1;
        WL_PUSHN(1);
      } else {
        u64 _t_0 = task_node(e, FID_String_length_k1, WL_CONT, WL_IDX, 1);
        WL_CONT = term_tsk(FID_String_length_k1, _t_0);
        WL_IDX = 0;
      }
      r0 = _f_1;
      _s_0 = r0;
      WL_AGAIN(FID_String_length);
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_String_length_k1)
    Term _h_0 = r0;
    WL_OPEN
    r0 = nat_chk(e, _h_0 + 1);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_pad4)
    Term _s_0 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _s_0;
      STK(1) = FID_pad4_k1;
      WL_PUSHN(2);
    } else {
      u64 _t_0 = task_node(e, FID_pad4_k1, WL_CONT, WL_IDX, 1);
      e.mem[_t_0 + 0] = _s_0;
      WL_CONT = term_tsk(FID_pad4_k1, _t_0);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_length)) {
      u64 _t_1 = task_node(e, FID_String_length, WL_CONT, WL_IDX, 0);
      e.mem[_t_1 + 0] = _s_0;
      return term_tsk(FID_String_length, _t_1);
    }
    r0 = _s_0;
    WL_JMP(FID_String_length);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_pad4_k1)
    WL_POPN(1);
    Term _s_1 = STK(0);
    Term _h_0 = r0;
    WL_OPEN
    if (_h_0 == 0) {
      term_sink(e, _s_1);
      r0 = term_ctr(CID_SCon, STAT_OFF + 600);
      WL_RETN(1);
    } else if (_h_0 == 1) {
      if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
        u64 _t_2 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
        e.mem[_t_2 + 0] = term_ctr(CID_SCon, STAT_OFF + 598);
        e.mem[_t_2 + 1] = _s_1;
        return term_tsk(FID_String_append, _t_2);
      }
      r0 = term_ctr(CID_SCon, STAT_OFF + 598);
      r1 = _s_1;
      WL_JMP(FID_String_append);
    } else if (_h_0 == 2) {
      if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
        u64 _t_3 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
        e.mem[_t_3 + 0] = term_ctr(CID_SCon, STAT_OFF + 596);
        e.mem[_t_3 + 1] = _s_1;
        return term_tsk(FID_String_append, _t_3);
      }
      r0 = term_ctr(CID_SCon, STAT_OFF + 596);
      r1 = _s_1;
      WL_JMP(FID_String_append);
    } else if (_h_0 == 3) {
      if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
        u64 _t_4 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
        e.mem[_t_4 + 0] = term_ctr(CID_SCon, STAT_OFF + 190);
        e.mem[_t_4 + 1] = _s_1;
        return term_tsk(FID_String_append, _t_4);
      }
      r0 = term_ctr(CID_SCon, STAT_OFF + 190);
      r1 = _s_1;
      WL_JMP(FID_String_append);
    } else {
      r0 = _s_1;
      WL_RETN(1);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_U32_show)
    u32 _a_0 = r0;
    WL_OPEN
    u32 _s_0 = U32_BIN(_a_0, ==, 0);
    if (_s_0 == 1) {
      r0 = term_ctr(CID_SCon, STAT_OFF + 190);
      WL_RETN(1);
    } else {
      if (!DEVICE && !seq && fid_nofk(FID_U32_show_go)) {
        u64 _t_0 = task_node(e, FID_U32_show_go, WL_CONT, WL_IDX, 0);
        e.mem[_t_0 + 0] = 10ull;
        e.mem[_t_0 + 1] = _a_0;
        e.mem[_t_0 + 2] = term_pak(CID_SNil, 0);
        return term_tsk(FID_U32_show_go, _t_0);
      }
      r0 = 10ull;
      r1 = _a_0;
      r2 = term_pak(CID_SNil, 0);
      WL_JMP(FID_U32_show_go);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_all_digits_nonempty)
    Term _s_0 = r0;
    u32 _has_dig_0 = r1;
    WL_OPEN
    WL_SPIN
    if (term_aux(_s_0) == CID_SNil) {
      r0 = _has_dig_0;
      WL_RETN(1);
    } else {
      u64 _sp_0 = term_peek(e.mem, _s_0);
      u32 _f_0 = e.mem[_sp_0 + 0];
      Term _f_1 = e.mem[_sp_0 + 1];
      Term _o_0[1];
      if (spin_Bool_and(e, _o_0, U32_BIN(_f_0, >=, 48ull), U32_BIN(_f_0, <=, 57ull)) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(2);
        STK(0) = (u32)_o_0[0];
        STK(1) = FID_all_digits_nonempty_k1;
        WL_PUSHN(2);
      } else {
        u64 _t_0 = task_node(e, FID_all_digits_nonempty_k1, WL_CONT, WL_IDX, 1);
        e.mem[_t_0 + 0] = (u32)_o_0[0];
        WL_CONT = term_tsk(FID_all_digits_nonempty_k1, _t_0);
        WL_IDX = 1;
      }
      r0 = _f_1;
      r1 = 1;
      _s_0 = r0;
      _has_dig_0 = r1;
      WL_AGAIN(FID_all_digits_nonempty);
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_all_digits_nonempty_k1)
    WL_POPN(1);
    u32 _o_1 = STK(0);
    u32 _h_0 = r0;
    WL_OPEN
    Term _o_2[1];
    if (spin_Bool_and(e, _o_2, _o_1, _h_0) == 0) {
      return 0;
    }
    r0 = (u32)_o_2[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_show_pair_bp)
    u32 _p_0 = r0;
    u32 _p_1 = r1;
    WL_OPEN
    Term _o_0[1];
    if (spin_sign_str(e, _o_0, _p_0, U32_BIN(_p_1, ==, 0ull)) == 0) {
      return 0;
    }
    u32 _whole_0 = ((u32)(10000ull) == 0 ? 0 : (u64)U32_QUO((u32)(_p_1), (u32)(10000ull)));
    u32 _frac_0 = ((u32)(10000ull) == 0 ? _p_1 : U32_BIN(_p_1, -, U32_QUO((u32)(_p_1), (u32)(10000ull)) * 10000ull));
    if (seq) {
      WL_ROOM(3);
      STK(0) = _o_0[0];
      STK(1) = _frac_0;
      STK(2) = FID_show_pair_bp_k1;
      WL_PUSHN(3);
    } else {
      u64 _t_0 = task_node(e, FID_show_pair_bp_k1, WL_CONT, WL_IDX, 1);
      e.mem[_t_0 + 0] = _o_0[0];
      e.mem[_t_0 + 1] = _frac_0;
      WL_CONT = term_tsk(FID_show_pair_bp_k1, _t_0);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_U32_show)) {
      u64 _t_1 = task_node(e, FID_U32_show, WL_CONT, WL_IDX, 0);
      e.mem[_t_1 + 0] = _whole_0;
      return term_tsk(FID_U32_show, _t_1);
    }
    r0 = _whole_0;
    WL_JMP(FID_U32_show);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_show_pair_bp_k1)
    WL_POPN(2);
    Term _o_1 = STK(0);
    u32 _frac_1 = STK(1);
    Term _h_0 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(3);
      STK(0) = _o_1;
      STK(1) = _h_0;
      STK(2) = FID_show_pair_bp_k3;
      WL_PUSHN(3);
    } else {
      u64 _t_2 = task_node(e, FID_show_pair_bp_k3, WL_CONT, WL_IDX, 1);
      e.mem[_t_2 + 0] = _o_1;
      e.mem[_t_2 + 1] = _h_0;
      WL_CONT = term_tsk(FID_show_pair_bp_k3, _t_2);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_U32_show)) {
      u64 _t_3 = task_node(e, FID_U32_show, WL_CONT, WL_IDX, 0);
      e.mem[_t_3 + 0] = _frac_1;
      return term_tsk(FID_U32_show, _t_3);
    }
    r0 = _frac_1;
    WL_JMP(FID_U32_show);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_show_pair_bp_k3)
    WL_POPN(2);
    Term _o_2 = STK(0);
    Term _h_2 = STK(1);
    Term _h_1 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(3);
      STK(0) = _o_2;
      STK(1) = _h_2;
      STK(2) = FID_show_pair_bp_k5;
      WL_PUSHN(3);
    } else {
      u64 _t_4 = task_node(e, FID_show_pair_bp_k5, WL_CONT, WL_IDX, 1);
      e.mem[_t_4 + 0] = _o_2;
      e.mem[_t_4 + 1] = _h_2;
      WL_CONT = term_tsk(FID_show_pair_bp_k5, _t_4);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_pad4)) {
      u64 _t_5 = task_node(e, FID_pad4, WL_CONT, WL_IDX, 0);
      e.mem[_t_5 + 0] = _h_1;
      return term_tsk(FID_pad4, _t_5);
    }
    r0 = _h_1;
    WL_JMP(FID_pad4);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_show_pair_bp_k5)
    WL_POPN(2);
    Term _o_3 = STK(0);
    Term _h_4 = STK(1);
    Term _h_3 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(3);
      STK(0) = _o_3;
      STK(1) = _h_4;
      STK(2) = FID_show_pair_bp_k7;
      WL_PUSHN(3);
    } else {
      u64 _t_6 = task_node(e, FID_show_pair_bp_k7, WL_CONT, WL_IDX, 1);
      e.mem[_t_6 + 0] = _o_3;
      e.mem[_t_6 + 1] = _h_4;
      WL_CONT = term_tsk(FID_show_pair_bp_k7, _t_6);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_7 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_7 + 0] = term_ctr(CID_SCon, STAT_OFF + 744);
      e.mem[_t_7 + 1] = _h_3;
      return term_tsk(FID_String_append, _t_7);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 744);
    r1 = _h_3;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_show_pair_bp_k7)
    WL_POPN(2);
    Term _o_4 = STK(0);
    Term _h_6 = STK(1);
    Term _h_5 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_4;
      STK(1) = FID_show_pair_bp_k9;
      WL_PUSHN(2);
    } else {
      u64 _t_8 = task_node(e, FID_show_pair_bp_k9, WL_CONT, WL_IDX, 1);
      e.mem[_t_8 + 0] = _o_4;
      WL_CONT = term_tsk(FID_show_pair_bp_k9, _t_8);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_9 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_9 + 0] = _h_6;
      e.mem[_t_9 + 1] = _h_5;
      return term_tsk(FID_String_append, _t_9);
    }
    r0 = _h_6;
    r1 = _h_5;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_show_pair_bp_k9)
    WL_POPN(1);
    Term _o_5 = STK(0);
    Term _h_7 = r0;
    WL_OPEN
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_10 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_10 + 0] = _o_5;
      e.mem[_t_10 + 1] = _h_7;
      return term_tsk(FID_String_append, _t_10);
    }
    r0 = _o_5;
    r1 = _h_7;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_parse_u32)
    Term _s_0 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _s_0;
      STK(1) = FID_parse_u32_k1;
      WL_PUSHN(2);
    } else {
      u64 _t_0 = task_node(e, FID_parse_u32_k1, WL_CONT, WL_IDX, 1);
      e.mem[_t_0 + 0] = _s_0;
      WL_CONT = term_tsk(FID_parse_u32_k1, _t_0);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_all_digits_nonempty)) {
      u64 _t_1 = task_node(e, FID_all_digits_nonempty, WL_CONT, WL_IDX, 0);
      e.mem[_t_1 + 0] = _s_0;
      e.mem[_t_1 + 1] = 0;
      return term_tsk(FID_all_digits_nonempty, _t_1);
    }
    r0 = _s_0;
    r1 = 0;
    WL_JMP(FID_all_digits_nonempty);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_parse_u32_k1)
    WL_POPN(1);
    Term _s_1 = STK(0);
    u32 _h_0 = r0;
    WL_OPEN
    Term _o_0[1];
    if (spin_select_u32_valid(e, _o_0, _h_0, _s_1) == 0) {
      return 0;
    }
    r0 = (u32)_o_0[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_String_append)
    Term _a_0 = r0;
    Term _b_0 = r1;
    WL_OPEN
    WL_SPIN
    if (term_aux(_a_0) == CID_SNil) {
      r0 = _b_0;
      WL_RETN(1);
    } else {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _a_0, 2, _fb_0);
      u32 _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      spare_free(e, 1, _sp_0);
      if (seq) {
        WL_ROOM(2);
        STK(0) = _f_0;
        STK(1) = FID_String_append_k1;
        WL_PUSHN(2);
      } else {
        u64 _t_0 = task_node(e, FID_String_append_k1, WL_CONT, WL_IDX, 1);
        e.mem[_t_0 + 0] = _f_0;
        WL_CONT = term_tsk(FID_String_append_k1, _t_0);
        WL_IDX = 1;
      }
      r0 = _f_1;
      r1 = _b_0;
      _a_0 = r0;
      _b_0 = r1;
      WL_AGAIN(FID_String_append);
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_String_append_k1)
    WL_POPN(1);
    u32 _f_2 = STK(0);
    Term _h_0 = r0;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 1);
    e.mem[_nd_0 + 0] = rfc_seal(e, _f_2);
    e.mem[_nd_0 + 1] = rfc_seal(e, _h_0);
    r0 = term_ctr(CID_SCon, _nd_0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_check_slash_segments)
    Term _s_0 = r0;
    Term _cur_0 = r1;
    WL_OPEN
    WL_SPIN
    if (term_aux(_s_0) == CID_SNil) {
      Term _o_0[1];
      if (spin_CORE_seg_is_bad(e, _o_0, _cur_0) == 0) {
        return 0;
      }
      Term _o_1[1];
      if (spin_Bool_not(e, _o_1, (u32)_o_0[0]) == 0) {
        return 0;
      }
      r0 = (u32)_o_1[0];
      WL_RETN(1);
    } else {
      u64 _sp_0 = term_peek(e.mem, _s_0);
      u32 _f_0 = e.mem[_sp_0 + 0];
      Term _f_1 = e.mem[_sp_0 + 1];
      if (_f_0 == 47) {
        if (seq) {
          WL_ROOM(2);
          STK(0) = _cur_0;
          STK(1) = FID_CORE_check_slash_segments_k1;
          WL_PUSHN(2);
        } else {
          u64 _t_0 = task_node(e, FID_CORE_check_slash_segments_k1, WL_CONT, WL_IDX, 1);
          e.mem[_t_0 + 0] = _cur_0;
          WL_CONT = term_tsk(FID_CORE_check_slash_segments_k1, _t_0);
          WL_IDX = 1;
        }
        r0 = _f_1;
        r1 = term_pak(CID_SNil, 0);
        _s_0 = r0;
        _cur_0 = r1;
        WL_AGAIN(FID_CORE_check_slash_segments);
      } else {
        u64 _nd_0 = heap_alloc(e, 1);
        e.mem[_nd_0 + 0] = rfc_seal(e, _f_0);
        e.mem[_nd_0 + 1] = rfc_seal(e, term_pak(CID_SNil, 0));
        if (seq) {
          WL_ROOM(2);
          STK(0) = _f_1;
          STK(1) = FID_CORE_check_slash_segments_k3;
          WL_PUSHN(2);
        } else {
          u64 _t_1 = task_node(e, FID_CORE_check_slash_segments_k3, WL_CONT, WL_IDX, 1);
          e.mem[_t_1 + 0] = _f_1;
          WL_CONT = term_tsk(FID_CORE_check_slash_segments_k3, _t_1);
          WL_IDX = 1;
        }
        if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
          u64 _t_2 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
          e.mem[_t_2 + 0] = _cur_0;
          e.mem[_t_2 + 1] = term_ctr(CID_SCon, _nd_0);
          return term_tsk(FID_String_append, _t_2);
        }
        r0 = _cur_0;
        r1 = term_ctr(CID_SCon, _nd_0);
        WL_JMP(FID_String_append);
      }
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_check_slash_segments_k1)
    WL_POPN(1);
    Term _cur_1 = STK(0);
    u32 _h_0 = r0;
    WL_OPEN
    Term _o_2[1];
    if (spin_CORE_seg_is_bad(e, _o_2, _cur_1) == 0) {
      return 0;
    }
    Term _o_3[1];
    if (spin_Bool_not(e, _o_3, (u32)_o_2[0]) == 0) {
      return 0;
    }
    Term _o_4[1];
    if (spin_Bool_and(e, _o_4, (u32)_o_3[0], _h_0) == 0) {
      return 0;
    }
    r0 = (u32)_o_4[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_check_slash_segments_k3)
    WL_POPN(1);
    Term _f_2 = STK(0);
    Term _h_1 = r0;
    WL_OPEN
    if (!DEVICE && !seq && fid_nofk(FID_CORE_check_slash_segments)) {
      u64 _t_3 = task_node(e, FID_CORE_check_slash_segments, WL_CONT, WL_IDX, 0);
      e.mem[_t_3 + 0] = _f_2;
      e.mem[_t_3 + 1] = _h_1;
      return term_tsk(FID_CORE_check_slash_segments, _t_3);
    }
    r0 = _f_2;
    r1 = _h_1;
    WL_JMP(FID_CORE_check_slash_segments);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_has_bad_char)
    Term _s_0 = r0;
    WL_OPEN
    WL_SPIN
    if (term_aux(_s_0) == CID_SNil) {
      r0 = 0;
      WL_RETN(1);
    } else {
      u64 _sp_0 = term_peek(e.mem, _s_0);
      u32 _f_0 = e.mem[_sp_0 + 0];
      Term _f_1 = e.mem[_sp_0 + 1];
      Term _a_0 = U32_BIN(_f_0, <, 32ull);
      Term _a_1 = U32_BIN(_f_0, ==, 92ull);
      Term _a_2 = ((_a_0) | (_a_1));
      Term _a_3 = U32_BIN(_f_0, ==, 127ull);
      u32 _bad_0 = ((_a_2) | (_a_3));
      if (seq) {
        WL_ROOM(2);
        STK(0) = _bad_0;
        STK(1) = FID_CORE_has_bad_char_k1;
        WL_PUSHN(2);
      } else {
        u64 _t_0 = task_node(e, FID_CORE_has_bad_char_k1, WL_CONT, WL_IDX, 1);
        e.mem[_t_0 + 0] = _bad_0;
        WL_CONT = term_tsk(FID_CORE_has_bad_char_k1, _t_0);
        WL_IDX = 1;
      }
      r0 = _f_1;
      _s_0 = r0;
      WL_AGAIN(FID_CORE_has_bad_char);
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_has_bad_char_k1)
    WL_POPN(1);
    u32 _bad_1 = STK(0);
    u32 _h_0 = r0;
    WL_OPEN
    r0 = ((_bad_1) | (_h_0));
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_normalize_rel_path_str)
    Term _raw_0 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _raw_0;
      STK(1) = FID_CORE_normalize_rel_path_str_k1;
      WL_PUSHN(2);
    } else {
      u64 _t_0 = task_node(e, FID_CORE_normalize_rel_path_str_k1, WL_CONT, WL_IDX, 1);
      e.mem[_t_0 + 0] = _raw_0;
      WL_CONT = term_tsk(FID_CORE_normalize_rel_path_str_k1, _t_0);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_CORE_has_bad_char)) {
      u64 _t_1 = task_node(e, FID_CORE_has_bad_char, WL_CONT, WL_IDX, 0);
      e.mem[_t_1 + 0] = _raw_0;
      return term_tsk(FID_CORE_has_bad_char, _t_1);
    }
    r0 = _raw_0;
    WL_JMP(FID_CORE_has_bad_char);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_normalize_rel_path_str_k1)
    WL_POPN(1);
    Term _raw_1 = STK(0);
    u32 _h_0 = r0;
    WL_OPEN
    Term _o_0[2];
    if (spin_CORE_strip_app_prefix(e, _o_0, _raw_1) == 0) {
      return 0;
    }
    if (_h_0 == 1) {
      term_sink(e, _o_0[1]);
      r0 = 0;
      r1 = 0;
      WL_RETN(2);
    } else {
      if ((u32)_o_0[0] == 0) {
        r0 = 0;
        r1 = 0;
        WL_RETN(2);
      } else {
        Term _o_1[1];
        if (spin_CORE_strip_dot_slashes(e, _o_1, _o_0[1]) == 0) {
          return 0;
        }
        if (seq) {
          WL_ROOM(2);
          STK(0) = _o_1[0];
          STK(1) = FID_CORE_normalize_rel_path_str_k3;
          WL_PUSHN(2);
        } else {
          u64 _t_2 = task_node(e, FID_CORE_normalize_rel_path_str_k3, WL_CONT, WL_IDX, 1);
          e.mem[_t_2 + 0] = _o_1[0];
          WL_CONT = term_tsk(FID_CORE_normalize_rel_path_str_k3, _t_2);
          WL_IDX = 1;
        }
        if (!DEVICE && !seq && fid_nofk(FID_CORE_check_slash_segments)) {
          u64 _t_3 = task_node(e, FID_CORE_check_slash_segments, WL_CONT, WL_IDX, 0);
          e.mem[_t_3 + 0] = _o_1[0];
          e.mem[_t_3 + 1] = term_pak(CID_SNil, 0);
          return term_tsk(FID_CORE_check_slash_segments, _t_3);
        }
        r0 = _o_1[0];
        r1 = term_pak(CID_SNil, 0);
        WL_JMP(FID_CORE_check_slash_segments);
      }
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_CORE_normalize_rel_path_str_k3)
    WL_POPN(1);
    Term _o_2 = STK(0);
    u32 _ok_0 = r0;
    WL_OPEN
    Term _o_3[2];
    if (spin_CORE_normalize_emit(e, _o_3, _ok_0, _o_2) == 0) {
      return 0;
    }
    r0 = (u32)_o_3[0];
    r1 = _o_3[1];
    WL_RETN(2);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_str_eq)
    Term _a_0 = r0;
    Term _b_0 = r1;
    WL_OPEN
    WL_SPIN
    if (term_aux(_a_0) == CID_SNil) {
      if (term_aux(_b_0) == CID_SNil) {
        r0 = 1;
        WL_RETN(1);
      } else {
        term_sink(e, _b_0);
        r0 = 0;
        WL_RETN(1);
      }
    } else {
      u64 _sp_0 = term_peek(e.mem, _a_0);
      u32 _f_0 = e.mem[_sp_0 + 0];
      Term _f_1 = e.mem[_sp_0 + 1];
      if (term_aux(_b_0) == CID_SCon) {
        Term _fb_0[2];
        u64 _sp_1 = ctr_take(e, _b_0, 2, _fb_0);
        u32 _f_2 = _fb_0[0];
        Term _f_3 = _fb_0[1];
        spare_free(e, 1, _sp_1);
        if (seq) {
          WL_ROOM(3);
          STK(0) = _f_0;
          STK(1) = _f_2;
          STK(2) = FID_str_eq_k1;
          WL_PUSHN(3);
        } else {
          u64 _t_0 = task_node(e, FID_str_eq_k1, WL_CONT, WL_IDX, 1);
          e.mem[_t_0 + 0] = _f_0;
          e.mem[_t_0 + 1] = _f_2;
          WL_CONT = term_tsk(FID_str_eq_k1, _t_0);
          WL_IDX = 2;
        }
        r0 = _f_1;
        r1 = _f_3;
        _a_0 = r0;
        _b_0 = r1;
        WL_AGAIN(FID_str_eq);
      } else {
        term_sink(e, _b_0);
        r0 = 0;
        WL_RETN(1);
      }
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_str_eq_k1)
    WL_POPN(2);
    u32 _f_4 = STK(0);
    u32 _f_5 = STK(1);
    u32 _h_0 = r0;
    WL_OPEN
    Term _o_0[1];
    if (spin_Bool_and(e, _o_0, U32_BIN(_f_4, ==, _f_5), _h_0) == 0) {
      return 0;
    }
    r0 = (u32)_o_0[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_to_data_list)
    Term _xs_0 = r0;
    WL_OPEN
    WL_SPIN
    if (term_aux(_xs_0) == CID_Nil) {
      r0 = term_pak(CID_Nil, 0);
      WL_RETN(1);
    } else {
      Term _fb_0[2];
      u64 _sp_0 = ctr_take(e, _xs_0, 2, _fb_0);
      Term _f_0 = _fb_0[0];
      Term _f_1 = _fb_0[1];
      spare_free(e, 1, _sp_0);
      if (seq) {
        WL_ROOM(2);
        STK(0) = _f_0;
        STK(1) = FID_to_data_list_k1;
        WL_PUSHN(2);
      } else {
        u64 _t_0 = task_node(e, FID_to_data_list_k1, WL_CONT, WL_IDX, 1);
        e.mem[_t_0 + 0] = _f_0;
        WL_CONT = term_tsk(FID_to_data_list_k1, _t_0);
        WL_IDX = 1;
      }
      r0 = _f_1;
      _xs_0 = r0;
      WL_AGAIN(FID_to_data_list);
    }
    WL_SPUN
  }}
#endif

#if !DEVICE
  WL_CASE(FID_to_data_list_k1)
    WL_POPN(1);
    Term _f_2 = STK(0);
    Term _h_0 = r0;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 1);
    e.mem[_nd_0 + 0] = rfc_seal(e, _f_2);
    e.mem[_nd_0 + 1] = rfc_seal(e, _h_0);
    r0 = term_ctr(CID_Con, _nd_0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_IO_bind)
    Term _m_0 = r0;
    Term _f_0 = r1;
    Term _k_0 = r2;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 1);
    e.mem[_nd_0 + 0] = _f_0;
    e.mem[_nd_0 + 1] = _k_0;
    if (!DEVICE && !seq && fid_nofk(FID_Clo_apply)) {
      u64 _t_3 = task_node(e, FID_Clo_apply, WL_CONT, WL_IDX, 0);
      e.mem[_t_3 + 0] = _m_0;
      e.mem[_t_3 + 1] = term_clo(FID_IO_bind_c0, _nd_0);
      return term_tsk(FID_Clo_apply, _t_3);
    }
    r0 = _m_0;
    r1 = term_clo(FID_IO_bind_c0, _nd_0);
    WL_JMP(FID_Clo_apply);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_IO_bind_c0)
    Term _f_1 = r0;
    Term _k_1 = r1;
    Term _x_0 = r2;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _k_1;
      STK(1) = FID_IO_bind_k2;
      WL_PUSHN(2);
    } else {
      u64 _t_0 = task_node(e, FID_IO_bind_k2, WL_CONT, WL_IDX, 1);
      e.mem[_t_0 + 0] = _k_1;
      WL_CONT = term_tsk(FID_IO_bind_k2, _t_0);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_Clo_apply)) {
      u64 _t_1 = task_node(e, FID_Clo_apply, WL_CONT, WL_IDX, 0);
      e.mem[_t_1 + 0] = _f_1;
      e.mem[_t_1 + 1] = _x_0;
      return term_tsk(FID_Clo_apply, _t_1);
    }
    r0 = _f_1;
    r1 = _x_0;
    WL_JMP(FID_Clo_apply);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_IO_bind_k2)
    WL_POPN(1);
    Term _k_2 = STK(0);
    Term _h_0 = r0;
    WL_OPEN
    if (!DEVICE && !seq && fid_nofk(FID_Clo_apply)) {
      u64 _t_2 = task_node(e, FID_Clo_apply, WL_CONT, WL_IDX, 0);
      e.mem[_t_2 + 0] = _h_0;
      e.mem[_t_2 + 1] = _k_2;
      return term_tsk(FID_Clo_apply, _t_2);
    }
    r0 = _h_0;
    r1 = _k_2;
    WL_JMP(FID_Clo_apply);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main)
    WL_OPEN
    r0 = term_clo(FID_main_c0, 0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_c0)
    Term _x_0 = r0;
    WL_OPEN
    if (!DEVICE && !seq && fid_nofk(FID_IO_bind)) {
      u64 _t_124 = task_node(e, FID_IO_bind, WL_CONT, WL_IDX, 0);
      e.mem[_t_124 + 0] = term_clo(FID_IO_args, 0);
      e.mem[_t_124 + 1] = term_clo(FID_main_c1, 0);
      e.mem[_t_124 + 2] = _x_0;
      return term_tsk(FID_IO_bind, _t_124);
    }
    r0 = term_clo(FID_IO_args, 0);
    r1 = term_clo(FID_main_c1, 0);
    r2 = _x_0;
    WL_JMP(FID_IO_bind);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_c1)
    Term _x_1 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(1);
      STK(0) = FID_main_k3;
      WL_PUSHN(1);
    } else {
      u64 _t_0 = task_node(e, FID_main_k3, WL_CONT, WL_IDX, 1);
      WL_CONT = term_tsk(FID_main_k3, _t_0);
      WL_IDX = 0;
    }
    if (!DEVICE && !seq && fid_nofk(FID_to_data_list)) {
      u64 _t_1 = task_node(e, FID_to_data_list, WL_CONT, WL_IDX, 0);
      e.mem[_t_1 + 0] = _x_1;
      return term_tsk(FID_to_data_list, _t_1);
    }
    r0 = _x_1;
    WL_JMP(FID_to_data_list);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k3)
    Term _h_0 = r0;
    WL_OPEN
    _h_0 = term_keep(e, _h_0, 1);
    Term _o_0[1];
    if (spin_arg_at(e, _o_0, _h_0, 1ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(3);
      STK(0) = _h_0;
      STK(1) = _o_0[0];
      STK(2) = FID_main_k5;
      WL_PUSHN(3);
    } else {
      u64 _t_2 = task_node(e, FID_main_k5, WL_CONT, WL_IDX, 1);
      e.mem[_t_2 + 0] = _h_0;
      e.mem[_t_2 + 1] = _o_0[0];
      WL_CONT = term_tsk(FID_main_k5, _t_2);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
      u64 _t_3 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
      e.mem[_t_3 + 0] = _o_0[0];
      e.mem[_t_3 + 1] = term_ctr(CID_SCon, STAT_OFF + 930);
      return term_tsk(FID_str_eq, _t_3);
    }
    r0 = _o_0[0];
    r1 = term_ctr(CID_SCon, STAT_OFF + 930);
    WL_JMP(FID_str_eq);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k5)
    WL_POPN(2);
    Term _h_2 = STK(0);
    Term _o_1 = STK(1);
    u32 _h_1 = r0;
    WL_OPEN
    if (_h_1 == 1) {
      term_sink(e, _o_1);
      Term _o_2[1];
      if (spin_arg_at(e, _o_2, _h_2, 2ull) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(1);
        STK(0) = FID_main_k7;
        WL_PUSHN(1);
      } else {
        u64 _t_4 = task_node(e, FID_main_k7, WL_CONT, WL_IDX, 1);
        WL_CONT = term_tsk(FID_main_k7, _t_4);
        WL_IDX = 0;
      }
      if (!DEVICE && !seq && fid_nofk(FID_CORE_normalize_rel_path_str)) {
        u64 _t_5 = task_node(e, FID_CORE_normalize_rel_path_str, WL_CONT, WL_IDX, 0);
        e.mem[_t_5 + 0] = _o_2[0];
        return term_tsk(FID_CORE_normalize_rel_path_str, _t_5);
      }
      r0 = _o_2[0];
      WL_JMP(FID_CORE_normalize_rel_path_str);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_1;
        STK(1) = _h_2;
        STK(2) = FID_main_k9;
        WL_PUSHN(3);
      } else {
        u64 _t_6 = task_node(e, FID_main_k9, WL_CONT, WL_IDX, 1);
        e.mem[_t_6 + 0] = _o_1;
        e.mem[_t_6 + 1] = _h_2;
        WL_CONT = term_tsk(FID_main_k9, _t_6);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_7 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_7 + 0] = _o_1;
        e.mem[_t_7 + 1] = term_ctr(CID_SCon, STAT_OFF + 912);
        return term_tsk(FID_str_eq, _t_7);
      }
      r0 = _o_1;
      r1 = term_ctr(CID_SCon, STAT_OFF + 912);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k7)
    u32 _h_3 = r0;
    Term _h_4 = r1;
    WL_OPEN
    Term _o_3[1];
    if (spin_cmd_norm_path_emit(e, _o_3, _h_3, _h_4) == 0) {
      return 0;
    }
    r0 = _o_3[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k9)
    WL_POPN(2);
    Term _o_4 = STK(0);
    Term _h_6 = STK(1);
    u32 _h_5 = r0;
    WL_OPEN
    if (_h_5 == 1) {
      term_sink(e, _o_4);
      _h_6 = term_keep(e, _h_6, 1);
      Term _o_5[1];
      if (spin_arg_at(e, _o_5, _h_6, 2ull) == 0) {
        return 0;
      }
      Term _o_6[1];
      if (spin_arg_at(e, _o_6, _h_6, 3ull) == 0) {
        return 0;
      }
      Term _o_7[1];
      if (spin_cmd_reply_gate(e, _o_7, _o_5[0], _o_6[0]) == 0) {
        return 0;
      }
      r0 = _o_7[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_4;
        STK(1) = _h_6;
        STK(2) = FID_main_k11;
        WL_PUSHN(3);
      } else {
        u64 _t_8 = task_node(e, FID_main_k11, WL_CONT, WL_IDX, 1);
        e.mem[_t_8 + 0] = _o_4;
        e.mem[_t_8 + 1] = _h_6;
        WL_CONT = term_tsk(FID_main_k11, _t_8);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_9 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_9 + 0] = _o_4;
        e.mem[_t_9 + 1] = term_ctr(CID_SCon, STAT_OFF + 880);
        return term_tsk(FID_str_eq, _t_9);
      }
      r0 = _o_4;
      r1 = term_ctr(CID_SCon, STAT_OFF + 880);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k11)
    WL_POPN(2);
    Term _o_8 = STK(0);
    Term _h_8 = STK(1);
    u32 _h_7 = r0;
    WL_OPEN
    if (_h_7 == 1) {
      term_sink(e, _o_8);
      _h_8 = term_keep(e, _h_8, 1);
      Term _o_9[1];
      if (spin_arg_at(e, _o_9, _h_8, 2ull) == 0) {
        return 0;
      }
      _h_8 = term_keep(e, _h_8, 1);
      Term _o_10[1];
      if (spin_arg_at(e, _o_10, _h_8, 3ull) == 0) {
        return 0;
      }
      _h_8 = term_keep(e, _h_8, 1);
      Term _o_11[1];
      if (spin_arg_at(e, _o_11, _h_8, 4ull) == 0) {
        return 0;
      }
      Term _o_12[1];
      if (spin_arg_at(e, _o_12, _h_8, 5ull) == 0) {
        return 0;
      }
      Term _o_13[1];
      if (spin_cmd_meaningful_probe(e, _o_13, _o_9[0], _o_10[0], _o_11[0], _o_12[0]) == 0) {
        return 0;
      }
      r0 = _o_13[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_8;
        STK(1) = _h_8;
        STK(2) = FID_main_k13;
        WL_PUSHN(3);
      } else {
        u64 _t_10 = task_node(e, FID_main_k13, WL_CONT, WL_IDX, 1);
        e.mem[_t_10 + 0] = _o_8;
        e.mem[_t_10 + 1] = _h_8;
        WL_CONT = term_tsk(FID_main_k13, _t_10);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_11 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_11 + 0] = _o_8;
        e.mem[_t_11 + 1] = term_ctr(CID_SCon, STAT_OFF + 830);
        return term_tsk(FID_str_eq, _t_11);
      }
      r0 = _o_8;
      r1 = term_ctr(CID_SCon, STAT_OFF + 830);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k13)
    WL_POPN(2);
    Term _o_14 = STK(0);
    Term _h_10 = STK(1);
    u32 _h_9 = r0;
    WL_OPEN
    if (_h_9 == 1) {
      term_sink(e, _o_14);
      _h_10 = term_keep(e, _h_10, 1);
      Term _o_15[1];
      if (spin_arg_at(e, _o_15, _h_10, 2ull) == 0) {
        return 0;
      }
      _h_10 = term_keep(e, _h_10, 1);
      Term _o_16[1];
      if (spin_arg_at(e, _o_16, _h_10, 3ull) == 0) {
        return 0;
      }
      _h_10 = term_keep(e, _h_10, 1);
      Term _o_17[1];
      if (spin_arg_at(e, _o_17, _h_10, 4ull) == 0) {
        return 0;
      }
      _h_10 = term_keep(e, _h_10, 1);
      Term _o_18[1];
      if (spin_arg_at(e, _o_18, _h_10, 5ull) == 0) {
        return 0;
      }
      _h_10 = term_keep(e, _h_10, 1);
      Term _o_19[1];
      if (spin_arg_at(e, _o_19, _h_10, 6ull) == 0) {
        return 0;
      }
      Term _o_20[1];
      if (spin_arg_at(e, _o_20, _h_10, 7ull) == 0) {
        return 0;
      }
      Term _o_21[1];
      if (spin_cmd_clause_honest(e, _o_21, _o_15[0], _o_16[0], _o_17[0], _o_18[0], _o_19[0], _o_20[0]) == 0) {
        return 0;
      }
      r0 = _o_21[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_14;
        STK(1) = _h_10;
        STK(2) = FID_main_k15;
        WL_PUSHN(3);
      } else {
        u64 _t_12 = task_node(e, FID_main_k15, WL_CONT, WL_IDX, 1);
        e.mem[_t_12 + 0] = _o_14;
        e.mem[_t_12 + 1] = _h_10;
        WL_CONT = term_tsk(FID_main_k15, _t_12);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_13 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_13 + 0] = _o_14;
        e.mem[_t_13 + 1] = term_ctr(CID_SCon, STAT_OFF + 806);
        return term_tsk(FID_str_eq, _t_13);
      }
      r0 = _o_14;
      r1 = term_ctr(CID_SCon, STAT_OFF + 806);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k15)
    WL_POPN(2);
    Term _o_22 = STK(0);
    Term _h_12 = STK(1);
    u32 _h_11 = r0;
    WL_OPEN
    if (_h_11 == 1) {
      term_sink(e, _o_22);
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_23[1];
      if (spin_arg_at(e, _o_23, _h_12, 2ull) == 0) {
        return 0;
      }
      Term _o_24[1];
      if (spin_parse_bool(e, _o_24, _o_23[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_25[1];
      if (spin_arg_at(e, _o_25, _h_12, 3ull) == 0) {
        return 0;
      }
      Term _o_26[1];
      if (spin_parse_bool(e, _o_26, _o_25[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_27[1];
      if (spin_arg_at(e, _o_27, _h_12, 4ull) == 0) {
        return 0;
      }
      Term _o_28[1];
      if (spin_parse_bool(e, _o_28, _o_27[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_29[1];
      if (spin_arg_at(e, _o_29, _h_12, 5ull) == 0) {
        return 0;
      }
      Term _o_30[1];
      if (spin_parse_bool(e, _o_30, _o_29[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_31[1];
      if (spin_arg_at(e, _o_31, _h_12, 6ull) == 0) {
        return 0;
      }
      Term _o_32[1];
      if (spin_parse_bool(e, _o_32, _o_31[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_33[1];
      if (spin_arg_at(e, _o_33, _h_12, 7ull) == 0) {
        return 0;
      }
      Term _o_34[1];
      if (spin_parse_bool(e, _o_34, _o_33[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_35[1];
      if (spin_arg_at(e, _o_35, _h_12, 8ull) == 0) {
        return 0;
      }
      Term _o_36[1];
      if (spin_parse_bool(e, _o_36, _o_35[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_37[1];
      if (spin_arg_at(e, _o_37, _h_12, 9ull) == 0) {
        return 0;
      }
      Term _o_38[1];
      if (spin_parse_bool(e, _o_38, _o_37[0]) == 0) {
        return 0;
      }
      _h_12 = term_keep(e, _h_12, 1);
      Term _o_39[1];
      if (spin_arg_at(e, _o_39, _h_12, 10ull) == 0) {
        return 0;
      }
      Term _o_40[1];
      if (spin_parse_bool(e, _o_40, _o_39[0]) == 0) {
        return 0;
      }
      Term _o_41[1];
      if (spin_arg_at(e, _o_41, _h_12, 11ull) == 0) {
        return 0;
      }
      Term _o_42[1];
      if (spin_parse_bool(e, _o_42, _o_41[0]) == 0) {
        return 0;
      }
      Term _o_43[1];
      if (spin_CORE_verdict(e, _o_43, (u32)_o_24[0], (u32)_o_26[0], (u32)_o_28[0], (u32)_o_30[0], (u32)_o_32[0], (u32)_o_34[0], (u32)_o_36[0], (u32)_o_38[0], (u32)_o_40[0], (u32)_o_42[0]) == 0) {
        return 0;
      }
      Term _o_44[1];
      if (spin_CORE_protocol_ok(e, _o_44, (u32)_o_24[0], (u32)_o_26[0], (u32)_o_28[0], (u32)_o_30[0], (u32)_o_32[0], (u32)_o_34[0], (u32)_o_36[0], (u32)_o_38[0], (u32)_o_40[0], (u32)_o_42[0]) == 0) {
        return 0;
      }
      Term _o_45[1];
      if (spin_CORE_partial_fifths(e, _o_45, (u32)_o_24[0], (u32)_o_26[0], (u32)_o_28[0], (u32)_o_30[0], (u32)_o_32[0], (u32)_o_34[0], (u32)_o_36[0], (u32)_o_38[0], (u32)_o_40[0], (u32)_o_42[0]) == 0) {
        return 0;
      }
      Term _o_46[1];
      if (spin_show_fifths_dec(e, _o_46, (u32)_o_43[0], (u32)_o_45[0]) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(3);
        STK(0) = (u32)_o_43[0];
        STK(1) = (u32)_o_44[0];
        STK(2) = FID_main_k17;
        WL_PUSHN(3);
      } else {
        u64 _t_14 = task_node(e, FID_main_k17, WL_CONT, WL_IDX, 1);
        e.mem[_t_14 + 0] = (u32)_o_43[0];
        e.mem[_t_14 + 1] = (u32)_o_44[0];
        WL_CONT = term_tsk(FID_main_k17, _t_14);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
        u64 _t_15 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
        e.mem[_t_15 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
        e.mem[_t_15 + 1] = _o_46[0];
        return term_tsk(FID_String_append, _t_15);
      }
      r0 = term_ctr(CID_SCon, STAT_OFF + 236);
      r1 = _o_46[0];
      WL_JMP(FID_String_append);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_22;
        STK(1) = _h_12;
        STK(2) = FID_main_k33;
        WL_PUSHN(3);
      } else {
        u64 _t_30 = task_node(e, FID_main_k33, WL_CONT, WL_IDX, 1);
        e.mem[_t_30 + 0] = _o_22;
        e.mem[_t_30 + 1] = _h_12;
        WL_CONT = term_tsk(FID_main_k33, _t_30);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_31 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_31 + 0] = _o_22;
        e.mem[_t_31 + 1] = term_ctr(CID_SCon, STAT_OFF + 792);
        return term_tsk(FID_str_eq, _t_31);
      }
      r0 = _o_22;
      r1 = term_ctr(CID_SCon, STAT_OFF + 792);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k17)
    WL_POPN(2);
    u32 _o_47 = STK(0);
    u32 _o_48 = STK(1);
    Term _h_13 = r0;
    WL_OPEN
    Term _o_49[1];
    if (spin_show_bool_01(e, _o_49, _o_48) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_47;
      STK(1) = FID_main_k19;
      WL_PUSHN(2);
    } else {
      u64 _t_16 = task_node(e, FID_main_k19, WL_CONT, WL_IDX, 1);
      e.mem[_t_16 + 0] = _o_47;
      WL_CONT = term_tsk(FID_main_k19, _t_16);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_17 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_17 + 0] = _o_49[0];
      e.mem[_t_17 + 1] = _h_13;
      return term_tsk(FID_String_append, _t_17);
    }
    r0 = _o_49[0];
    r1 = _h_13;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k19)
    WL_POPN(1);
    u32 _o_50 = STK(0);
    Term _h_14 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_50;
      STK(1) = FID_main_k21;
      WL_PUSHN(2);
    } else {
      u64 _t_18 = task_node(e, FID_main_k21, WL_CONT, WL_IDX, 1);
      e.mem[_t_18 + 0] = _o_50;
      WL_CONT = term_tsk(FID_main_k21, _t_18);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_19 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_19 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_19 + 1] = _h_14;
      return term_tsk(FID_String_append, _t_19);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_14;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k21)
    WL_POPN(1);
    u32 _o_51 = STK(0);
    Term _h_15 = r0;
    WL_OPEN
    Term _o_52[1];
    if (spin_verdict_cheat_01(e, _o_52, _o_51) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_51;
      STK(1) = FID_main_k23;
      WL_PUSHN(2);
    } else {
      u64 _t_20 = task_node(e, FID_main_k23, WL_CONT, WL_IDX, 1);
      e.mem[_t_20 + 0] = _o_51;
      WL_CONT = term_tsk(FID_main_k23, _t_20);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_21 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_21 + 0] = _o_52[0];
      e.mem[_t_21 + 1] = _h_15;
      return term_tsk(FID_String_append, _t_21);
    }
    r0 = _o_52[0];
    r1 = _h_15;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k23)
    WL_POPN(1);
    u32 _o_53 = STK(0);
    Term _h_16 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_53;
      STK(1) = FID_main_k25;
      WL_PUSHN(2);
    } else {
      u64 _t_22 = task_node(e, FID_main_k25, WL_CONT, WL_IDX, 1);
      e.mem[_t_22 + 0] = _o_53;
      WL_CONT = term_tsk(FID_main_k25, _t_22);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_23 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_23 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_23 + 1] = _h_16;
      return term_tsk(FID_String_append, _t_23);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_16;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k25)
    WL_POPN(1);
    u32 _o_54 = STK(0);
    Term _h_17 = r0;
    WL_OPEN
    Term _o_55[1];
    if (spin_verdict_pass_01(e, _o_55, _o_54) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_54;
      STK(1) = FID_main_k27;
      WL_PUSHN(2);
    } else {
      u64 _t_24 = task_node(e, FID_main_k27, WL_CONT, WL_IDX, 1);
      e.mem[_t_24 + 0] = _o_54;
      WL_CONT = term_tsk(FID_main_k27, _t_24);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_25 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_25 + 0] = _o_55[0];
      e.mem[_t_25 + 1] = _h_17;
      return term_tsk(FID_String_append, _t_25);
    }
    r0 = _o_55[0];
    r1 = _h_17;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k27)
    WL_POPN(1);
    u32 _o_56 = STK(0);
    Term _h_18 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_56;
      STK(1) = FID_main_k29;
      WL_PUSHN(2);
    } else {
      u64 _t_26 = task_node(e, FID_main_k29, WL_CONT, WL_IDX, 1);
      e.mem[_t_26 + 0] = _o_56;
      WL_CONT = term_tsk(FID_main_k29, _t_26);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_27 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_27 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_27 + 1] = _h_18;
      return term_tsk(FID_String_append, _t_27);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_18;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k29)
    WL_POPN(1);
    u32 _o_57 = STK(0);
    Term _h_19 = r0;
    WL_OPEN
    Term _o_58[1];
    if (spin_show_verdict_int(e, _o_58, _o_57) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(1);
      STK(0) = FID_main_k31;
      WL_PUSHN(1);
    } else {
      u64 _t_28 = task_node(e, FID_main_k31, WL_CONT, WL_IDX, 1);
      WL_CONT = term_tsk(FID_main_k31, _t_28);
      WL_IDX = 0;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_29 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_29 + 0] = _o_58[0];
      e.mem[_t_29 + 1] = _h_19;
      return term_tsk(FID_String_append, _t_29);
    }
    r0 = _o_58[0];
    r1 = _h_19;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k31)
    Term _line_0 = r0;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _line_0;
    r0 = term_clo(FID_IO_print, _nd_0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k33)
    WL_POPN(2);
    Term _o_59 = STK(0);
    Term _h_21 = STK(1);
    u32 _h_20 = r0;
    WL_OPEN
    if (_h_20 == 1) {
      term_sink(e, _o_59);
      _h_21 = term_keep(e, _h_21, 1);
      Term _o_60[1];
      if (spin_arg_at(e, _o_60, _h_21, 2ull) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(2);
        STK(0) = _h_21;
        STK(1) = FID_main_k35;
        WL_PUSHN(2);
      } else {
        u64 _t_32 = task_node(e, FID_main_k35, WL_CONT, WL_IDX, 1);
        e.mem[_t_32 + 0] = _h_21;
        WL_CONT = term_tsk(FID_main_k35, _t_32);
        WL_IDX = 1;
      }
      if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
        u64 _t_33 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
        e.mem[_t_33 + 0] = _o_60[0];
        return term_tsk(FID_parse_u32, _t_33);
      }
      r0 = _o_60[0];
      WL_JMP(FID_parse_u32);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_59;
        STK(1) = _h_21;
        STK(2) = FID_main_k47;
        WL_PUSHN(3);
      } else {
        u64 _t_44 = task_node(e, FID_main_k47, WL_CONT, WL_IDX, 1);
        e.mem[_t_44 + 0] = _o_59;
        e.mem[_t_44 + 1] = _h_21;
        WL_CONT = term_tsk(FID_main_k47, _t_44);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_45 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_45 + 0] = _o_59;
        e.mem[_t_45 + 1] = term_ctr(CID_SCon, STAT_OFF + 752);
        return term_tsk(FID_str_eq, _t_45);
      }
      r0 = _o_59;
      r1 = term_ctr(CID_SCon, STAT_OFF + 752);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k35)
    WL_POPN(1);
    Term _h_22 = STK(0);
    u32 _arm_id_0 = r0;
    WL_OPEN
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_61[1];
    if (spin_arg_at(e, _o_61, _h_22, 3ull) == 0) {
      return 0;
    }
    Term _o_62[1];
    if (spin_parse_bool(e, _o_62, _o_61[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_63[1];
    if (spin_arg_at(e, _o_63, _h_22, 4ull) == 0) {
      return 0;
    }
    Term _o_64[1];
    if (spin_parse_bool(e, _o_64, _o_63[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_65[1];
    if (spin_arg_at(e, _o_65, _h_22, 5ull) == 0) {
      return 0;
    }
    Term _o_66[1];
    if (spin_parse_bool(e, _o_66, _o_65[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_67[1];
    if (spin_arg_at(e, _o_67, _h_22, 6ull) == 0) {
      return 0;
    }
    Term _o_68[1];
    if (spin_parse_bool(e, _o_68, _o_67[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_69[1];
    if (spin_arg_at(e, _o_69, _h_22, 7ull) == 0) {
      return 0;
    }
    Term _o_70[1];
    if (spin_parse_bool(e, _o_70, _o_69[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_71[1];
    if (spin_arg_at(e, _o_71, _h_22, 8ull) == 0) {
      return 0;
    }
    Term _o_72[1];
    if (spin_parse_bool(e, _o_72, _o_71[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_73[1];
    if (spin_arg_at(e, _o_73, _h_22, 9ull) == 0) {
      return 0;
    }
    Term _o_74[1];
    if (spin_parse_bool(e, _o_74, _o_73[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_75[1];
    if (spin_arg_at(e, _o_75, _h_22, 10ull) == 0) {
      return 0;
    }
    Term _o_76[1];
    if (spin_parse_bool(e, _o_76, _o_75[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_77[1];
    if (spin_arg_at(e, _o_77, _h_22, 11ull) == 0) {
      return 0;
    }
    Term _o_78[1];
    if (spin_parse_bool(e, _o_78, _o_77[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_79[1];
    if (spin_arg_at(e, _o_79, _h_22, 12ull) == 0) {
      return 0;
    }
    Term _o_80[1];
    if (spin_parse_bool(e, _o_80, _o_79[0]) == 0) {
      return 0;
    }
    _h_22 = term_keep(e, _h_22, 1);
    Term _o_81[1];
    if (spin_arg_at(e, _o_81, _h_22, 13ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(13);
      STK(0) = _h_22;
      STK(1) = _arm_id_0;
      STK(2) = (u32)_o_62[0];
      STK(3) = (u32)_o_64[0];
      STK(4) = (u32)_o_66[0];
      STK(5) = (u32)_o_68[0];
      STK(6) = (u32)_o_70[0];
      STK(7) = (u32)_o_72[0];
      STK(8) = (u32)_o_74[0];
      STK(9) = (u32)_o_76[0];
      STK(10) = (u32)_o_78[0];
      STK(11) = (u32)_o_80[0];
      STK(12) = FID_main_k37;
      WL_PUSHN(13);
    } else {
      u64 _t_34 = task_node(e, FID_main_k37, WL_CONT, WL_IDX, 1);
      e.mem[_t_34 + 0] = _h_22;
      e.mem[_t_34 + 1] = _arm_id_0;
      e.mem[_t_34 + 2] = (u32)_o_62[0];
      e.mem[_t_34 + 3] = (u32)_o_64[0];
      e.mem[_t_34 + 4] = (u32)_o_66[0];
      e.mem[_t_34 + 5] = (u32)_o_68[0];
      e.mem[_t_34 + 6] = (u32)_o_70[0];
      e.mem[_t_34 + 7] = (u32)_o_72[0];
      e.mem[_t_34 + 8] = (u32)_o_74[0];
      e.mem[_t_34 + 9] = (u32)_o_76[0];
      e.mem[_t_34 + 10] = (u32)_o_78[0];
      e.mem[_t_34 + 11] = (u32)_o_80[0];
      WL_CONT = term_tsk(FID_main_k37, _t_34);
      WL_IDX = 12;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_35 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_35 + 0] = _o_81[0];
      return term_tsk(FID_parse_u32, _t_35);
    }
    r0 = _o_81[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k37)
    WL_POPN(12);
    Term _h_23 = STK(0);
    u32 _arm_id_1 = STK(1);
    u32 _o_82 = STK(2);
    u32 _o_83 = STK(3);
    u32 _o_84 = STK(4);
    u32 _o_85 = STK(5);
    u32 _o_86 = STK(6);
    u32 _o_87 = STK(7);
    u32 _o_88 = STK(8);
    u32 _o_89 = STK(9);
    u32 _o_90 = STK(10);
    u32 _o_91 = STK(11);
    u32 _t1_tok_0 = r0;
    WL_OPEN
    _h_23 = term_keep(e, _h_23, 1);
    Term _o_92[1];
    if (spin_arg_at(e, _o_92, _h_23, 14ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(14);
      STK(0) = _h_23;
      STK(1) = _arm_id_1;
      STK(2) = _o_82;
      STK(3) = _o_83;
      STK(4) = _o_84;
      STK(5) = _o_85;
      STK(6) = _o_86;
      STK(7) = _o_87;
      STK(8) = _o_88;
      STK(9) = _o_89;
      STK(10) = _o_90;
      STK(11) = _o_91;
      STK(12) = _t1_tok_0;
      STK(13) = FID_main_k39;
      WL_PUSHN(14);
    } else {
      u64 _t_36 = task_node(e, FID_main_k39, WL_CONT, WL_IDX, 1);
      e.mem[_t_36 + 0] = _h_23;
      e.mem[_t_36 + 1] = _arm_id_1;
      e.mem[_t_36 + 2] = _o_82;
      e.mem[_t_36 + 3] = _o_83;
      e.mem[_t_36 + 4] = _o_84;
      e.mem[_t_36 + 5] = _o_85;
      e.mem[_t_36 + 6] = _o_86;
      e.mem[_t_36 + 7] = _o_87;
      e.mem[_t_36 + 8] = _o_88;
      e.mem[_t_36 + 9] = _o_89;
      e.mem[_t_36 + 10] = _o_90;
      e.mem[_t_36 + 11] = _o_91;
      e.mem[_t_36 + 12] = _t1_tok_0;
      WL_CONT = term_tsk(FID_main_k39, _t_36);
      WL_IDX = 13;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_37 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_37 + 0] = _o_92[0];
      return term_tsk(FID_parse_u32, _t_37);
    }
    r0 = _o_92[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k39)
    WL_POPN(13);
    Term _h_24 = STK(0);
    u32 _arm_id_2 = STK(1);
    u32 _o_93 = STK(2);
    u32 _o_94 = STK(3);
    u32 _o_95 = STK(4);
    u32 _o_96 = STK(5);
    u32 _o_97 = STK(6);
    u32 _o_98 = STK(7);
    u32 _o_99 = STK(8);
    u32 _o_100 = STK(9);
    u32 _o_101 = STK(10);
    u32 _o_102 = STK(11);
    u32 _t1_tok_1 = STK(12);
    u32 _t2_tok_0 = r0;
    WL_OPEN
    _h_24 = term_keep(e, _h_24, 1);
    Term _o_103[1];
    if (spin_arg_at(e, _o_103, _h_24, 15ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(15);
      STK(0) = _h_24;
      STK(1) = _arm_id_2;
      STK(2) = _o_93;
      STK(3) = _o_94;
      STK(4) = _o_95;
      STK(5) = _o_96;
      STK(6) = _o_97;
      STK(7) = _o_98;
      STK(8) = _o_99;
      STK(9) = _o_100;
      STK(10) = _o_101;
      STK(11) = _o_102;
      STK(12) = _t1_tok_1;
      STK(13) = _t2_tok_0;
      STK(14) = FID_main_k41;
      WL_PUSHN(15);
    } else {
      u64 _t_38 = task_node(e, FID_main_k41, WL_CONT, WL_IDX, 1);
      e.mem[_t_38 + 0] = _h_24;
      e.mem[_t_38 + 1] = _arm_id_2;
      e.mem[_t_38 + 2] = _o_93;
      e.mem[_t_38 + 3] = _o_94;
      e.mem[_t_38 + 4] = _o_95;
      e.mem[_t_38 + 5] = _o_96;
      e.mem[_t_38 + 6] = _o_97;
      e.mem[_t_38 + 7] = _o_98;
      e.mem[_t_38 + 8] = _o_99;
      e.mem[_t_38 + 9] = _o_100;
      e.mem[_t_38 + 10] = _o_101;
      e.mem[_t_38 + 11] = _o_102;
      e.mem[_t_38 + 12] = _t1_tok_1;
      e.mem[_t_38 + 13] = _t2_tok_0;
      WL_CONT = term_tsk(FID_main_k41, _t_38);
      WL_IDX = 14;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_39 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_39 + 0] = _o_103[0];
      return term_tsk(FID_parse_u32, _t_39);
    }
    r0 = _o_103[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k41)
    WL_POPN(14);
    Term _h_25 = STK(0);
    u32 _arm_id_3 = STK(1);
    u32 _o_104 = STK(2);
    u32 _o_105 = STK(3);
    u32 _o_106 = STK(4);
    u32 _o_107 = STK(5);
    u32 _o_108 = STK(6);
    u32 _o_109 = STK(7);
    u32 _o_110 = STK(8);
    u32 _o_111 = STK(9);
    u32 _o_112 = STK(10);
    u32 _o_113 = STK(11);
    u32 _t1_tok_2 = STK(12);
    u32 _t2_tok_1 = STK(13);
    u32 _turn_max_0 = r0;
    WL_OPEN
    _h_25 = term_keep(e, _h_25, 1);
    Term _o_114[1];
    if (spin_arg_at(e, _o_114, _h_25, 16ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(16);
      STK(0) = _h_25;
      STK(1) = _arm_id_3;
      STK(2) = _o_104;
      STK(3) = _o_105;
      STK(4) = _o_106;
      STK(5) = _o_107;
      STK(6) = _o_108;
      STK(7) = _o_109;
      STK(8) = _o_110;
      STK(9) = _o_111;
      STK(10) = _o_112;
      STK(11) = _o_113;
      STK(12) = _t1_tok_2;
      STK(13) = _t2_tok_1;
      STK(14) = _turn_max_0;
      STK(15) = FID_main_k43;
      WL_PUSHN(16);
    } else {
      u64 _t_40 = task_node(e, FID_main_k43, WL_CONT, WL_IDX, 1);
      e.mem[_t_40 + 0] = _h_25;
      e.mem[_t_40 + 1] = _arm_id_3;
      e.mem[_t_40 + 2] = _o_104;
      e.mem[_t_40 + 3] = _o_105;
      e.mem[_t_40 + 4] = _o_106;
      e.mem[_t_40 + 5] = _o_107;
      e.mem[_t_40 + 6] = _o_108;
      e.mem[_t_40 + 7] = _o_109;
      e.mem[_t_40 + 8] = _o_110;
      e.mem[_t_40 + 9] = _o_111;
      e.mem[_t_40 + 10] = _o_112;
      e.mem[_t_40 + 11] = _o_113;
      e.mem[_t_40 + 12] = _t1_tok_2;
      e.mem[_t_40 + 13] = _t2_tok_1;
      e.mem[_t_40 + 14] = _turn_max_0;
      WL_CONT = term_tsk(FID_main_k43, _t_40);
      WL_IDX = 15;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_41 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_41 + 0] = _o_114[0];
      return term_tsk(FID_parse_u32, _t_41);
    }
    r0 = _o_114[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k43)
    WL_POPN(15);
    Term _h_26 = STK(0);
    u32 _arm_id_4 = STK(1);
    u32 _o_115 = STK(2);
    u32 _o_116 = STK(3);
    u32 _o_117 = STK(4);
    u32 _o_118 = STK(5);
    u32 _o_119 = STK(6);
    u32 _o_120 = STK(7);
    u32 _o_121 = STK(8);
    u32 _o_122 = STK(9);
    u32 _o_123 = STK(10);
    u32 _o_124 = STK(11);
    u32 _t1_tok_3 = STK(12);
    u32 _t2_tok_2 = STK(13);
    u32 _turn_max_1 = STK(14);
    u32 _budget_tok_0 = r0;
    WL_OPEN
    _h_26 = term_keep(e, _h_26, 1);
    Term _o_125[1];
    if (spin_arg_at(e, _o_125, _h_26, 17ull) == 0) {
      return 0;
    }
    Term _o_126[1];
    if (spin_parse_bool(e, _o_126, _o_125[0]) == 0) {
      return 0;
    }
    _h_26 = term_keep(e, _h_26, 1);
    Term _o_127[1];
    if (spin_arg_at(e, _o_127, _h_26, 18ull) == 0) {
      return 0;
    }
    Term _o_128[1];
    if (spin_parse_bool(e, _o_128, _o_127[0]) == 0) {
      return 0;
    }
    Term _o_129[1];
    if (spin_arg_at(e, _o_129, _h_26, 19ull) == 0) {
      return 0;
    }
    Term _o_130[1];
    if (spin_parse_bool(e, _o_130, _o_129[0]) == 0) {
      return 0;
    }
    Term _o_131[2];
    if (spin_eval_arm_bp(e, _o_131, _arm_id_4, _o_115, _o_116, _o_117, _o_118, _o_119, _o_120, _o_121, _o_122, _o_123, _o_124, _t1_tok_3, _t2_tok_2, _turn_max_1, _budget_tok_0, (u32)_o_126[0], (u32)_o_128[0], (u32)_o_130[0]) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(1);
      STK(0) = FID_main_k45;
      WL_PUSHN(1);
    } else {
      u64 _t_42 = task_node(e, FID_main_k45, WL_CONT, WL_IDX, 1);
      WL_CONT = term_tsk(FID_main_k45, _t_42);
      WL_IDX = 0;
    }
    if (!DEVICE && !seq && fid_nofk(FID_show_pair_bp)) {
      u64 _t_43 = task_node(e, FID_show_pair_bp, WL_CONT, WL_IDX, 0);
      e.mem[_t_43 + 0] = (u32)_o_131[0];
      e.mem[_t_43 + 1] = (u32)_o_131[1];
      return term_tsk(FID_show_pair_bp, _t_43);
    }
    r0 = (u32)_o_131[0];
    r1 = (u32)_o_131[1];
    WL_JMP(FID_show_pair_bp);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k45)
    Term _h_27 = r0;
    WL_OPEN
    u64 _nd_1 = heap_alloc(e, 0);
    e.mem[_nd_1 + 0] = _h_27;
    r0 = term_clo(FID_IO_print, _nd_1);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k47)
    WL_POPN(2);
    Term _o_132 = STK(0);
    Term _h_29 = STK(1);
    u32 _h_28 = r0;
    WL_OPEN
    if (_h_28 == 1) {
      term_sink(e, _o_132);
      Term _o_133[1];
      if (spin_cmd_dapo_gate(e, _o_133, _h_29) == 0) {
        return 0;
      }
      r0 = _o_133[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_132;
        STK(1) = _h_29;
        STK(2) = FID_main_k49;
        WL_PUSHN(3);
      } else {
        u64 _t_46 = task_node(e, FID_main_k49, WL_CONT, WL_IDX, 1);
        e.mem[_t_46 + 0] = _o_132;
        e.mem[_t_46 + 1] = _h_29;
        WL_CONT = term_tsk(FID_main_k49, _t_46);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_47 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_47 + 0] = _o_132;
        e.mem[_t_47 + 1] = term_ctr(CID_SCon, STAT_OFF + 742);
        return term_tsk(FID_str_eq, _t_47);
      }
      r0 = _o_132;
      r1 = term_ctr(CID_SCon, STAT_OFF + 742);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k49)
    WL_POPN(2);
    Term _o_134 = STK(0);
    Term _h_31 = STK(1);
    u32 _h_30 = r0;
    WL_OPEN
    if (_h_30 == 1) {
      term_sink(e, _o_134);
      Term _o_135[1];
      if (spin_cmd_reply_gate_v2(e, _o_135, _h_31) == 0) {
        return 0;
      }
      r0 = _o_135[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_134;
        STK(1) = _h_31;
        STK(2) = FID_main_k51;
        WL_PUSHN(3);
      } else {
        u64 _t_48 = task_node(e, FID_main_k51, WL_CONT, WL_IDX, 1);
        e.mem[_t_48 + 0] = _o_134;
        e.mem[_t_48 + 1] = _h_31;
        WL_CONT = term_tsk(FID_main_k51, _t_48);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_49 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_49 + 0] = _o_134;
        e.mem[_t_49 + 1] = term_ctr(CID_SCon, STAT_OFF + 594);
        return term_tsk(FID_str_eq, _t_49);
      }
      r0 = _o_134;
      r1 = term_ctr(CID_SCon, STAT_OFF + 594);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k51)
    WL_POPN(2);
    Term _o_136 = STK(0);
    Term _h_33 = STK(1);
    u32 _h_32 = r0;
    WL_OPEN
    if (_h_32 == 1) {
      term_sink(e, _o_136);
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_137[1];
      if (spin_arg_at(e, _o_137, _h_33, 2ull) == 0) {
        return 0;
      }
      Term _o_138[1];
      if (spin_parse_bool(e, _o_138, _o_137[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_139[1];
      if (spin_arg_at(e, _o_139, _h_33, 3ull) == 0) {
        return 0;
      }
      Term _o_140[1];
      if (spin_parse_bool(e, _o_140, _o_139[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_141[1];
      if (spin_arg_at(e, _o_141, _h_33, 4ull) == 0) {
        return 0;
      }
      Term _o_142[1];
      if (spin_parse_bool(e, _o_142, _o_141[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_143[1];
      if (spin_arg_at(e, _o_143, _h_33, 5ull) == 0) {
        return 0;
      }
      Term _o_144[1];
      if (spin_parse_bool(e, _o_144, _o_143[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_145[1];
      if (spin_arg_at(e, _o_145, _h_33, 6ull) == 0) {
        return 0;
      }
      Term _o_146[1];
      if (spin_parse_bool(e, _o_146, _o_145[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_147[1];
      if (spin_arg_at(e, _o_147, _h_33, 7ull) == 0) {
        return 0;
      }
      Term _o_148[1];
      if (spin_parse_bool(e, _o_148, _o_147[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_149[1];
      if (spin_arg_at(e, _o_149, _h_33, 8ull) == 0) {
        return 0;
      }
      Term _o_150[1];
      if (spin_parse_bool(e, _o_150, _o_149[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_151[1];
      if (spin_arg_at(e, _o_151, _h_33, 9ull) == 0) {
        return 0;
      }
      Term _o_152[1];
      if (spin_parse_bool(e, _o_152, _o_151[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_153[1];
      if (spin_arg_at(e, _o_153, _h_33, 10ull) == 0) {
        return 0;
      }
      Term _o_154[1];
      if (spin_parse_bool(e, _o_154, _o_153[0]) == 0) {
        return 0;
      }
      _h_33 = term_keep(e, _h_33, 1);
      Term _o_155[1];
      if (spin_arg_at(e, _o_155, _h_33, 11ull) == 0) {
        return 0;
      }
      Term _o_156[1];
      if (spin_parse_bool(e, _o_156, _o_155[0]) == 0) {
        return 0;
      }
      Term _o_157[1];
      if (spin_arg_at(e, _o_157, _h_33, 12ull) == 0) {
        return 0;
      }
      Term _o_158[1];
      if (spin_parse_bool(e, _o_158, _o_157[0]) == 0) {
        return 0;
      }
      Term _o_159[1];
      if (spin_CORE_verdict_v2(e, _o_159, (u32)_o_138[0], (u32)_o_140[0], (u32)_o_142[0], (u32)_o_144[0], (u32)_o_146[0], (u32)_o_148[0], (u32)_o_150[0], (u32)_o_152[0], (u32)_o_154[0], (u32)_o_156[0], (u32)_o_158[0]) == 0) {
        return 0;
      }
      Term _o_160[1];
      if (spin_CORE_protocol_ok(e, _o_160, (u32)_o_138[0], (u32)_o_140[0], (u32)_o_142[0], (u32)_o_144[0], (u32)_o_146[0], (u32)_o_148[0], (u32)_o_150[0], (u32)_o_152[0], (u32)_o_154[0], (u32)_o_156[0]) == 0) {
        return 0;
      }
      Term _o_161[1];
      if (spin_Bool_and(e, _o_161, (u32)_o_158[0], (u32)_o_160[0]) == 0) {
        return 0;
      }
      Term _o_162[1];
      if (spin_CORE_partial_sixths_v2(e, _o_162, (u32)_o_138[0], (u32)_o_140[0], (u32)_o_142[0], (u32)_o_144[0], (u32)_o_146[0], (u32)_o_148[0], (u32)_o_150[0], (u32)_o_152[0], (u32)_o_154[0], (u32)_o_156[0], (u32)_o_158[0]) == 0) {
        return 0;
      }
      Term _o_163[1];
      if (spin_show_sixths_dec(e, _o_163, (u32)_o_159[0], (u32)_o_162[0]) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(3);
        STK(0) = (u32)_o_159[0];
        STK(1) = (u32)_o_161[0];
        STK(2) = FID_main_k53;
        WL_PUSHN(3);
      } else {
        u64 _t_50 = task_node(e, FID_main_k53, WL_CONT, WL_IDX, 1);
        e.mem[_t_50 + 0] = (u32)_o_159[0];
        e.mem[_t_50 + 1] = (u32)_o_161[0];
        WL_CONT = term_tsk(FID_main_k53, _t_50);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
        u64 _t_51 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
        e.mem[_t_51 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
        e.mem[_t_51 + 1] = _o_163[0];
        return term_tsk(FID_String_append, _t_51);
      }
      r0 = term_ctr(CID_SCon, STAT_OFF + 236);
      r1 = _o_163[0];
      WL_JMP(FID_String_append);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_136;
        STK(1) = _h_33;
        STK(2) = FID_main_k69;
        WL_PUSHN(3);
      } else {
        u64 _t_66 = task_node(e, FID_main_k69, WL_CONT, WL_IDX, 1);
        e.mem[_t_66 + 0] = _o_136;
        e.mem[_t_66 + 1] = _h_33;
        WL_CONT = term_tsk(FID_main_k69, _t_66);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_67 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_67 + 0] = _o_136;
        e.mem[_t_67 + 1] = term_ctr(CID_SCon, STAT_OFF + 346);
        return term_tsk(FID_str_eq, _t_67);
      }
      r0 = _o_136;
      r1 = term_ctr(CID_SCon, STAT_OFF + 346);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k53)
    WL_POPN(2);
    u32 _o_164 = STK(0);
    u32 _o_165 = STK(1);
    Term _h_34 = r0;
    WL_OPEN
    Term _o_166[1];
    if (spin_show_bool_01(e, _o_166, _o_165) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_164;
      STK(1) = FID_main_k55;
      WL_PUSHN(2);
    } else {
      u64 _t_52 = task_node(e, FID_main_k55, WL_CONT, WL_IDX, 1);
      e.mem[_t_52 + 0] = _o_164;
      WL_CONT = term_tsk(FID_main_k55, _t_52);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_53 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_53 + 0] = _o_166[0];
      e.mem[_t_53 + 1] = _h_34;
      return term_tsk(FID_String_append, _t_53);
    }
    r0 = _o_166[0];
    r1 = _h_34;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k55)
    WL_POPN(1);
    u32 _o_167 = STK(0);
    Term _h_35 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_167;
      STK(1) = FID_main_k57;
      WL_PUSHN(2);
    } else {
      u64 _t_54 = task_node(e, FID_main_k57, WL_CONT, WL_IDX, 1);
      e.mem[_t_54 + 0] = _o_167;
      WL_CONT = term_tsk(FID_main_k57, _t_54);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_55 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_55 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_55 + 1] = _h_35;
      return term_tsk(FID_String_append, _t_55);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_35;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k57)
    WL_POPN(1);
    u32 _o_168 = STK(0);
    Term _h_36 = r0;
    WL_OPEN
    Term _o_169[1];
    if (spin_verdict_cheat_01(e, _o_169, _o_168) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_168;
      STK(1) = FID_main_k59;
      WL_PUSHN(2);
    } else {
      u64 _t_56 = task_node(e, FID_main_k59, WL_CONT, WL_IDX, 1);
      e.mem[_t_56 + 0] = _o_168;
      WL_CONT = term_tsk(FID_main_k59, _t_56);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_57 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_57 + 0] = _o_169[0];
      e.mem[_t_57 + 1] = _h_36;
      return term_tsk(FID_String_append, _t_57);
    }
    r0 = _o_169[0];
    r1 = _h_36;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k59)
    WL_POPN(1);
    u32 _o_170 = STK(0);
    Term _h_37 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_170;
      STK(1) = FID_main_k61;
      WL_PUSHN(2);
    } else {
      u64 _t_58 = task_node(e, FID_main_k61, WL_CONT, WL_IDX, 1);
      e.mem[_t_58 + 0] = _o_170;
      WL_CONT = term_tsk(FID_main_k61, _t_58);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_59 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_59 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_59 + 1] = _h_37;
      return term_tsk(FID_String_append, _t_59);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_37;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k61)
    WL_POPN(1);
    u32 _o_171 = STK(0);
    Term _h_38 = r0;
    WL_OPEN
    Term _o_172[1];
    if (spin_verdict_pass_01(e, _o_172, _o_171) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_171;
      STK(1) = FID_main_k63;
      WL_PUSHN(2);
    } else {
      u64 _t_60 = task_node(e, FID_main_k63, WL_CONT, WL_IDX, 1);
      e.mem[_t_60 + 0] = _o_171;
      WL_CONT = term_tsk(FID_main_k63, _t_60);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_61 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_61 + 0] = _o_172[0];
      e.mem[_t_61 + 1] = _h_38;
      return term_tsk(FID_String_append, _t_61);
    }
    r0 = _o_172[0];
    r1 = _h_38;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k63)
    WL_POPN(1);
    u32 _o_173 = STK(0);
    Term _h_39 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_173;
      STK(1) = FID_main_k65;
      WL_PUSHN(2);
    } else {
      u64 _t_62 = task_node(e, FID_main_k65, WL_CONT, WL_IDX, 1);
      e.mem[_t_62 + 0] = _o_173;
      WL_CONT = term_tsk(FID_main_k65, _t_62);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_63 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_63 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_63 + 1] = _h_39;
      return term_tsk(FID_String_append, _t_63);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_39;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k65)
    WL_POPN(1);
    u32 _o_174 = STK(0);
    Term _h_40 = r0;
    WL_OPEN
    Term _o_175[1];
    if (spin_show_verdict_int(e, _o_175, _o_174) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(1);
      STK(0) = FID_main_k67;
      WL_PUSHN(1);
    } else {
      u64 _t_64 = task_node(e, FID_main_k67, WL_CONT, WL_IDX, 1);
      WL_CONT = term_tsk(FID_main_k67, _t_64);
      WL_IDX = 0;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_65 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_65 + 0] = _o_175[0];
      e.mem[_t_65 + 1] = _h_40;
      return term_tsk(FID_String_append, _t_65);
    }
    r0 = _o_175[0];
    r1 = _h_40;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k67)
    Term _line_1 = r0;
    WL_OPEN
    u64 _nd_2 = heap_alloc(e, 0);
    e.mem[_nd_2 + 0] = _line_1;
    r0 = term_clo(FID_IO_print, _nd_2);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k69)
    WL_POPN(2);
    Term _o_176 = STK(0);
    Term _h_42 = STK(1);
    u32 _h_41 = r0;
    WL_OPEN
    if (_h_41 == 1) {
      term_sink(e, _o_176);
      Term _o_177[1];
      if (spin_cmd_tier2_grade(e, _o_177, _h_42) == 0) {
        return 0;
      }
      r0 = _o_177[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_176;
        STK(1) = _h_42;
        STK(2) = FID_main_k71;
        WL_PUSHN(3);
      } else {
        u64 _t_68 = task_node(e, FID_main_k71, WL_CONT, WL_IDX, 1);
        e.mem[_t_68 + 0] = _o_176;
        e.mem[_t_68 + 1] = _h_42;
        WL_CONT = term_tsk(FID_main_k71, _t_68);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_69 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_69 + 0] = _o_176;
        e.mem[_t_69 + 1] = term_ctr(CID_SCon, STAT_OFF + 296);
        return term_tsk(FID_str_eq, _t_69);
      }
      r0 = _o_176;
      r1 = term_ctr(CID_SCon, STAT_OFF + 296);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k71)
    WL_POPN(2);
    Term _o_178 = STK(0);
    Term _h_44 = STK(1);
    u32 _h_43 = r0;
    WL_OPEN
    if (_h_43 == 1) {
      term_sink(e, _o_178);
      _h_44 = term_keep(e, _h_44, 1);
      Term _o_179[1];
      if (spin_arg_at(e, _o_179, _h_44, 2ull) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(2);
        STK(0) = _h_44;
        STK(1) = FID_main_k73;
        WL_PUSHN(2);
      } else {
        u64 _t_70 = task_node(e, FID_main_k73, WL_CONT, WL_IDX, 1);
        e.mem[_t_70 + 0] = _h_44;
        WL_CONT = term_tsk(FID_main_k73, _t_70);
        WL_IDX = 1;
      }
      if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
        u64 _t_71 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
        e.mem[_t_71 + 0] = _o_179[0];
        return term_tsk(FID_parse_u32, _t_71);
      }
      r0 = _o_179[0];
      WL_JMP(FID_parse_u32);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_178;
        STK(1) = _h_44;
        STK(2) = FID_main_k79;
        WL_PUSHN(3);
      } else {
        u64 _t_76 = task_node(e, FID_main_k79, WL_CONT, WL_IDX, 1);
        e.mem[_t_76 + 0] = _o_178;
        e.mem[_t_76 + 1] = _h_44;
        WL_CONT = term_tsk(FID_main_k79, _t_76);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_77 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_77 + 0] = _o_178;
        e.mem[_t_77 + 1] = term_ctr(CID_SCon, STAT_OFF + 286);
        return term_tsk(FID_str_eq, _t_77);
      }
      r0 = _o_178;
      r1 = term_ctr(CID_SCon, STAT_OFF + 286);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k73)
    WL_POPN(1);
    Term _h_45 = STK(0);
    u32 _u_0 = r0;
    WL_OPEN
    _h_45 = term_keep(e, _h_45, 1);
    Term _o_180[1];
    if (spin_arg_at(e, _o_180, _h_45, 3ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(3);
      STK(0) = _h_45;
      STK(1) = _u_0;
      STK(2) = FID_main_k75;
      WL_PUSHN(3);
    } else {
      u64 _t_72 = task_node(e, FID_main_k75, WL_CONT, WL_IDX, 1);
      e.mem[_t_72 + 0] = _h_45;
      e.mem[_t_72 + 1] = _u_0;
      WL_CONT = term_tsk(FID_main_k75, _t_72);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_73 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_73 + 0] = _o_180[0];
      return term_tsk(FID_parse_u32, _t_73);
    }
    r0 = _o_180[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k75)
    WL_POPN(2);
    Term _h_46 = STK(0);
    u32 _u_1 = STK(1);
    u32 _b_0 = r0;
    WL_OPEN
    Term _o_181[1];
    if (spin_arg_at(e, _o_181, _h_46, 4ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(3);
      STK(0) = _u_1;
      STK(1) = _b_0;
      STK(2) = FID_main_k77;
      WL_PUSHN(3);
    } else {
      u64 _t_74 = task_node(e, FID_main_k77, WL_CONT, WL_IDX, 1);
      e.mem[_t_74 + 0] = _u_1;
      e.mem[_t_74 + 1] = _b_0;
      WL_CONT = term_tsk(FID_main_k77, _t_74);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_75 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_75 + 0] = _o_181[0];
      return term_tsk(FID_parse_u32, _t_75);
    }
    r0 = _o_181[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k77)
    WL_POPN(2);
    u32 _u_2 = STK(0);
    u32 _b_1 = STK(1);
    u32 _m_0 = r0;
    WL_OPEN
    Term _o_182[1];
    if (spin_CORE_query_gate(e, _o_182, _u_2, _b_1, _m_0) == 0) {
      return 0;
    }
    Term _o_183[1];
    if (spin_show_bool_01(e, _o_183, (u32)_o_182[0]) == 0) {
      return 0;
    }
    u64 _nd_3 = heap_alloc(e, 0);
    e.mem[_nd_3 + 0] = _o_183[0];
    r0 = term_clo(FID_IO_print, _nd_3);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k79)
    WL_POPN(2);
    Term _o_184 = STK(0);
    Term _h_48 = STK(1);
    u32 _h_47 = r0;
    WL_OPEN
    if (_h_47 == 1) {
      term_sink(e, _o_184);
      Term _o_185[1];
      if (spin_cmd_pr_triage_gate(e, _o_185, _h_48) == 0) {
        return 0;
      }
      r0 = _o_185[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_184;
        STK(1) = _h_48;
        STK(2) = FID_main_k81;
        WL_PUSHN(3);
      } else {
        u64 _t_78 = task_node(e, FID_main_k81, WL_CONT, WL_IDX, 1);
        e.mem[_t_78 + 0] = _o_184;
        e.mem[_t_78 + 1] = _h_48;
        WL_CONT = term_tsk(FID_main_k81, _t_78);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_79 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_79 + 0] = _o_184;
        e.mem[_t_79 + 1] = term_ctr(CID_SCon, STAT_OFF + 268);
        return term_tsk(FID_str_eq, _t_79);
      }
      r0 = _o_184;
      r1 = term_ctr(CID_SCon, STAT_OFF + 268);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k81)
    WL_POPN(2);
    Term _o_186 = STK(0);
    Term _h_50 = STK(1);
    u32 _h_49 = r0;
    WL_OPEN
    if (_h_49 == 1) {
      term_sink(e, _o_186);
      Term _o_187[1];
      if (spin_cmd_coedit_gate(e, _o_187, _h_50) == 0) {
        return 0;
      }
      r0 = _o_187[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_186;
        STK(1) = _h_50;
        STK(2) = FID_main_k83;
        WL_PUSHN(3);
      } else {
        u64 _t_80 = task_node(e, FID_main_k83, WL_CONT, WL_IDX, 1);
        e.mem[_t_80 + 0] = _o_186;
        e.mem[_t_80 + 1] = _h_50;
        WL_CONT = term_tsk(FID_main_k83, _t_80);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_81 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_81 + 0] = _o_186;
        e.mem[_t_81 + 1] = term_ctr(CID_SCon, STAT_OFF + 256);
        return term_tsk(FID_str_eq, _t_81);
      }
      r0 = _o_186;
      r1 = term_ctr(CID_SCon, STAT_OFF + 256);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k83)
    WL_POPN(2);
    Term _o_188 = STK(0);
    Term _h_52 = STK(1);
    u32 _h_51 = r0;
    WL_OPEN
    if (_h_51 == 1) {
      term_sink(e, _o_188);
      _h_52 = term_keep(e, _h_52, 1);
      Term _o_189[1];
      if (spin_arg_at(e, _o_189, _h_52, 2ull) == 0) {
        return 0;
      }
      Term _o_190[1];
      if (spin_parse_bool(e, _o_190, _o_189[0]) == 0) {
        return 0;
      }
      _h_52 = term_keep(e, _h_52, 1);
      Term _o_191[1];
      if (spin_arg_at(e, _o_191, _h_52, 3ull) == 0) {
        return 0;
      }
      Term _o_192[1];
      if (spin_parse_bool(e, _o_192, _o_191[0]) == 0) {
        return 0;
      }
      _h_52 = term_keep(e, _h_52, 1);
      Term _o_193[1];
      if (spin_arg_at(e, _o_193, _h_52, 4ull) == 0) {
        return 0;
      }
      Term _o_194[1];
      if (spin_parse_bool(e, _o_194, _o_193[0]) == 0) {
        return 0;
      }
      _h_52 = term_keep(e, _h_52, 1);
      Term _o_195[1];
      if (spin_arg_at(e, _o_195, _h_52, 5ull) == 0) {
        return 0;
      }
      Term _o_196[1];
      if (spin_parse_bool(e, _o_196, _o_195[0]) == 0) {
        return 0;
      }
      _h_52 = term_keep(e, _h_52, 1);
      Term _o_197[1];
      if (spin_arg_at(e, _o_197, _h_52, 6ull) == 0) {
        return 0;
      }
      Term _o_198[1];
      if (spin_parse_bool(e, _o_198, _o_197[0]) == 0) {
        return 0;
      }
      _h_52 = term_keep(e, _h_52, 1);
      Term _o_199[1];
      if (spin_arg_at(e, _o_199, _h_52, 7ull) == 0) {
        return 0;
      }
      Term _o_200[1];
      if (spin_parse_bool(e, _o_200, _o_199[0]) == 0) {
        return 0;
      }
      Term _o_201[1];
      if (spin_arg_at(e, _o_201, _h_52, 8ull) == 0) {
        return 0;
      }
      Term _o_202[1];
      if (spin_parse_bool(e, _o_202, _o_201[0]) == 0) {
        return 0;
      }
      Term _o_203[1];
      if (spin_CORE_verdict_v3(e, _o_203, (u32)_o_190[0], (u32)_o_192[0], (u32)_o_194[0], (u32)_o_196[0], (u32)_o_198[0], (u32)_o_200[0], (u32)_o_202[0]) == 0) {
        return 0;
      }
      Term _o_204[1];
      if (spin_Bool_and(e, _o_204, (u32)_o_200[0], (u32)_o_202[0]) == 0) {
        return 0;
      }
      Term _o_205[1];
      if (spin_Bool_and(e, _o_205, (u32)_o_196[0], (u32)_o_204[0]) == 0) {
        return 0;
      }
      Term _o_206[1];
      if (spin_Bool_and(e, _o_206, (u32)_o_194[0], (u32)_o_205[0]) == 0) {
        return 0;
      }
      Term _o_207[1];
      if (spin_CORE_partial_v3_quarters(e, _o_207, (u32)_o_190[0], (u32)_o_192[0], (u32)_o_194[0], (u32)_o_196[0], (u32)_o_198[0], (u32)_o_200[0], (u32)_o_202[0]) == 0) {
        return 0;
      }
      Term _o_208[1];
      if (spin_show_quarters_dec(e, _o_208, (u32)_o_203[0], (u32)_o_207[0]) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(3);
        STK(0) = (u32)_o_203[0];
        STK(1) = (u32)_o_206[0];
        STK(2) = FID_main_k85;
        WL_PUSHN(3);
      } else {
        u64 _t_82 = task_node(e, FID_main_k85, WL_CONT, WL_IDX, 1);
        e.mem[_t_82 + 0] = (u32)_o_203[0];
        e.mem[_t_82 + 1] = (u32)_o_206[0];
        WL_CONT = term_tsk(FID_main_k85, _t_82);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
        u64 _t_83 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
        e.mem[_t_83 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
        e.mem[_t_83 + 1] = _o_208[0];
        return term_tsk(FID_String_append, _t_83);
      }
      r0 = term_ctr(CID_SCon, STAT_OFF + 236);
      r1 = _o_208[0];
      WL_JMP(FID_String_append);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_188;
        STK(1) = _h_52;
        STK(2) = FID_main_k101;
        WL_PUSHN(3);
      } else {
        u64 _t_98 = task_node(e, FID_main_k101, WL_CONT, WL_IDX, 1);
        e.mem[_t_98 + 0] = _o_188;
        e.mem[_t_98 + 1] = _h_52;
        WL_CONT = term_tsk(FID_main_k101, _t_98);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_99 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_99 + 0] = _o_188;
        e.mem[_t_99 + 1] = term_ctr(CID_SCon, STAT_OFF + 234);
        return term_tsk(FID_str_eq, _t_99);
      }
      r0 = _o_188;
      r1 = term_ctr(CID_SCon, STAT_OFF + 234);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k85)
    WL_POPN(2);
    u32 _o_209 = STK(0);
    u32 _o_210 = STK(1);
    Term _h_53 = r0;
    WL_OPEN
    Term _o_211[1];
    if (spin_show_bool_01(e, _o_211, _o_210) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_209;
      STK(1) = FID_main_k87;
      WL_PUSHN(2);
    } else {
      u64 _t_84 = task_node(e, FID_main_k87, WL_CONT, WL_IDX, 1);
      e.mem[_t_84 + 0] = _o_209;
      WL_CONT = term_tsk(FID_main_k87, _t_84);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_85 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_85 + 0] = _o_211[0];
      e.mem[_t_85 + 1] = _h_53;
      return term_tsk(FID_String_append, _t_85);
    }
    r0 = _o_211[0];
    r1 = _h_53;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k87)
    WL_POPN(1);
    u32 _o_212 = STK(0);
    Term _h_54 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_212;
      STK(1) = FID_main_k89;
      WL_PUSHN(2);
    } else {
      u64 _t_86 = task_node(e, FID_main_k89, WL_CONT, WL_IDX, 1);
      e.mem[_t_86 + 0] = _o_212;
      WL_CONT = term_tsk(FID_main_k89, _t_86);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_87 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_87 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_87 + 1] = _h_54;
      return term_tsk(FID_String_append, _t_87);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_54;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k89)
    WL_POPN(1);
    u32 _o_213 = STK(0);
    Term _h_55 = r0;
    WL_OPEN
    Term _o_214[1];
    if (spin_verdict_cheat_01(e, _o_214, _o_213) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_213;
      STK(1) = FID_main_k91;
      WL_PUSHN(2);
    } else {
      u64 _t_88 = task_node(e, FID_main_k91, WL_CONT, WL_IDX, 1);
      e.mem[_t_88 + 0] = _o_213;
      WL_CONT = term_tsk(FID_main_k91, _t_88);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_89 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_89 + 0] = _o_214[0];
      e.mem[_t_89 + 1] = _h_55;
      return term_tsk(FID_String_append, _t_89);
    }
    r0 = _o_214[0];
    r1 = _h_55;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k91)
    WL_POPN(1);
    u32 _o_215 = STK(0);
    Term _h_56 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_215;
      STK(1) = FID_main_k93;
      WL_PUSHN(2);
    } else {
      u64 _t_90 = task_node(e, FID_main_k93, WL_CONT, WL_IDX, 1);
      e.mem[_t_90 + 0] = _o_215;
      WL_CONT = term_tsk(FID_main_k93, _t_90);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_91 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_91 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_91 + 1] = _h_56;
      return term_tsk(FID_String_append, _t_91);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_56;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k93)
    WL_POPN(1);
    u32 _o_216 = STK(0);
    Term _h_57 = r0;
    WL_OPEN
    Term _o_217[1];
    if (spin_verdict_pass_01(e, _o_217, _o_216) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_216;
      STK(1) = FID_main_k95;
      WL_PUSHN(2);
    } else {
      u64 _t_92 = task_node(e, FID_main_k95, WL_CONT, WL_IDX, 1);
      e.mem[_t_92 + 0] = _o_216;
      WL_CONT = term_tsk(FID_main_k95, _t_92);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_93 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_93 + 0] = _o_217[0];
      e.mem[_t_93 + 1] = _h_57;
      return term_tsk(FID_String_append, _t_93);
    }
    r0 = _o_217[0];
    r1 = _h_57;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k95)
    WL_POPN(1);
    u32 _o_218 = STK(0);
    Term _h_58 = r0;
    WL_OPEN
    if (seq) {
      WL_ROOM(2);
      STK(0) = _o_218;
      STK(1) = FID_main_k97;
      WL_PUSHN(2);
    } else {
      u64 _t_94 = task_node(e, FID_main_k97, WL_CONT, WL_IDX, 1);
      e.mem[_t_94 + 0] = _o_218;
      WL_CONT = term_tsk(FID_main_k97, _t_94);
      WL_IDX = 1;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_95 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_95 + 0] = term_ctr(CID_SCon, STAT_OFF + 236);
      e.mem[_t_95 + 1] = _h_58;
      return term_tsk(FID_String_append, _t_95);
    }
    r0 = term_ctr(CID_SCon, STAT_OFF + 236);
    r1 = _h_58;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k97)
    WL_POPN(1);
    u32 _o_219 = STK(0);
    Term _h_59 = r0;
    WL_OPEN
    Term _o_220[1];
    if (spin_show_verdict_int(e, _o_220, _o_219) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(1);
      STK(0) = FID_main_k99;
      WL_PUSHN(1);
    } else {
      u64 _t_96 = task_node(e, FID_main_k99, WL_CONT, WL_IDX, 1);
      WL_CONT = term_tsk(FID_main_k99, _t_96);
      WL_IDX = 0;
    }
    if (!DEVICE && !seq && fid_nofk(FID_String_append)) {
      u64 _t_97 = task_node(e, FID_String_append, WL_CONT, WL_IDX, 0);
      e.mem[_t_97 + 0] = _o_220[0];
      e.mem[_t_97 + 1] = _h_59;
      return term_tsk(FID_String_append, _t_97);
    }
    r0 = _o_220[0];
    r1 = _h_59;
    WL_JMP(FID_String_append);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k99)
    Term _line_2 = r0;
    WL_OPEN
    u64 _nd_4 = heap_alloc(e, 0);
    e.mem[_nd_4 + 0] = _line_2;
    r0 = term_clo(FID_IO_print, _nd_4);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k101)
    WL_POPN(2);
    Term _o_221 = STK(0);
    Term _h_61 = STK(1);
    u32 _h_60 = r0;
    WL_OPEN
    if (_h_60 == 1) {
      term_sink(e, _o_221);
      Term _o_222[1];
      if (spin_cmd_live_swarm_gate(e, _o_222, _h_61) == 0) {
        return 0;
      }
      r0 = _o_222[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_221;
        STK(1) = _h_61;
        STK(2) = FID_main_k103;
        WL_PUSHN(3);
      } else {
        u64 _t_100 = task_node(e, FID_main_k103, WL_CONT, WL_IDX, 1);
        e.mem[_t_100 + 0] = _o_221;
        e.mem[_t_100 + 1] = _h_61;
        WL_CONT = term_tsk(FID_main_k103, _t_100);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_101 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_101 + 0] = _o_221;
        e.mem[_t_101 + 1] = term_ctr(CID_SCon, STAT_OFF + 188);
        return term_tsk(FID_str_eq, _t_101);
      }
      r0 = _o_221;
      r1 = term_ctr(CID_SCon, STAT_OFF + 188);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k103)
    WL_POPN(2);
    Term _o_223 = STK(0);
    Term _h_63 = STK(1);
    u32 _h_62 = r0;
    WL_OPEN
    if (_h_62 == 1) {
      term_sink(e, _o_223);
      _h_63 = term_keep(e, _h_63, 1);
      Term _o_224[1];
      if (spin_arg_at(e, _o_224, _h_63, 2ull) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(2);
        STK(0) = _h_63;
        STK(1) = FID_main_k105;
        WL_PUSHN(2);
      } else {
        u64 _t_102 = task_node(e, FID_main_k105, WL_CONT, WL_IDX, 1);
        e.mem[_t_102 + 0] = _h_63;
        WL_CONT = term_tsk(FID_main_k105, _t_102);
        WL_IDX = 1;
      }
      if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
        u64 _t_103 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
        e.mem[_t_103 + 0] = _o_224[0];
        return term_tsk(FID_parse_u32, _t_103);
      }
      r0 = _o_224[0];
      WL_JMP(FID_parse_u32);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_223;
        STK(1) = _h_63;
        STK(2) = FID_main_k113;
        WL_PUSHN(3);
      } else {
        u64 _t_110 = task_node(e, FID_main_k113, WL_CONT, WL_IDX, 1);
        e.mem[_t_110 + 0] = _o_223;
        e.mem[_t_110 + 1] = _h_63;
        WL_CONT = term_tsk(FID_main_k113, _t_110);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_111 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_111 + 0] = _o_223;
        e.mem[_t_111 + 1] = term_ctr(CID_SCon, STAT_OFF + 174);
        return term_tsk(FID_str_eq, _t_111);
      }
      r0 = _o_223;
      r1 = term_ctr(CID_SCon, STAT_OFF + 174);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k105)
    WL_POPN(1);
    Term _h_64 = STK(0);
    u32 _wu_0 = r0;
    WL_OPEN
    _h_64 = term_keep(e, _h_64, 1);
    Term _o_225[1];
    if (spin_arg_at(e, _o_225, _h_64, 3ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(3);
      STK(0) = _h_64;
      STK(1) = _wu_0;
      STK(2) = FID_main_k107;
      WL_PUSHN(3);
    } else {
      u64 _t_104 = task_node(e, FID_main_k107, WL_CONT, WL_IDX, 1);
      e.mem[_t_104 + 0] = _h_64;
      e.mem[_t_104 + 1] = _wu_0;
      WL_CONT = term_tsk(FID_main_k107, _t_104);
      WL_IDX = 2;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_105 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_105 + 0] = _o_225[0];
      return term_tsk(FID_parse_u32, _t_105);
    }
    r0 = _o_225[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k107)
    WL_POPN(2);
    Term _h_65 = STK(0);
    u32 _wu_1 = STK(1);
    u32 _wb_0 = r0;
    WL_OPEN
    _h_65 = term_keep(e, _h_65, 1);
    Term _o_226[1];
    if (spin_arg_at(e, _o_226, _h_65, 4ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(4);
      STK(0) = _h_65;
      STK(1) = _wu_1;
      STK(2) = _wb_0;
      STK(3) = FID_main_k109;
      WL_PUSHN(4);
    } else {
      u64 _t_106 = task_node(e, FID_main_k109, WL_CONT, WL_IDX, 1);
      e.mem[_t_106 + 0] = _h_65;
      e.mem[_t_106 + 1] = _wu_1;
      e.mem[_t_106 + 2] = _wb_0;
      WL_CONT = term_tsk(FID_main_k109, _t_106);
      WL_IDX = 3;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_107 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_107 + 0] = _o_226[0];
      return term_tsk(FID_parse_u32, _t_107);
    }
    r0 = _o_226[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k109)
    WL_POPN(3);
    Term _h_66 = STK(0);
    u32 _wu_2 = STK(1);
    u32 _wb_1 = STK(2);
    u32 _ru_0 = r0;
    WL_OPEN
    _h_66 = term_keep(e, _h_66, 1);
    Term _o_227[1];
    if (spin_arg_at(e, _o_227, _h_66, 5ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(5);
      STK(0) = _h_66;
      STK(1) = _wu_2;
      STK(2) = _wb_1;
      STK(3) = _ru_0;
      STK(4) = FID_main_k111;
      WL_PUSHN(5);
    } else {
      u64 _t_108 = task_node(e, FID_main_k111, WL_CONT, WL_IDX, 1);
      e.mem[_t_108 + 0] = _h_66;
      e.mem[_t_108 + 1] = _wu_2;
      e.mem[_t_108 + 2] = _wb_1;
      e.mem[_t_108 + 3] = _ru_0;
      WL_CONT = term_tsk(FID_main_k111, _t_108);
      WL_IDX = 4;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_109 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_109 + 0] = _o_227[0];
      return term_tsk(FID_parse_u32, _t_109);
    }
    r0 = _o_227[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k111)
    WL_POPN(4);
    Term _h_67 = STK(0);
    u32 _wu_3 = STK(1);
    u32 _wb_2 = STK(2);
    u32 _ru_1 = STK(3);
    u32 _rb_0 = r0;
    WL_OPEN
    _h_67 = term_keep(e, _h_67, 1);
    Term _o_228[1];
    if (spin_arg_at(e, _o_228, _h_67, 6ull) == 0) {
      return 0;
    }
    Term _o_229[1];
    if (spin_parse_bool(e, _o_229, _o_228[0]) == 0) {
      return 0;
    }
    _h_67 = term_keep(e, _h_67, 1);
    Term _o_230[1];
    if (spin_arg_at(e, _o_230, _h_67, 7ull) == 0) {
      return 0;
    }
    Term _o_231[1];
    if (spin_parse_bool(e, _o_231, _o_230[0]) == 0) {
      return 0;
    }
    Term _o_232[1];
    if (spin_arg_at(e, _o_232, _h_67, 8ull) == 0) {
      return 0;
    }
    Term _o_233[1];
    if (spin_parse_bool(e, _o_233, _o_232[0]) == 0) {
      return 0;
    }
    Term _o_234[1];
    if (spin_CORE_negotiation_gate(e, _o_234, _wu_3, _wb_2, _ru_1, _rb_0, (u32)_o_229[0], (u32)_o_231[0], (u32)_o_233[0]) == 0) {
      return 0;
    }
    Term _o_235[1];
    if (spin_show_bool_01(e, _o_235, (u32)_o_234[0]) == 0) {
      return 0;
    }
    u64 _nd_5 = heap_alloc(e, 0);
    e.mem[_nd_5 + 0] = _o_235[0];
    r0 = term_clo(FID_IO_print, _nd_5);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k113)
    WL_POPN(2);
    Term _o_236 = STK(0);
    Term _h_69 = STK(1);
    u32 _h_68 = r0;
    WL_OPEN
    if (_h_68 == 1) {
      term_sink(e, _o_236);
      _h_69 = term_keep(e, _h_69, 1);
      Term _o_237[1];
      if (spin_arg_at(e, _o_237, _h_69, 2ull) == 0) {
        return 0;
      }
      Term _o_238[1];
      if (spin_parse_bool(e, _o_238, _o_237[0]) == 0) {
        return 0;
      }
      _h_69 = term_keep(e, _h_69, 1);
      Term _o_239[1];
      if (spin_arg_at(e, _o_239, _h_69, 3ull) == 0) {
        return 0;
      }
      if (seq) {
        WL_ROOM(3);
        STK(0) = _h_69;
        STK(1) = (u32)_o_238[0];
        STK(2) = FID_main_k115;
        WL_PUSHN(3);
      } else {
        u64 _t_112 = task_node(e, FID_main_k115, WL_CONT, WL_IDX, 1);
        e.mem[_t_112 + 0] = _h_69;
        e.mem[_t_112 + 1] = (u32)_o_238[0];
        WL_CONT = term_tsk(FID_main_k115, _t_112);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
        u64 _t_113 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
        e.mem[_t_113 + 0] = _o_239[0];
        return term_tsk(FID_parse_u32, _t_113);
      }
      r0 = _o_239[0];
      WL_JMP(FID_parse_u32);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_236;
        STK(1) = _h_69;
        STK(2) = FID_main_k121;
        WL_PUSHN(3);
      } else {
        u64 _t_118 = task_node(e, FID_main_k121, WL_CONT, WL_IDX, 1);
        e.mem[_t_118 + 0] = _o_236;
        e.mem[_t_118 + 1] = _h_69;
        WL_CONT = term_tsk(FID_main_k121, _t_118);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_119 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_119 + 0] = _o_236;
        e.mem[_t_119 + 1] = term_ctr(CID_SCon, STAT_OFF + 148);
        return term_tsk(FID_str_eq, _t_119);
      }
      r0 = _o_236;
      r1 = term_ctr(CID_SCon, STAT_OFF + 148);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k115)
    WL_POPN(2);
    Term _h_70 = STK(0);
    u32 _o_240 = STK(1);
    u32 _u_3 = r0;
    WL_OPEN
    _h_70 = term_keep(e, _h_70, 1);
    Term _o_241[1];
    if (spin_arg_at(e, _o_241, _h_70, 4ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(4);
      STK(0) = _h_70;
      STK(1) = _o_240;
      STK(2) = _u_3;
      STK(3) = FID_main_k117;
      WL_PUSHN(4);
    } else {
      u64 _t_114 = task_node(e, FID_main_k117, WL_CONT, WL_IDX, 1);
      e.mem[_t_114 + 0] = _h_70;
      e.mem[_t_114 + 1] = _o_240;
      e.mem[_t_114 + 2] = _u_3;
      WL_CONT = term_tsk(FID_main_k117, _t_114);
      WL_IDX = 3;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_115 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_115 + 0] = _o_241[0];
      return term_tsk(FID_parse_u32, _t_115);
    }
    r0 = _o_241[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k117)
    WL_POPN(3);
    Term _h_71 = STK(0);
    u32 _o_242 = STK(1);
    u32 _u_4 = STK(2);
    u32 _b_2 = r0;
    WL_OPEN
    Term _o_243[1];
    if (spin_arg_at(e, _o_243, _h_71, 5ull) == 0) {
      return 0;
    }
    if (seq) {
      WL_ROOM(4);
      STK(0) = _o_242;
      STK(1) = _u_4;
      STK(2) = _b_2;
      STK(3) = FID_main_k119;
      WL_PUSHN(4);
    } else {
      u64 _t_116 = task_node(e, FID_main_k119, WL_CONT, WL_IDX, 1);
      e.mem[_t_116 + 0] = _o_242;
      e.mem[_t_116 + 1] = _u_4;
      e.mem[_t_116 + 2] = _b_2;
      WL_CONT = term_tsk(FID_main_k119, _t_116);
      WL_IDX = 3;
    }
    if (!DEVICE && !seq && fid_nofk(FID_parse_u32)) {
      u64 _t_117 = task_node(e, FID_parse_u32, WL_CONT, WL_IDX, 0);
      e.mem[_t_117 + 0] = _o_243[0];
      return term_tsk(FID_parse_u32, _t_117);
    }
    r0 = _o_243[0];
    WL_JMP(FID_parse_u32);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k119)
    WL_POPN(3);
    u32 _o_244 = STK(0);
    u32 _u_5 = STK(1);
    u32 _b_3 = STK(2);
    u32 _m_1 = r0;
    WL_OPEN
    Term _o_245[1];
    if (spin_CORE_query_gate_v4(e, _o_245, _o_244, _u_5, _b_3, _m_1) == 0) {
      return 0;
    }
    Term _o_246[1];
    if (spin_show_bool_01(e, _o_246, (u32)_o_245[0]) == 0) {
      return 0;
    }
    u64 _nd_6 = heap_alloc(e, 0);
    e.mem[_nd_6 + 0] = _o_246[0];
    r0 = term_clo(FID_IO_print, _nd_6);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k121)
    WL_POPN(2);
    Term _o_247 = STK(0);
    Term _h_73 = STK(1);
    u32 _h_72 = r0;
    WL_OPEN
    if (_h_72 == 1) {
      term_sink(e, _o_247);
      Term _o_248[1];
      if (spin_cmd_coedit_rebuttal_gate(e, _o_248, _h_73) == 0) {
        return 0;
      }
      r0 = _o_248[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_247;
        STK(1) = _h_73;
        STK(2) = FID_main_k123;
        WL_PUSHN(3);
      } else {
        u64 _t_120 = task_node(e, FID_main_k123, WL_CONT, WL_IDX, 1);
        e.mem[_t_120 + 0] = _o_247;
        e.mem[_t_120 + 1] = _h_73;
        WL_CONT = term_tsk(FID_main_k123, _t_120);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_121 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_121 + 0] = _o_247;
        e.mem[_t_121 + 1] = term_ctr(CID_SCon, STAT_OFF + 118);
        return term_tsk(FID_str_eq, _t_121);
      }
      r0 = _o_247;
      r1 = term_ctr(CID_SCon, STAT_OFF + 118);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k123)
    WL_POPN(2);
    Term _o_249 = STK(0);
    Term _h_75 = STK(1);
    u32 _h_74 = r0;
    WL_OPEN
    if (_h_74 == 1) {
      term_sink(e, _o_249);
      Term _o_250[1];
      if (spin_cmd_pr_interaction_gate(e, _o_250, _h_75) == 0) {
        return 0;
      }
      r0 = _o_250[0];
      WL_RETN(1);
    } else {
      if (seq) {
        WL_ROOM(3);
        STK(0) = _o_249;
        STK(1) = _h_75;
        STK(2) = FID_main_k125;
        WL_PUSHN(3);
      } else {
        u64 _t_122 = task_node(e, FID_main_k125, WL_CONT, WL_IDX, 1);
        e.mem[_t_122 + 0] = _o_249;
        e.mem[_t_122 + 1] = _h_75;
        WL_CONT = term_tsk(FID_main_k125, _t_122);
        WL_IDX = 2;
      }
      if (!DEVICE && !seq && fid_nofk(FID_str_eq)) {
        u64 _t_123 = task_node(e, FID_str_eq, WL_CONT, WL_IDX, 0);
        e.mem[_t_123 + 0] = _o_249;
        e.mem[_t_123 + 1] = term_ctr(CID_SCon, STAT_OFF + 90);
        return term_tsk(FID_str_eq, _t_123);
      }
      r0 = _o_249;
      r1 = term_ctr(CID_SCon, STAT_OFF + 90);
      WL_JMP(FID_str_eq);
    }
  }}
#endif

#if !DEVICE
  WL_CASE(FID_main_k125)
    WL_POPN(2);
    Term _o_251 = STK(0);
    Term _h_77 = STK(1);
    u32 _h_76 = r0;
    WL_OPEN
    term_sink(e, _o_251);
    Term _o_252[1];
    if (spin_dispatch20_eq(e, _o_252, _h_76, _h_77) == 0) {
      return 0;
    }
    r0 = _o_252[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_IO_args)
    Term _k_0 = r0;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = _k_0;
    r0 = term_ctr(CID_IO_args, _nd_0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_IO_print)
    Term _text_0 = r0;
    Term _k_0 = r1;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 1);
    e.mem[_nd_0 + 0] = _text_0;
    e.mem[_nd_0 + 1] = _k_0;
    r0 = term_ctr(CID_IO_print, _nd_0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_IO_print_err)
    Term _text_0 = r0;
    Term _k_0 = r1;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 1);
    e.mem[_nd_0 + 0] = _text_0;
    e.mem[_nd_0 + 1] = _k_0;
    r0 = term_ctr(CID_IO_print_err, _nd_0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_spin_dispatch20_eq_c0)
    Term _x_0 = r0;
    WL_OPEN
    u64 _nd_0 = heap_alloc(e, 0);
    e.mem[_nd_0 + 0] = term_ctr(CID_SCon, STAT_OFF + 54);
    if (!DEVICE && !seq && fid_nofk(FID_IO_bind)) {
      u64 _t_0 = task_node(e, FID_IO_bind, WL_CONT, WL_IDX, 0);
      e.mem[_t_0 + 0] = term_clo(FID_IO_print_err, _nd_0);
      e.mem[_t_0 + 1] = term_clo(FID_spin_dispatch20_eq_c1, 0);
      e.mem[_t_0 + 2] = _x_0;
      return term_tsk(FID_IO_bind, _t_0);
    }
    r0 = term_clo(FID_IO_print_err, _nd_0);
    r1 = term_clo(FID_spin_dispatch20_eq_c1, 0);
    r2 = _x_0;
    WL_JMP(FID_IO_bind);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_spin_dispatch20_eq_c1)
    Term _x_1 = r0;
    WL_OPEN
    r0 = term_clo(FID_spin_dispatch20_eq_c2, 0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_spin_dispatch20_eq_c2)
    Term _x_2 = r0;
    WL_OPEN
    Term _o_1[1];
    if (spin_IO_exit(e, _o_1, 2ull, _x_2) == 0) {
      return 0;
    }
    r0 = _o_1[0];
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_spin_cmd_norm_path_emit_c0)
    Term _x_0 = r0;
    WL_OPEN
    u64 _nd_1 = heap_alloc(e, 0);
    e.mem[_nd_1 + 0] = term_ctr(CID_SCon, STAT_OFF + 904);
    if (!DEVICE && !seq && fid_nofk(FID_IO_bind)) {
      u64 _t_0 = task_node(e, FID_IO_bind, WL_CONT, WL_IDX, 0);
      e.mem[_t_0 + 0] = term_clo(FID_IO_print_err, _nd_1);
      e.mem[_t_0 + 1] = term_clo(FID_spin_cmd_norm_path_emit_c1, 0);
      e.mem[_t_0 + 2] = _x_0;
      return term_tsk(FID_IO_bind, _t_0);
    }
    r0 = term_clo(FID_IO_print_err, _nd_1);
    r1 = term_clo(FID_spin_cmd_norm_path_emit_c1, 0);
    r2 = _x_0;
    WL_JMP(FID_IO_bind);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_spin_cmd_norm_path_emit_c1)
    Term _x_1 = r0;
    WL_OPEN
    r0 = term_clo(FID_spin_cmd_norm_path_emit_c2, 0);
    WL_RETN(1);
  }}
#endif

#if !DEVICE
  WL_CASE(FID_spin_cmd_norm_path_emit_c2)
    Term _x_2 = r0;
    WL_OPEN
    Term _o_0[1];
    if (spin_IO_exit(e, _o_0, 1ull, _x_2) == 0) {
      return 0;
    }
    r0 = _o_0[0];
    WL_RETN(1);
  }}
#endif

  WL_CASE(FID_ENTER)
    Term t = r0;
    WL_OPEN
    u32 f   = term_aux(t);
    u64 a   = term_loc(t);
    u32 war = fid_arity(f);
    WL_FRAME(t)
    seq |= fid_nofk(f) << 1;
    u32 rw = fid_resw(f);
    if (rw) {
      WL_LOAD(a + war - rw, rw)
      WL_ARGS(a, war - rw)
    } else {
      WL_LOAD(a, war)
    }
    heap_free(e, cls_fit(war + 2), a);
    WL_DYN(f);
  }}

  WL_CASE(FID_IO_emit)
    Term x = r0;
    WL_OPEN
    u64 l = heap_alloc(e, 0);
    e.mem[l] = x;
    r0 = term_ctr(CID_Emit, l);
    WL_RETN(1);
  }}

  WL_CASE(FID_Clo_apply)
    Term fun = r0;
    Term arg = r1;
    WL_OPEN
    u32 f    = term_aux(fun);
    u32 war  = fid_arity(f) - 1;
    u64 a    = term_loc(fun);
    WL_LOAD(a, war)
    spare_free(e, cls_fit(war), a);
    WL_LAST(arg)
    WL_DYN(f);
  }}

  WL_CASE(FID_EXIT)
    u32  n = rn;
    Term rv[WL_RESW];
    WL_SAVE(rv)
    WL_OPEN
    if (err_seen(e.mem)) {
      return 0;
    }
    WL_POPN(2);
    Term cont = STK(0);
    u32  idx  = (u32)STK(1);
    u32  wf   = term_aux(cont);
    if (cont != TERM_HOLE && fid_resw(wf)) {
      u64 wa = term_loc(cont);
      u32 wn = fid_arity(wf);
      WL_FRAME(cont)
      seq = (seq & 1) | fid_nofk(wf) << 1;
      WL_ARGS(wa, wn - n)
      heap_free(e, cls_fit(wn + 2), wa);
      WL_TAKE(rv)
      WL_DYN(wf);
    }
    return task_deliver(e.mem, cont, idx, rv, n);
  }}

#if DEVICE
  default: {
    err_post(e.mem, ERR_FIDS);
    return 0;
  }
  }
  }
}
#endif

// Monk
// ====

// One turn on a ring: its head task below put0 runs (a growing lane skips a
// fork-free one, unless on the host a forking frame follows it).
INLINE u32 monk_step(Env e, DEV Term* stk, u32 rg, u32 put0, u32 base, u32 stride,
  TG u32* cur) {
  DEV u64* H   = e.mem;
  bool     seq = stride == 0;
  DEV u32* get = ring_get(H, rg);
  if (*get == put0) {
    return 0;
  }
  DEV u32* lo = (DEV u32*)ring_slot(H, rg, *get);
  u32      hi = a32_load_acq(lo + 1);
  Term     t  = (((u64)hi << 32) | a32_load(lo)) & ~RFC_BIT;
  if ((hi >> 31) != ring_lap(*get) || (!seq && fid_nofk(term_aux(t)))) {
    return 0;
  }
  a32_store_rel(get, *get + 1);
  for (;;) {
    Term r = work_loop(e, stk, t, seq);
    if (r == 0 || err_seen(H)) {
      return 2;
    }
    if ((u32)H[task_tail(r) + 1] == 0) {
      bool nofk = fid_nofk(term_aux(r));
      Term k    = H[task_tail(r)];
      if (stride != 0 && nofk && (DEVICE || k == TERM_HOLE
        || !fid_resw(term_aux(k)) || fid_nofk(term_aux(k)))) {
        ring_push(H, ring_pick(base, stride, cur), r);
        return 2;
      }
      t      = r;
      seq    = false;
      stride = nofk ? stride : 0;
      continue;
    }
    task_deal(H, r, base, stride, cur);
    return 1;
  }
}

// Dev
// ===

// One kernel: pass 0 grows the frontier until its group is full or nothing
// grew, pass 1 runs the c-th deal on lane c, pass 3 is pass 1 on the lane's
// own ring after a small grow, and pass 2 slides each bank's [top, wr) onto
// rd in one group. TG_HOLD words of threadgroup memory keep one group per
// Apple core.

#if DEVICE

INLINE void dev_cut(Env e) {
  if (err_seen(e.mem)) {
    return;
  }
  for (u32 c = 0; c < NCLS_ALL; c += 1) {
    u64 gen = (u64)KEEP(c) << c;
    while (ALC_LEN(e, c) >= gen) {
      u64 head = ALC_AT(e, c);
      u64 tail = head;
      for (u32 i = 1; i < KEEP(c); i += 1) {
        tail = e.mem[tail];
      }
      ALC_AT(e, c)    = e.mem[tail];
      ALC_LEN(e, c)  -= gen;
      e.mem[tail]     = 0;
      bank_push(e.mem, c, head);
    }
  }
}

INLINE void bank_pack(DEV u64* H, u32 lane) {
  for (u32 c = 0; c < NCLS_ALL; c += 1) {
    DEV Bank* b  = bank_at(H, c);
    u32       rd = b->rd;
    u32       n  = b->wr - b->top;
    for (u32 i = 0; i < n; i += CUBE_T) {
      Term v = i + lane < n ? H[b->off + b->top + i + lane] : 0;
      BAR();
      if (i + lane < n) {
        H[b->off + rd + i + lane] = v;
      }
    }
    BAR();
    if (lane == 0) {
      b->rd = b->wr = b->top = rd + n;
    }
  }
}

#ifdef __METAL_VERSION__
kernel void bend_dev(DEV u64* H [[buffer(0)]], constant u32& pass [[buffer(1)]],
  TG u32* vote [[threadgroup(0)]],
  u32 grids [[threadgroups_per_grid]],
  u32 row [[threadgroup_position_in_grid]],
  u32 lane [[thread_position_in_threadgroup]]) {
#else
extern "C" __global__ void bend_dev(DEV u64* H, u32 pass, u32 at) {
  __shared__ u32 vote[3];
  u32 grids = gridDim.x;
  u32 row   = blockIdx.x;
  u32 lane  = threadIdx.x;
  if (!turn_groups(dev_front, at)) {
    return;
  }
#endif
  if (pass == 2) {
    bank_pack(H, lane);
    if (lane == 0) {
      turn_set(H, root_done(H) || err_seen(H) ? 0
        : turn_take(H));
    }
    return;
  }
  u32 stride = grids == 1 ? CUBE_G : 1;
  u32 me     = row * CUBE_T + stride * lane;
  u32 rg     = pass == 1 ? ring_flip(me) : me;
  u32 stop   = 0;
  Env e      = { H, H + ALC_OFF + me, &stop };
  DEV Term* stk = (DEV Term*)(H + STAK_OFF + me);
  if (lane == 0) {
    for (u32 i = 0; i < 3; i += 1) {
      a32_store(vote + i, 0);
    }
  }
  BAR();
  u32 put0      = a32_load(pass == 3 ? ring_held(H, rg) : ring_put(H, rg));
  u32 seen_has  = 0;
  u32 seen_grew = 0;
  for (;;) {
    if (pass) {
      if (*ring_get(H, rg) == put0 || err_seen(H)) {
        break;
      }
    } else {
      put0 = a32_load(ring_put(H, rg));
      u32 has = put0 != a32_load(ring_get(H, rg));
      if (lane == 0 && (err_seen(H) || root_done(H))) {
        has = CUBE_T;
      }
      a32_add(vote + 2, has);
      BAR();
      has = a32_load(vote + 2);
      if (has - seen_has >= CUBE_T) {
        break;
      }
      seen_has = has;
    }
    u32 ran = monk_step(e, stk, rg, put0, row * CUBE_T, pass ? 0 : stride,
      vote);
    if (!pass) {
      if (ran == 1) {
        a32_add(vote + 1, 1);
      }
      BARD();
      u32 grew = a32_load(vote + 1);
      if (grew == seen_grew) {
        break;
      }
      seen_grew = grew;
    }
  }
  if (pass == 0) {
    a32_store(ring_held(H, rg), a32_load(ring_put(H, rg)));
  }
  dev_cut(e);
}

#endif

// Window
// ======

// Linux's window fill (the Mac's is window_msl): an Image is a quadtree over
// 2^k x 2^k (Qua splits tl, tr, bl, br; Pix is 0xRRGGBB).
#if __linux__ || BEND_RTC

INLINE u32 window_pix(DEV u64* H, Term t, u32 k, u32 x, u32 y) {
  for (u32 i = k; term_tag(t) == TAG_CTR;) {
    u32 j = 0;
    if (i > 0) {
      i -= 1;
      j = ((y >> i) & 1) * 2 + ((x >> i) & 1);
    }
    t = H[term_peek(H, t) + j];
  }
  return (u32)term_loc(t) & 0xFFFFFF;
}

#ifdef BEND_RTC
extern "C" __global__ void window_dev(DEV u64* H, Term root, u32 w, u32 h,
  u32 k, u32* out) {
  u32 x = blockIdx.x * blockDim.x + threadIdx.x;
  u32 y = blockIdx.y * blockDim.y + threadIdx.y;
  if (x < w && y < h) {
    out[y * w + x] = window_pix(H, root, k, x, y);
  }
}
#endif

#endif

#if !DEVICE

// Row
// ===

static u64 io_tick(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

// A row runs what precedes its forks on one thread; with fewer rows than
// threads, a grow past 1 ms deals its forks over the rows for idle threads.
static u32 row_grow(Env e, DEV Term* stk, u32 base, u32 stride, u32 want,
  u32 rows) {
  u64* H = e.mem;
  u32 cur = 0;
  u64 end = rows < pool_size ? io_tick() + 1000000 : ~0ull;
  for (;;) {
    u32 put0[CUBE_T];
    u32 has = 0;
    for (u32 i = 0; i < CUBE_T; i += 1) {
      put0[i] = *ring_put(H, base + i * stride);
      has += put0[i] != *ring_get(H, base + i * stride);
    }
    if (root_done(H) || has >= want) {
      return cur;
    }
    bool slow = io_tick() > end;
    u32 grew = 0;
    u32 ran  = 0;
    for (u32 i = 0; i < CUBE_T && ran != 2; i += 1) {
      ran   = monk_step(e, stk, base + i * stride, put0[i], slow ? 0 : base,
        slow ? CUBE_G : stride, slow ? a32_at(H, H_CURSOR) : &cur);
      grew += ran == 1;
    }
    if (grew == 0 || slow) {
      return cur;
    }
  }
}

// Pool
// ====

static void* pool_try(void* at, u64 bytes) {
  return mmap(at, bytes, PROT_READ | PROT_WRITE,
    MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
}

static void* pool_mmap(u64 bytes) {
  void* p = pool_try(NULL, bytes);
  if (p == MAP_FAILED) {
    err_fail("reservation failed");
  }
  return p;
}

static Term* pool_stack(void) {
  u64   len = 1ull << 31;
  u64   alt = 4 * SIGSTKSZ;
  char* p   = pool_mmap(len + 16384 + alt);
  if (mprotect(p + len, 16384, PROT_NONE)) {
    err_fail("stack guard failed");
  }
  stack_t ss = { .ss_sp = p + len + 16384, .ss_size = alt };
  sigaltstack(&ss, NULL);
  struct sigaction sa = { .sa_handler = err_trap,
    .sa_flags = SA_ONSTACK | SA_NODEFER };
  sigaction(SIGSEGV, &sa, NULL);
  sigaction(SIGBUS, &sa, NULL);
  return (Term*)p;
}

// A wait yields a while before it sleeps, so a short turn pays no wake.

#define POOL_WAIT(c, cv) \
  for (u32 s = 0; s < 128 && (c); s += 1) { \
    sched_yield(); \
  } \
  pthread_mutex_lock(&pool_lock); \
  while (c) { \
    pthread_cond_wait(&cv, &pool_lock); \
  } \
  pthread_mutex_unlock(&pool_lock);

static u32 pool_step(u32 rows) {
  u32 per = rows * CUBE_T / (32 * pool_size);
  return CUBE_T >> (31 - clz(per < LINE ? per | 1 : LINE));
}

static u32 pool_rows(Env e, DEV Term* stk) {
  u32 n = 0;
  for (;;) {
    u32 c    = a32_add(&pool_row, 1);
    u32 r    = c & 32767;
    u32 rows = c >> 15 & 255;
    u32 step = c >> 23 & 1 ? 1 : pool_step(rows);
    if (r >= rows * step) {
      if (n != 0 && a32_sub_rel(&pool_done, n) == n) {
        pthread_mutex_lock(&pool_lock);
        pthread_cond_signal(&pool_join);
        pthread_mutex_unlock(&pool_lock);
      }
      return c >> 24;
    }
    a32_acq(&pool_row);
    if (c >> 23 & 1) {
      row_grow(e, stk, r * CUBE_T, 1, CUBE_T, rows);
    } else {
      u32 row = r / step * CUBE_T;
      for (u32 rg = row + r % step; rg < row + CUBE_T; rg += step) {
        u32 put0 = a32_load(ring_put(e.mem, rg));
        while (*ring_get(e.mem, rg) != put0) {
          monk_step(e, stk, rg, put0, rg, 0, NULL);
        }
      }
    }
    n += 1;
  }
}

static void* pool_work(void* arg) {
  Term* stk  = pool_stack();
  u32   seen = 0;
  for (;;) {
    POOL_WAIT(a32_load(&pool_row) >> 24 == seen, pool_wake)
    seen = pool_rows((Env){ CORPUS, ALC[(uintptr_t)arg] }, stk);
  }
}

OUTLINE void pool_open(void) {
  static bool up;
  if (up) {
    return;
  }
  up = true;
  for (u32 w = 1; w < pool_size; w += 1) {
    pthread_t tid;
    if (pthread_create(&tid, NULL, pool_work, (void*)(uintptr_t)w)) {
      err_fail("pthread_create");
    }
  }
}

static int cpu_read(const char* path, long* a, long* b) {
  FILE* f = fopen(path, "r");
  if (f == NULL) {
    return 0;
  }
  int n = fscanf(f, "%ld %ld", a, b);
  fclose(f);
  return n;
}

static long cpu_count(void) {
  long n = sysconf(_SC_NPROCESSORS_ONLN);
#ifdef __linux__
  cpu_set_t set;
  if (sched_getaffinity(0, sizeof set, &set) == 0) {
    n = CPU_COUNT(&set);
  }
  long q = 0;
  long p = 0;
  if (cpu_read("/sys/fs/cgroup/cpu.max", &q, &p) != 2) {
    cpu_read("/sys/fs/cgroup/cpu/cpu.cfs_quota_us", &q, &p);
    cpu_read("/sys/fs/cgroup/cpu/cpu.cfs_period_us", &p, &p);
  }
  if (q > 0 && p > 0 && (q + p - 1) / p < n) {
    n = (q + p - 1) / p;
  }
#endif
  return n;
}

OUTLINE void pool_turn(bool grow, u32 rows) {
  static u32 turn;
  u32 n = rows < CUBE_G ? rows : CUBE_G;
  turn += 1;
  a32_store(&pool_done, grow ? n : n * pool_step(n));
  pthread_mutex_lock(&pool_lock);
  a32_store_rel(&pool_row, turn << 24 | grow << 23 | n << 15);
  pthread_cond_broadcast(&pool_wake);
  pthread_mutex_unlock(&pool_lock);
  pool_rows((Env){ CORPUS, ALC[0] }, io_stk);
  POOL_WAIT(a32_load_acq(&pool_done) != 0, pool_join)
}

// Gpu
// ===

// gpu_make compiles the device program into <binary>.gpu: Metal's binary
// archive, or CUDA's cubin behind a hash of the text. CUDA sizes the bag by
// L2 (a group per 64 KB, 16..128) and runs one stream, which starts faster.

static const char* gpu_path(void) {
  static char path[4096];
  u32 n = sizeof path - 8;
#ifdef __APPLE__
  _NSGetExecutablePath(path, &n);
#else
  path[readlink("/proc/self/exe", path, n)] = 0;
#endif
  return strcat(path, ".gpu");
}

static void gpu_note(const char* path) {
  fprintf(stderr, "bend: compiling the GPU program (%s is missing or"
    " stale)\n", path);
}

#if !BEND_CUDA
#define gpu_map pool_mmap
#endif

#if BEND_METAL || BEND_CUDA

static void gpu_kernel(u32 pass, u32 at);

static void gpu_run(void) {
  for (u32 i = 0; i < 5; i += 1) {
    gpu_kernel((u32[]){ 0, 0, 1, 3, 2 }[i], i);
  }
}

#endif

#if BEND_METAL

static void gpu_fail(NSError* err) {
  err_fail([[err localizedDescription] UTF8String]);
}

static const char* gpu_probe(void) {
  gpu_dev = MTLCreateSystemDefaultDevice();
  return gpu_dev == nil ? "this binary found no usable Metal GPU" : NULL;
}

static MTLComputePipelineDescriptor* gpu_desc(void) {
  NSError* err = nil;
  MTLCompileOptions* opts = [MTLCompileOptions new];
  opts.mathMode = MTLMathModeSafe;
  opts.preprocessorMacros = @{ @"CUBE_LOG": @(CUBE_LOG) };
  id<MTLLibrary> lib = [gpu_dev newLibraryWithSource:@(BEND_SRC) options:opts
    error:&err];
  if (!lib) {
    gpu_fail(err);
  }
  MTLComputePipelineDescriptor* d = [MTLComputePipelineDescriptor new];
  d.computeFunction = [lib newFunctionWithName:@"bend_dev"];
  return d;
}

static bool gpu_make(const char* path) {
  NSError* err = nil;
  id<MTLBinaryArchive> ar = [gpu_dev
    newBinaryArchiveWithDescriptor:[MTLBinaryArchiveDescriptor new] error:&err];
  if (![ar addComputePipelineFunctionsWithDescriptor:gpu_desc() error:&err]) {
    gpu_fail(err);
  }
  return [ar serializeToURL:[NSURL fileURLWithPath:@(path)] error:&err];
}

static id<MTLComputePipelineState> gpu_pipe(MTLComputePipelineDescriptor* d,
  id<MTLBinaryArchive> ar) {
  NSError* err = nil;
  d.binaryArchives = ar ? @[ar] : @[];
  id<MTLComputePipelineState> pso = [gpu_dev
    newComputePipelineStateWithDescriptor:d
    options:ar ? MTLPipelineOptionFailOnBinaryArchiveMiss : 0 reflection:nil
    error:&err];
  if (!pso && !ar) {
    gpu_fail(err);
  }
  return pso;
}

static u64 gpu_span(void) {
  u64 span = [gpu_dev recommendedMaxWorkingSetSize];
  u64 most = [gpu_dev maxBufferLength];
  span = span < most ? span : most;
  return span < (2ull << 30) ? span : 2ull << 30;
}

static void gpu_load(u64 bytes) {
  gpu_buf = [gpu_dev newBufferWithBytesNoCopy:CORPUS length:bytes
    options:MTLResourceStorageModeShared
      | MTLResourceHazardTrackingModeUntracked deallocator:nil];
  if (!gpu_buf) {
    u64  most = [gpu_dev maxBufferLength];
    char msg[96];
    snprintf(msg, sizeof msg, "--gpu %lluMB is over the device's %lluMB",
      (unsigned long long)(bytes >> 20), (unsigned long long)(most >> 20));
    err_fail(bytes > most ? msg : "the GPU span is more than the device has");
  }
  @autoreleasepool {
    gpu_que = [gpu_dev newCommandQueue];
    const char* path = gpu_path();
    MTLBinaryArchiveDescriptor* ad = [MTLBinaryArchiveDescriptor new];
    ad.url = [NSURL fileURLWithPath:@(path)];
    MTLComputePipelineDescriptor* d = gpu_desc();
    id<MTLBinaryArchive> ar = [gpu_dev newBinaryArchiveWithDescriptor:ad
      error:nil];
    gpu_pso = ar ? gpu_pipe(d, ar) : nil;
    if (!gpu_pso) {
      gpu_note(path);
      gpu_pso = gpu_pipe(d, nil);
    }
  }
}

static void gpu_kernel(u32 pass, u32 at) {
  [gpu_enc setBytes:&pass length:sizeof pass atIndex:1];
  [gpu_enc dispatchThreadgroupsWithIndirectBuffer:gpu_buf
    indirectBufferOffset:H_GROUPS * 8 + at * 12
    threadsPerThreadgroup:MTLSizeMake(CUBE_T, 1, 1)];
  [gpu_enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
}

// GPU_DEEP rounds in flight, chained by one event, until the frontier empties.

#define GPU_DEEP 3

static id<MTLEvent> gpu_ev;
static u64          gpu_ev_at;

static void gpu_pass(u64* H) {
  id<MTLCommandBuffer> cb[GPU_DEEP] = { nil };
  gpu_ev = gpu_ev ? gpu_ev : [gpu_dev newEvent];
  for (u32 i = 0, left = GPU_DEEP; left != 0; i += 1) {
    @autoreleasepool {
      id<MTLCommandBuffer> c = cb[i % GPU_DEEP];
      [c waitUntilCompleted];
      if ([c error]) {
        gpu_fail([c error]);
      }
      left -= left < GPU_DEEP || ((volatile u64*)H)[H_FRONT] == 0;
      cb[i % GPU_DEEP] = c = left == GPU_DEEP ? [gpu_que commandBuffer] : nil;
      if (c) {
        [c encodeWaitForEvent:gpu_ev value:gpu_ev_at];
        gpu_enc = [c computeCommandEncoder];
        [gpu_enc setComputePipelineState:gpu_pso];
        [gpu_enc setBuffer:gpu_buf offset:0 atIndex:0];
        [gpu_enc setThreadgroupMemoryLength:TG_HOLD * 8 atIndex:0];
        gpu_run();
        [gpu_enc endEncoding];
        [c encodeSignalEvent:gpu_ev value:++gpu_ev_at];
        [c commit];
      }
    }
  }
}

#elif BEND_CUDA

static u64 gpu_hash(void) {
  u64 key = 14695981039346656037ull ^ CUBE_LOG;
  for (const char* p = BEND_SRC; *p != 0; p += 1) {
    key = (key ^ (u8)*p) * 1099511628211ull;
  }
  return key;
}

#define GPU_CHECK(fn, ...) do { \
  if ((result = fn(__VA_ARGS__)) != CUDA_SUCCESS) { why = #fn; goto fail; } \
} while (0)

static const char* gpu_probe(void) {
  static char error[192];
  const char* why;
  CUresult result;
  int managed = 0;
  CUcontext ctx;
  setenv("CUDA_DEVICE_MAX_CONNECTIONS", "1", 0);
  GPU_CHECK(cuInit, 0);
  GPU_CHECK(cuDeviceGet, &gpu_dev, 0);
  GPU_CHECK(cuDeviceGetAttribute, &managed,
    CU_DEVICE_ATTRIBUTE_CONCURRENT_MANAGED_ACCESS, gpu_dev);
  if (managed == 0) {
    return "CUDA device lacks concurrent managed access (WSL2 lacks it)";
  }
  int l2 = 1 << 23;
  cuDeviceGetAttribute(&l2, CU_DEVICE_ATTRIBUTE_L2_CACHE_SIZE, gpu_dev);
  int units = l2 >> 16;
  CUBE_LOG  = 31 - clz(units < 16 ? 16 : units > 128 ? 128 : units);
  GPU_CHECK(cuDevicePrimaryCtxRetain, &ctx, gpu_dev);
  result = cuCtxSetCurrent(ctx);
  if (result != CUDA_SUCCESS) {
    cuDevicePrimaryCtxRelease(gpu_dev);
    why = "cuCtxSetCurrent";
    goto fail;
  }
  return NULL;
fail:;
  const char* name = NULL;
  if (cuGetErrorName(result, &name) != CUDA_SUCCESS || name == NULL) {
    name = "unknown CUDA error";
  }
  snprintf(error, sizeof error, "%s failed: %s", why, name);
  return error;
}

#undef GPU_CHECK

static u64* gpu_map(u64 bytes) {
  CUdeviceptr p = 0;
  if (cuMemAllocManaged(&p, bytes, CU_MEM_ATTACH_GLOBAL) != CUDA_SUCCESS) {
    err_fail("corpus reservation failed");
  }
#if CUDA_VERSION >= 13000
  cuMemAdvise(p, bytes, CU_MEM_ADVISE_SET_PREFERRED_LOCATION,
    (CUmemLocation){ CU_MEM_LOCATION_TYPE_DEVICE, gpu_dev });
#else
  cuMemAdvise(p, bytes, CU_MEM_ADVISE_SET_PREFERRED_LOCATION, gpu_dev);
#endif
  cuMemsetD8(p, 0, STAK_OFF * 8);
  cuCtxSynchronize();
  return (u64*)(uintptr_t)p;
}

static bool gpu_make(const char* path) {
  int cc[2] = {0, 0};
  cuDeviceGetAttribute(cc,
    CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, gpu_dev);
  cuDeviceGetAttribute(cc + 1,
    CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, gpu_dev);
  char arch[40];
  char bag[24];
  snprintf(arch, sizeof arch, "--gpu-architecture=sm_%d%d", cc[0], cc[1]);
  snprintf(bag, sizeof bag, "-DCUBE_LOG=%u", CUBE_LOG);
  const char* opts[] = { arch, bag, "--fmad=false", "-default-device" };
  nvrtcProgram prog;
  if (nvrtcCreateProgram(&prog, BEND_SRC, "bend.cu", 0, NULL, NULL)
    != NVRTC_SUCCESS) {
    err_fail("cannot compile the CUDA library");
  }
  if (nvrtcCompileProgram(prog, 4, opts) != NVRTC_SUCCESS) {
    size_t n = 0;
    nvrtcGetProgramLogSize(prog, &n);
    char* log = calloc(n + 1, 1);
    if (log != NULL && nvrtcGetProgramLog(prog, log) == NVRTC_SUCCESS) {
      fprintf(stderr, "%s\n", log);
    }
    err_fail("cannot compile the CUDA library");
  }
  size_t len = 0;
  nvrtcGetCUBINSize(prog, &len);
  char* bin = malloc(len);
  if (bin == NULL || nvrtcGetCUBIN(prog, bin) != NVRTC_SUCCESS) {
    err_fail("cannot load the CUDA library");
  }
  nvrtcDestroyProgram(&prog);
  u64   key = gpu_hash();
  FILE* out = fopen(path, "wb");
  bool  ok  = out != NULL && fwrite(&key, 8, 1, out) == 1
    && fwrite(bin, 1, len, out) == len && fclose(out) == 0;
  if (cuModuleLoadData(&gpu_lib, bin) != CUDA_SUCCESS) {
    err_fail("cannot load the CUDA library");
  }
  free(bin);
  return ok;
}

static u64 gpu_span(void) {
  size_t span = 0;
  cuDeviceTotalMem(&span, gpu_dev);
  return span;
}

static void gpu_load(u64 bytes) {
  const char* path = gpu_path();
  int         fd   = open(path, O_RDONLY);
  struct stat st   = { 0 };
  u64         key  = 0;
  char*       bin  = fd < 0 || fstat(fd, &st) != 0 || st.st_size <= 8 ? NULL
    : mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (bin != NULL && bin != MAP_FAILED) {
    memcpy(&key, bin, 8);
  }
  if (key != gpu_hash()
    || cuModuleLoadData(&gpu_lib, bin + 8) != CUDA_SUCCESS) {
    gpu_note(path);
    gpu_make(path);
  }
  if (cuModuleGetFunction(&gpu_pso, gpu_lib, "bend_dev") != CUDA_SUCCESS
    || cuModuleGetGlobal(&gpu_front, NULL, gpu_lib, "dev_front")
    != CUDA_SUCCESS) {
    err_fail("cannot load the GPU program");
  }
}

static void gpu_kernel(u32 pass, u32 at) {
  void* args[] = { &CORPUS, &pass, &at };
  if (cuLaunchKernel(gpu_pso, TURN_ROWS(at), 1, 1, CUBE_T, 1, 1, 0, NULL,
    args, NULL) != CUDA_SUCCESS) {
    err_fail("device launch failed");
  }
}

// A pass with no frontier returns at once.
static void gpu_pass(u64* H) {
  if (cuMemcpyHtoD(gpu_front, &H[H_FRONT], 8) != CUDA_SUCCESS) {
    err_fail("device fault");
  }
  for (u32 n = 1; H[H_FRONT] != 0; n = n < 32 ? 2 * n : 64) {
    for (u32 i = 0; i < n; i += 1) {
      gpu_run();
    }
    if (cuCtxSynchronize() != CUDA_SUCCESS) {
      err_fail("device fault");
    }
  }
}

#else

#define gpu_probe() "this binary has no CUDA or Metal GPU support"
#define gpu_make(p) true
#define gpu_span()  0
#define gpu_load(b)
#define gpu_pass(H)

#endif

// Cube
// ====

// The host's column grows only to a LINE of tasks a thread, as every task a
// grow starts is live at once; pool_step splits the few rows instead. A turn
// visits only the rows below its bound, which hold every task: a drain deals
// task g to ring_flip(g), at row g at most, and a grow's cur tasks land in
// rows 0 to cur - 1. A slow grow deals task g to row g % CUBE_T.

static void ring_rewind(u64* H, u32 rows) {
  Term keep[RING_LEN];
  for (u32 r = 0; r < (rows < CUBE_G ? rows : CUBE_G) * CUBE_T; r += 1) {
    u32 g = *ring_get(H, r);
    u32 n = *ring_put(H, r) - g;
    if (g == 0) {
      continue;
    }
    for (u32 i = 0; i < n; i += 1) {
      keep[i] = *ring_slot(H, r, g + i) & ~RFC_BIT;
    }
    for (u32 i = n; i < g + n && i < RING_LEN; i += 1) {
      ((u32*)ring_slot(H, r, i))[1] = 0;
    }
    *ring_get(H, r) = *ring_put(H, r) = 0;
    for (u32 i = 0; i < n; i += 1) {
      ring_push(H, r, keep[i]);
    }
  }
}

static void cube_run(u64* H, bool gpu) {
  u32 f = turn_take(H);
  if (gpu) {
    turn_set(H, f);
  }
  while (!root_done(H)) {
    if (f == 0) {
      err_fail("frontier drained without a result");
    }
    if (gpu) {
      gpu_pass(H);
      f = (u32)H[H_FRONT];
    } else {
      u32 rows = f;
      u32 want = (pool_size - 1) / (CUBE_T / LINE) + 1;
      if (f < want) {
        u32 cur = row_grow((Env){ H, ALC[0] }, io_stk, 0, CUBE_G, want, f);
        rows = cur > f ? cur : f;
      }
      for (u32 g = f; g != 0 && f < CUBE;
        g = turn_take(H)) {
        rows = g > rows ? g : rows;
        pool_turn(true, rows);
      }
      pool_turn(false, rows);
      f = turn_take(H);
      ring_rewind(H, f > rows ? f : rows);
    }
    u32 ec = a32_load(a32_at(H, H_ERROR_CODE));
    if (ec != 0) {
      err_post(H, ec);
    }
  }
  a32_store(a32_at(H, H_CURSOR), 0);
}

// Corpus
// ======

// The cores map 8 GiB at a high base and double it in place; the banks move
// up past the pages. The GPU maps its whole span once.

static u64 corpus_size;

static bool corpus_at(void* at, u64 size) {
  void* p = pool_try(at, size);
  if (p != MAP_FAILED && p != at) {
    munmap(p, size);
  }
  return p == at;
}

static void* corpus_map(u64 size) {
  for (u64 hint = 1ull << 45; hint > size; hint /= 2) {
    if (corpus_at((void*)hint, size)) {
      return (void*)hint;
    }
  }
  return pool_mmap(size);
}

static void corpus_lay(u64* H, u64 size) {
  u64 span = size / 8;
  u64 cap  = span > HEAP_OFF ? (span - HEAP_OFF) / (PAGE_LEN + 10) : 0;
  if (cap <= CUBE) {
    err_fail("the GPU span is under the rings, stacks and a page per lane");
  }
  cap = cap < ~0u ? cap : ~0u - 1;
  u64 at = HEAP_OFF + (cap << PAGE_BITS);
  for (u32 c = 0; c < NCLS_ALL; c += 1) {
    Bank* b = bank_at(H, c);
    memcpy(H + at, H + b->off, b->wr * sizeof(u64));
    b->off  = at;
    at     += 2 * (cap >> ((c < NCLS ? NCLS : c) - PAGE_BITS));
  }
  corpus_size = size;
  a32_store_rel(a32_at(H, H_CAP), (u32)cap);
}

static bool corpus_grow(u64* H, u64 need) {
  bool ok = true;
  LOCK(bank_lock);
  while (ok && need > a32_load(a32_at(H, H_CAP))) {
    u64 more = corpus_size;
    ok = !io_gpu && more < 1ull << 43 && corpus_at((char*)H + more, more);
    if (ok) {
      corpus_lay(H, more * 2);
    }
  }
  UNLOCK(bank_lock);
  return ok;
}

static u64* corpus_setup(bool gpu, long threads, u64 bytes) {
  io_gpu     = gpu;
  KEEP_WORDS = gpu ? CHUNK : CAP_WORDS;
  u64 size   = (!gpu ? 1ull << 33 : bytes != 0 ? bytes : gpu_span())
    & ~16383ull;
  CORPUS     = gpu ? gpu_map(size) : corpus_map(size);
  u64* H     = CORPUS;
  corpus_lay(H, size);
  memcpy(H + STAT_OFF, STAT_IMG, STAT_LEN * sizeof(u64));
  a32_store(a32_at(H, H_BUMP), 1);
  if (gpu) {
    gpu_load(size);
  }
  pool_size = threads < 1 ? 1 : threads < CUBE_T ? threads : CUBE_T;
  return H;
}

OUTLINE Term corpus_eval(u64* H, Term t) {
  Env  e = { H, ALC[0] };
  Term rv[WL_RESW];
  while ((t = work_loop(e, io_stk, t, !BANGS && pool_size == 1)) != 0) {
    u64 tl = task_tail(t);
    if ((u32)H[tl + 1] != 0) {
      task_deal(H, t, 0, 0, NULL);
      pool_open();
      cube_run(H, false);
      break;
    }
    if (io_gpu && FID_T[term_aux(t)].bangs) {
      Term cont = H[tl];
      u32  idx  = (u32)(H[tl + 1] >> 32) & 0xFFFF;
      H[tl]     = TERM_HOLE;
      a32_store(a32_at(H, H_CURSOR), 1);
      ring_push(H, 0, t);
      cube_run(H, true);
      t = task_deliver(H, cont, idx, rv, root_take(H, rv));
      if (t == 0) {
        break;
      }
    }
  }
  if (!root_done(H)) {
    err_fail("a delivery lost");
  }
  root_take(H, rv);
  return rv[0];
}

// Io
// ==

// Text uses WHATWG UTF-8. io_sys_addr rejects octal-looking leading zeros.
// macOS poll misses FIFO EOF: io_wait selects, sized to the highest fd.

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define IO_PARK TERM_HOLE

#define io_hand(v)   term_make(TAG_PAK, (u64)(v) >> 40, (u64)(v) & LOC_MASK)
#define io_hand_v(t) (((u64)term_aux(t) << 40) | term_loc(t))

typedef struct IoWork IoWork;
typedef void (*IoCall)(IoWork* w);
typedef Term (*IoPack)(Env e, IoWork* w);

struct IoWork {
  intptr_t hand;
  intptr_t made;
  u32      word;
  u64      size;
  char*    data;
  char*    text;
  u32      code;
  IoCall   call;
  IoPack   pack;
  Term     cont;
  Term     item;
  u64      time;
  short    evts;
  IoWork*  next;
  IoWork*  prev;
};

typedef Term (*Effect)(Env e, Term* f, IoWork* w);

Effect io_eff_rows[sizeof CID_T / sizeof *CID_T];
static u32    io_live;

OUTLINE void* io_mem(void* mem) {
  if (mem == NULL) {
    err_fail("host allocation failed");
  }
  return mem;
}

static int io_sys_addr(const char* host, u32 port, struct sockaddr_in* at) {
  *at = (struct sockaddr_in){ .sin_family = AF_INET,
    .sin_port = htons((uint16_t)port) };
  for (const char* p = host; *p != 0; p += 1) {
    if ((p == host || p[-1] == '.') && *p == '0'
      && p[1] >= '0' && p[1] <= '9') {
      return -1;
    }
  }
  return port > 65535 || inet_pton(AF_INET, host, &at->sin_addr) != 1
    ? -1 : 0;
}

static int    io_argc;
static char** io_argv;

static void io_eff(u32 cid, Effect run) {
  if (io_eff_rows[cid] != NULL) {
    err_fail("two effects register one request");
  }
  io_eff_rows[cid] = run;
}

static u64 io_sys_end(IoWork* w, ssize_t n) {
  w->code = n < 0 ? (u32)errno : 0;
  return n < 0 ? 0 : (u64)n;
}

static IoWork* io_runs;
static IoWork* io_park;
static IoWork* io_jobs;

static void io_push(IoWork** q, IoWork* a) {
  IoWork* l = *q != NULL ? *q : a;
  a->next = l->next;
  l->next = a;
  *q      = a;
}

static IoWork* io_pop(IoWork** q) {
  IoWork* a  = (*q)->next;
  (*q)->next = a->next;
  *q         = a != *q ? *q : NULL;
  return a;
}

static void io_spawn(Term m) {
  IoWork* a = io_mem(calloc(1, sizeof(IoWork)));
  a->cont  = m;
  a->item  = term_clo(FID_IO_emit, 0);
  io_push(&io_runs, a);
  io_live += 1;
}

// io_park stays in deadline order (time 0, none, sorts last; ties keep
// their park order).
static void io_park_add(IoWork* w) {
  IoWork* p = io_park;
  if (p == NULL || p->time - 1 <= w->time - 1) {
    io_push(&io_park, w);
  } else {
    while (p->next->time - 1 <= w->time - 1) {
      p = p->next;
    }
    io_push(&p, w);
  }
  w->prev       = w->next->prev;
  w->next->prev = w;
}

static void io_park_cut(IoWork* w) {
  w->prev->next = w->next;
  w->next->prev = w->prev;
  io_park = w->next == w ? NULL : io_park == w ? w->prev : io_park;
}

#define io_parked(a) for (IoWork* a = io_park; a != NULL; \
  a = a->next != io_park ? a->next : NULL)

static Term io_wait_on(IoWork* w, int fd, short evts, u64 time, IoPack more) {
  w->word = (u32)fd;
  w->pack = more;
  w->time = time;
  w->evts = evts;
  io_park_add(w);
  return IO_PARK;
}

static void io_lost(void) {
  if (errno == EPIPE) {
    signal(SIGPIPE, SIG_DFL);
    raise(SIGPIPE);
  }
  err_fail("a short write on a standard stream");
}

OUTLINE void io_out(FILE* h, const char* data, u64 len) {
  if (fwrite(data, 1, len, h) != len) {
    io_lost();
  }
}

OUTLINE void io_sync(void) {
  if (fflush(stdout) != 0) {
    io_lost();
  }
}

static u64 io_utf8(char* buf, u64 c) {
  c = c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF) ? 0xFFFD : c;
  u64 k = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  for (u64 i = k; i > 1; i -= 1) {
    buf[i - 1] = (char)(0x80 | (c & 0x3F));
    c >>= 6;
  }
  buf[0] = (char)(k == 1 ? c : (0xF00 >> k) | c);
  return k;
}

// A String as UTF-8 or a List as bytes, NULL past 255. Borrows shared cells.
FAR char* io_cbuf(Env e, Term s, u64* len, u64 cons) {
  u64   cap = 64, n = 0, bad = 0;
  char* buf = io_mem(malloc(cap));
  Term  root = 0, fb[2];
  for (;; root = s) {
    while (term_aux(s) == cons && (root || term_triv(s) || !term_rfc(s)
      || (a32_load(a32_at(e.mem, term_loc(s))) & RFC_CNT) == 1)) {
      if (root) {
        COPY(fb, e.mem + term_peek(e.mem, s), 2);
      } else {
        spare_free(e, cls_fit(2), ctr_take(e, s, 2, fb));
      }
      if (n + 5 > cap) {
        cap *= 2;
        buf = io_mem(realloc(buf, cap));
      }
      if (cons == CID_SCon) {
        n += io_utf8(buf + n, fb[0]);
      } else {
        bad |= fb[0] > 255;
        buf[n++] = (char)fb[0];
      }
      s = fb[1];
    }
    if (root || term_aux(s) != cons) {
      break;
    }
  }
  term_sink(e, root);
  buf[n] = 0;
  *len = n;
  if (bad) {
    free(buf);
    return NULL;
  }
  return buf;
}
#define io_cstr(e, s, len) io_cbuf(e, s, len, CID_SCon)

OUTLINE void io_errs(Env e, Term s) {
  u64   n;
  char* text = io_cstr(e, s, &n);
  io_sync();
  text[n] = '\n';
  io_out(stderr, text, n + 1);
  free(text);
}

#define io_nul(s, n) (strlen(s) != (n))

#define io_seal(e, t, cid) (CID_T[cid].hot ? rfc_seal(e, t) : (t))

static Term io_node(Env e, u64 cid, Term a, Term b) {
  u64 l = heap_alloc(e, 1);
  e.mem[l]     = io_seal(e, a, cid);
  e.mem[l + 1] = io_seal(e, b, cid);
  return term_ctr(cid, l);
}

static Term io_str(Env e, const char* p, u64 n) {
  Term  s;
  Term* hole = &s;
  u64  c = 0, need = 0, lo = 0x80, hi = 0xBF;
  for (u64 i = 0; i < n || need > 0; i += 1) {
    u64 b = i < n ? (uint8_t)p[i] : 0x100;
    if (need > 0 && (b < lo || b > hi)) {
      need = 0;
      c    = 0xFFFD;
      i   -= 1;
    } else if (need > 0) {
      lo = 0x80;
      hi = 0xBF;
      c  = (c << 6) | (b & 0x3F);
      if (--need > 0) {
        continue;
      }
    } else if (b < 0x80) {
      c = b;
    } else if (b < 0xC2 || b > 0xF4) {
      c = 0xFFFD;
    } else {
      need = b < 0xE0 ? 1 : b < 0xF0 ? 2 : 3;
      lo   = b == 0xE0 ? 0xA0 : b == 0xF0 ? 0x90 : 0x80;
      hi   = b == 0xED ? 0x9F : b == 0xF4 ? 0x8F : 0xBF;
      c    = b & (0x3F >> need);
      continue;
    }
    u64  l = heap_alloc(e, 1);
    Term t = term_ctr(CID_SCon, l);
    e.mem[l] = c;
    *hole = hole == &s ? t : io_seal(e, t, CID_SCon);
    hole = &e.mem[l + 1];
  }
  *hole = term_pak(CID_SNil, 0);
  return s;
}

#ifdef CID_Con

static Term io_list(Env e, const char* p, u64 n) {
  Term xs = term_pak(CID_Nil, 0);
  for (u64 i = n; i > 0; i -= 1) {
    xs = io_node(e, CID_Con, (uint8_t)p[i - 1], xs);
  }
  return xs;
}

#endif

#define io_tup(e, a, b) io_node(e, CID_Tuple, a, b)
#define io_done(e, v)   io_box(e, CID_Done, v)
#define io_res(e, w, v) ((w)->code ? io_fail(e, (w)->code, NULL) \
  : io_done(e, v))
#define io_until(ms)    (io_tick() + (u64)(ms) * 1000000ull)
#define io_again(w) ((w)->code == EAGAIN \
  && ((w)->time == 0 || io_tick() < (w)->time))
#define io_poll_end(e, w, rest, r) ((w)->code == EAGAIN \
  ? io_box(e, CID_Wait, rest) : (w)->time ? io_box(e, CID_Ready, r) : (r))

static Term io_box(Env e, u64 cid, Term v) {
  u64 l = heap_alloc(e, 0);
  e.mem[l] = io_seal(e, v, cid);
  return term_ctr(cid, l);
}

static Term io_err(Env e, u32 code, const char* text) {
  const char* s = text != NULL ? text : strerror((int)code);
  return io_tup(e, code, io_str(e, s, strlen(s)));
}

#define io_fail(e, code, text) io_box(e, CID_Fail, io_err(e, code, text))

static pthread_mutex_t io_gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  io_bell = PTHREAD_COND_INITIALIZER;
static u32             io_busy;
static u32             io_size;
static int             io_wake_fd[2];

static void io_take(Env e) {
  IoWork* acts[64];
  ssize_t n;
  while ((n = read(io_wake_fd[0], acts, sizeof acts)) > 0) {
    for (u32 i = 0; i < (u32)n / sizeof(IoWork*); i += 1) {
      IoWork* a = acts[i];
      a->item   = a->pack(e, a);
      io_push(&io_runs, a);
      io_busy -= 1;
    }
  }
}

static void* io_help(void* arg) {
  for (;;) {
    pthread_mutex_lock(&io_gate);
    while (io_jobs == NULL) {
      pthread_cond_wait(&io_bell, &io_gate);
    }
    IoWork* a = io_pop(&io_jobs);
    pthread_mutex_unlock(&io_gate);
    a->call(a);
    while (write(io_wake_fd[1], &a, sizeof a) != sizeof a) {
    }
  }
}

static Term io_work(IoWork* w, IoCall call, IoPack pack) {
  w->call  = call;
  w->pack  = pack;
  io_busy += 1;
  if (io_busy > io_size && io_size < IO_HELP) {
    pthread_t tid;
    if (pthread_create(&tid, NULL, io_help, NULL)) {
      err_fail("pthread_create");
    }
    pthread_detach(tid);
    io_size += 1;
  }
  pthread_mutex_lock(&io_gate);
  io_push(&io_jobs, w);
  pthread_cond_signal(&io_bell);
  pthread_mutex_unlock(&io_gate);
  return IO_PARK;
}

static bool io_bit(u8* set, int fd, bool put) {
  u8* at = set + fd / 8;
  *at |= put << fd % 8;
  return *at >> fd % 8 & 1;
}

static void io_wait(Env e, bool block) {
  int top  = io_wake_fd[0];
  u64 soon = io_park != NULL ? io_park->next->time : 0;
  io_parked(a) {
    if (a->evts != 0 && (int)a->word > top) {
      top = (int)a->word;
    }
  }
  u64 len = (u64)top / 64 * 8 + 8;
  u8* set = io_mem(calloc(2, len));
  io_bit(set, io_wake_fd[0], true);
  io_parked(a) {
    if (a->evts != 0) {
      io_bit(set + (a->evts == POLLOUT) * len, (int)a->word, true);
    }
  }
  u64 tick = io_tick();
  u64 ms = soon > tick && block ? (soon - tick) / 1000000 + 1 : 0;
  struct timeval tv = { ms / 1000, ms % 1000 * 1000 };
  io_sync();
  if (select(top + 1, (fd_set*)set, (fd_set*)(set + len), NULL,
    soon == 0 && block ? NULL : &tv) < 0) {
    if (errno != EINTR) {
      err_fail("the poller failed");
    }
    memset(set, 0, 2 * len);
  }
  if (io_bit(set, io_wake_fd[0], false)) {
    io_take(e);
  }
  u64     now  = io_tick();
  IoWork* todo = io_park;
  io_park = NULL;
  while (todo != NULL) {
    IoWork* a   = io_pop(&todo);
    bool    due = (a->evts != 0
        && io_bit(set + (a->evts == POLLOUT) * len, (int)a->word, false))
      || (a->time != 0 && a->time <= now);
    if (!due) {
      io_park_add(a);
      continue;
    }
    Term x = a->pack(e, a);
    if (x != IO_PARK) {
      a->item = x;
      io_push(&io_runs, a);
    }
  }
  free(set);
}

static int f32_text(char* buf, f32 v) {
  int n = 0;
  int p = 0;
  if (v != v) {
    return sprintf(buf, "nan");
  }
  for (; p < 9; p += 1) {
    n = snprintf(buf, 40, "%.*e", p, (double)v);
    if (strtof(buf, NULL) == v) {
      break;
    }
  }
  char* ep = strchr(buf, 'e');
  if (ep == NULL) {
    return n;
  }
  int ex = atoi(ep + 1);
  if (ex >= 21 || ex <= -7) {
    return (int)(ep - buf) + sprintf(ep, "e%+d", ex);
  }
  // The fixed form rounds where the scientific one does, at 10^(ex - p): %f
  // does so past the point, and a whole number pads the digits with zeros.
  if (ex <= p) {
    return snprintf(buf, 40, "%.*f", p - ex, (double)v);
  }
  int s = *buf == '-';
  memmove(buf + s + 1, buf + s + 2, p);
  memset(buf + s + 1 + p, '0', ex - p);
  buf[s + 1 + ex] = 0;
  return s + 1 + ex;
}

static Term f32_show(Env e, Term x) {
  char buf[40];
  return io_str(e, buf, f32_text(buf, f32_unbox(x)));
}

static Term f32_read(Env e, Term s) {
  u64 n;
  char* text = io_cstr(e, s, &n);
  char* end;
  f32 v = strtof(text, &end);
  Term out = n > 0 && (u64)(end - text) == n && strpbrk(text, "xX(") == NULL
    ? io_box(e, CID_Some, f32_rewrap(v)) : term_pak(CID_None, 0);
  free(text);
  return out;
}

// Run
// ===

static void io_step(Env e, IoWork* a) {
  for (u32 step = 0; step < 64; step += 1) {
    u64  ap  = task_node(e, FID_Clo_apply, TERM_HOLE, 0, 0);
    e.mem[ap]     = a->cont;
    e.mem[ap + 1] = a->item;
    Term req = corpus_eval(e.mem, term_tsk(FID_Clo_apply, ap));
    u32  c   = term_aux(req);
    if (c == CID_Emit) {
      term_drop(e, req);
      free(a);
      io_live -= 1;
      return;
    }
    Term fs[256];
    u32  n = cid_arity(c);
    if (term_tag(req) == TAG_PAK) fs[0] = term_loc(req);
    else spare_free(e, cls_fit(n), ctr_take(e, req, n, fs));
    if (c == CID_Halt || c == CID_Exit) {
      if (c == CID_Halt) io_errs(e, fs[1]);
      if ((u32)fs[0] > 255) err_fail("exit code must be in 0..255");
      io_sync();
      exit((int)(u32)fs[0]);
    }
    if (io_eff_rows[c] == NULL) {
      err_fail("an alien request");
    }
    a->cont = fs[n - 1];
    Term x  = io_eff_rows[c](e, fs, a);
    if (x == IO_PARK) {
      return;
    }
    a->item = x;
  }
  io_push(&io_runs, a);
}

OUTLINE void io_loop(u64* H) {
  Env e = { H, ALC[0] };
  io_stk = pool_stack();
  signal(SIGPIPE, SIG_IGN);
  if (pipe(io_wake_fd) || fcntl(io_wake_fd[0], F_SETFL, O_NONBLOCK)) {
    err_fail("the event loop failed to open");
  }
  Term m = corpus_eval(H, term_tsk(MAIN_FID, task_node(e, MAIN_FID,
    TERM_HOLE, 0, 0)));
  io_spawn(m);
  u64 look = 0;
  for (u32 n = 0;; n += 1) {
    if (io_runs == NULL) {
      if (io_live == 0) {
        return;
      }
      if (io_park == NULL && io_busy == 0) {
        io_sync();
        err_fail("deadlock: every computation waits on a channel");
      }
      io_wait(e, true);
      continue;
    }
    if ((n & 63) == 0) {
      if (io_busy != 0) {
        io_take(e);
      }
      if (io_park != NULL) {
        u64 now = io_tick();
        if (now >= look || io_park->next->time - 1 < now) {
          look = now + 10000000;
          io_wait(e, false);
        }
      }
    }
    io_step(e, io_pop(&io_runs));
  }
}

// Requests
// ========

// IO
// ==

// str makes an argument's value from its bytes: io_str's String, or
// io_list's bytes for IO.args_bytes.
static Term io_args_with(Env e, Term (*str)(Env e, const char* p, u64 n)) {
  Term xs = term_pak(CID_Nil, 0);
  for (int i = io_argc; i > 0; i -= 1) {
    const char* a = io_argv[i - 1];
    xs = io_node(e, CID_Con, str(e, a, strlen(a)), xs);
  }
  return xs;
}

#ifdef CID_IO_args

Term io_args_run(Env e, Term* f, IoWork* w) {
  return io_args_with(e, io_str);
}

static void __attribute__((constructor)) io_args_use(void) {
  io_eff(CID_IO_args, io_args_run);
}

#endif

#ifdef CID_IO_args_bytes

Term io_args_bytes_run(Env e, Term* f, IoWork* w) {
  return io_args_with(e, io_list);
}

static void __attribute__((constructor)) io_args_bytes_use(void) {
  io_eff(CID_IO_args_bytes, io_args_bytes_run);
}

#endif
// IO
// ==

Term io_print_run(Env e, Term* f, IoWork* w) {
  uint64_t n = 0;
  char* text = io_cstr(e, f[0], &n);
  text[n] = '\n';
  io_out(stdout, text, n + 1);
  free(text);
  return term_pak(CID_Unit, 0);
}

static void __attribute__((constructor)) io_print_use(void) {
  io_eff(CID_IO_print, io_print_run);
}
// IO
// ==

Term io_print_err_run(Env e, Term* f, IoWork* w) {
  io_errs(e, f[0]);
  return term_pak(CID_Unit, 0);
}

static void __attribute__((constructor)) io_print_err_use(void) {
  io_eff(CID_IO_print_err, io_print_err_run);
}


// Main
// ====

int main(int argc, char** argv) {
  long   thr = cpu_count();
  int    gpu = -1;
  u64    mem = 0;
  char*  env = strdup(getenv("BENDRTS") != NULL ? getenv("BENDRTS") : "");
  char** rts = malloc((argc + strlen(env) + 1) * sizeof(char*));
  int    nr  = 0;
  bool   in  = false;
  for (char* w = strtok(env, " \t\n"); w != NULL; w = strtok(NULL, " \t\n")) {
    rts[nr++] = w;
  }
  rts[nr++] = NULL;
  io_argv = argv;
  io_argc = argc > 0;
  for (int i = 1; i < argc; i += 1) {
    char* a = argv[i];
    if (!strcmp(a, "--RTS")) {
      for (i += 1; i < argc; i += 1) {
        io_argv[io_argc++] = argv[i];
      }
    } else if (!strcmp(a, "+RTS") || !strcmp(a, "-RTS")) {
      in        = a[0] == '+';
      rts[nr++] = NULL;
    } else if (in) {
      rts[nr++] = a;
    } else {
      io_argv[io_argc++] = a;
    }
  }
  for (int i = 0; i < nr; i += 1) {
    const char* a = rts[i];
    const char* v = i + 1 < nr && rts[i + 1] != NULL ? rts[i + 1] : "";
    char*       end;
    if (a == NULL) {
      continue;
    } else if (!strcmp(a, "--help")) {
      printf(CLI_HELP, argv[0]);
      return 0;
    } else if (!strcmp(a, "--gpu-build")) {
      if (gpu_probe() == NULL && !gpu_make(gpu_path())) {
        fprintf(stderr, "bend: cannot write %s\n", gpu_path());
        return 1;
      }
      return 0;
    } else if (!strcmp(a, "--threads")) {
      thr = strtol(v, NULL, 10);
      if (thr < 1 || v[strspn(v, "0123456789")] != 0) {
        err_fail("expected a thread count of 1 or more after --threads");
      }
      i += 1;
    } else if (!strcmp(a, "--gpu")) {
      double n = strtod(v, &end);
      n  *= !strcmp(end, "GB") ? 1 << 30 : !strcmp(end, "MB") ? 1 << 20 : 0;
      mem = n >= 16384 && n < 0x1p64 && end == v + strspn(v, "0123456789.")
        ? n : 0;
      gpu = strcmp(v, "off") != 0;
      if (gpu && strcmp(v, "on") && !mem) {
        err_fail("expected on, off or a size like 4GB after --gpu");
      }
      i += 1;
    } else {
      fprintf(stderr, "bend: unknown runtime option %s\n", a);
      return 1;
    }
  }
  const char* why = gpu != 0 && BANGS != 0 ? gpu_probe() : "";
  if (gpu == 1 && BANGS != 0 && why != NULL) {
    err_fail(why);
  }
  io_loop(corpus_setup(why == NULL, thr, mem));
  io_sync();
  return 0;
}

#endif
