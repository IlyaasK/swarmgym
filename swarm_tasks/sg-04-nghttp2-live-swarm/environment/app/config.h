/* Minimal Linux x86_64 C11 configuration for vendored nghttp2 core */
#ifndef NGHTTP2_CONFIG_H
#define NGHTTP2_CONFIG_H

#ifndef _DEFAULT_SOURCE
#  define _DEFAULT_SOURCE 1
#endif

#define HAVE_ARPA_INET_H 1
#define HAVE_BYTESWAP_H 1
#define HAVE_CLOCK_GETTIME 1
#define HAVE_DECL_BE64TOH 1
#define HAVE_DECL_BSWAP_64 1
#define HAVE_DECL_CLOCK_MONOTONIC 1
#define HAVE_ENDIAN_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_NETINET_IN_H 1
#define HAVE_UNISTD_H 1
#define NGHTTP2_NORETURN _Noreturn

#endif /* NGHTTP2_CONFIG_H */
