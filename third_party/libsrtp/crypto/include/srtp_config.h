#ifndef SRTP_CONFIG_H
#define SRTP_CONFIG_H

#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_STDINT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_INT8_T 1
#define HAVE_INT16_T 1
#define HAVE_UINT8_T 1
#define HAVE_UINT16_T 1
#define HAVE_UINT32_T 1
#define HAVE_INT32_T 1
#define HAVE_UINT64_T 1
#define HAVE_NETINET_IN_H 1
#define HAVE_SYS_SOCKET_H 1
#define PACKAGE_STRING "libsrtp2 2.4.2"
#define PACKAGE_VERSION "2.4.2"
#define CPU_CISC 1
/* #undef OPENSSL */
#define MBEDTLS 1
#define SRTP_SUPPORT_MBEDTLS 1
/* GCM deliberately disabled (was "#define GCM 1").
 *
 * It gates registration of the AES-GCM cipher suites in
 * crypto_kernel_init(). This port's aes_gcm_mbedtls.c fails its
 * known-answer self-test — "libsrtp cipher self-test FAILED: id=6
 * status=2" (id 6 = SRTP_AES_GCM_128, status 2 = bad_param) — and
 * srtp_init() aborts if ANY registered algorithm fails self-test, which
 * left srtp_in/srtp_out NULL and every RTP packet going out unencrypted.
 *
 * NOTE: dropping -DGCM from the component's compile flags is NOT enough on
 * its own; this header reaches crypto_kernel.c through integers.h, so the
 * define here silently won the moment the flag was removed. Both must go.
 *
 * WebRTC here negotiates AES128_CM_HMAC_SHA1_80 (srtp_profile=1, cipher
 * id 1), so GCM is unnecessary — better to skip it than ship crypto that
 * fails its own test vectors.
 */
/* #undef GCM */
#define HAVE_MACHINE_TYPES_H 0
#define HAVE_SYS_TYPES_H 1
#define HAVE_UNISTD_H 1

#ifndef inline
#define inline __inline
#endif

#endif /* SRTP_CONFIG_H */

#ifndef HAVE_CONFIG_H
#define HAVE_CONFIG_H 1
#endif
