#ifndef CONFIG_H_
#define CONFIG_H_

// RSA-1024 key generation/signing during the DTLS handshake failed with
// MBEDTLS_ERR_RSA_PRIVATE_FAILED | MBEDTLS_ERR_MPI_ALLOC_FAILED (-0x4310) in
// testing — RSA's modular-exponentiation scratch memory needs are too much
// under this device's concurrent WiFi/TLS/camera/WebRTC load. ECDSA P-256
// needs far less (256-bit vs 1024-bit operands) and is equally valid to
// Chrome/browsers (WebRTC doesn't care about the self-signed cert's key
// type, only that the SDP fingerprint matches).
#define CONFIG_DTLS_USE_ECDSA 1

/* Verbose per-packet/per-frame instrumentation used while bringing this port
 * up: RTP emit counters, decoded video frame headers, SRTP session state and
 * the offer's codec lines. Invaluable for diagnosing "connects but no media"
 * problems (which is most of them), but far too chatty for normal operation —
 * off by default. Define to 1 here or via -DANEDYA_WEBRTC_DEBUG=1 to enable. */
#ifndef ANEDYA_WEBRTC_DEBUG
#define ANEDYA_WEBRTC_DEBUG 1
#endif

#define SCTP_MTU (1200)
#define CONFIG_MTU (1300)

#ifndef CONFIG_USE_LWIP
#define CONFIG_USE_LWIP 0
#endif

#ifndef CONFIG_MBEDTLS_DEBUG
#define CONFIG_MBEDTLS_DEBUG 0
#endif

#ifndef CONFIG_MBEDTLS_2_X
#define CONFIG_MBEDTLS_2_X 0
#endif

#if CONFIG_MBEDTLS_2_X
#define RSA_KEY_LENGTH 512
#else
#define RSA_KEY_LENGTH 1024
#endif

#ifndef CONFIG_DTLS_USE_ECDSA
#define CONFIG_DTLS_USE_ECDSA 0
#endif

#ifndef CONFIG_USE_USRSCTP
#define CONFIG_USE_USRSCTP 1
#endif

#ifndef CONFIG_SDP_BUFFER_SIZE
#define CONFIG_SDP_BUFFER_SIZE 8096
#endif

#ifndef CONFIG_MQTT_BUFFER_SIZE
#define CONFIG_MQTT_BUFFER_SIZE 4096
#endif

#ifndef CONFIG_HTTP_BUFFER_SIZE
#define CONFIG_HTTP_BUFFER_SIZE 4096
#endif

#ifndef CONFIG_TLS_READ_TIMEOUT
#define CONFIG_TLS_READ_TIMEOUT 3000
#endif

#ifndef CONFIG_KEEPALIVE_TIMEOUT
#define CONFIG_KEEPALIVE_TIMEOUT 10000
#endif

#ifndef CONFIG_AUDIO_DURATION
#define CONFIG_AUDIO_DURATION 20
#endif

#ifndef CONFIG_MAX_NALU_SIZE
#define CONFIG_MAX_NALU_SIZE (10 * 1024)  // 10KB
#endif

#define CONFIG_IPV6 0
// empty will use first active interface
#define CONFIG_IFACE_PREFIX ""

// #define LOG_LEVEL LEVEL_DEBUG
#ifndef LOG_REDIRECT
/* Was 0 (routes LOGI/LOGW/LOGE/LOGD through fprintf(stdout,...), which
 * reaches nothing on this bare-metal FreeRTOS target — every internal
 * libpeer log line, including STUN/TURN gathering failures, was silently
 * discarded). 1 routes through peer_log() in webrtc_log_redirect.c onto
 * Beken's real UART console instead. */
#define LOG_REDIRECT 1
#endif

// Disable MQTT and HTTP signaling
// #define DISABLE_PEER_SIGNALING 1

/* Device-side TURN relay via ChannelBind (RFC 5766).
 * When 0: device can allocate a relay address (already works) but cannot
 *   actually send/receive through the relay — the relay candidate is
 *   decorative and ICE always falls back to the direct path.
 * When 1: after the relay pair is nominated, the agent sends CreatePermission
 *   and ChannelBind to the TURN server, then routes all media through the
 *   bound channel.  Enable to test the TURN relay path end-to-end. */
#ifndef CONFIG_TURN_RELAY
#define CONFIG_TURN_RELAY 1
#endif

#endif  // CONFIG_H_
