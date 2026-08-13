set(incs
    include
    src
    third_party/cJSON
    third_party/libsrtp/include
    third_party/libsrtp/crypto/include
    third_party/miniz
)

set(srcs 
    # libpeer
    src/address.c
    src/agent.c
    src/base64.c
    src/anedya_dtls_srtp.c
    src/ice.c
    src/mdns.c
    src/peer_connection.c
    src/ports.c
    src/rtcp.c
    src/rtp.c
    src/sctp.c
    src/sdp.c
    src/socket.c
    src/stun.c
    src/utils.c
    src/webrtc_log_redirect.c

    # cJSON (already provided by Beken usually, but if needed we can compile it. Beken has cjson component)

    # miniz (raw inflate/deflate only) — offers/answers over Anedya Commands are
    # base64(deflate(SDP JSON)) to fit the command payload budget.
    third_party/miniz/miniz.c
    third_party/miniz/miniz_tinfl.c
    third_party/miniz/miniz_tdef.c

    # libsrtp
    third_party/libsrtp/srtp/srtp.c
    third_party/libsrtp/crypto/kernel/crypto_kernel.c
    third_party/libsrtp/crypto/kernel/alloc.c
    third_party/libsrtp/crypto/kernel/key.c
    third_party/libsrtp/crypto/kernel/err.c
    third_party/libsrtp/crypto/hash/hmac_mbedtls.c
    third_party/libsrtp/crypto/hash/hmac.c
    third_party/libsrtp/crypto/hash/auth.c
    third_party/libsrtp/crypto/hash/null_auth.c
    # Known-answer test vectors. The srtp_auth_type_t / srtp_cipher_type_t
    # descriptors in hmac_mbedtls.c, aes_icm_mbedtls.c and aes_gcm_mbedtls.c
    # reference these unconditionally, and srtp_init() -> crypto_kernel_init()
    # walks those descriptors — so they are required as soon as srtp_init() is
    # actually called, not optional test-only code.
    third_party/libsrtp/crypto/hash/auth_test_cases.c
    third_party/libsrtp/crypto/cipher/cipher_test_cases.c
    third_party/libsrtp/crypto/replay/rdbx.c
    third_party/libsrtp/crypto/replay/rdb.c
    third_party/libsrtp/crypto/cipher/cipher.c
    # aes_gcm_mbedtls.c intentionally omitted — its cipher types are declared
    # only under #ifdef GCM (cipher_types.h), which is disabled because this
    # implementation fails libsrtp's known-answer self-test and that aborted
    # srtp_init() entirely. See crypto/include/srtp_config.h for the details.
    third_party/libsrtp/crypto/cipher/aes_icm_mbedtls.c
    third_party/libsrtp/crypto/cipher/null_cipher.c
    third_party/libsrtp/crypto/math/datatypes.c
)

set(priv_req psa_mbedtls json lwip_intf_v2_1 os)

# Beken requires a component registration
armino_component_register(
    SRCS "${srcs}" 
    INCLUDE_DIRS "${incs}" 
    PRIV_REQUIRES "${priv_req}"
)

# Definitions required by libpeer and libsrtp
target_compile_definitions(${COMPONENT_TARGET} PRIVATE
    -DCONFIG_USE_LWIP=1
    -DCONFIG_AUDIO_BUFFER_SIZE=8096
    -DCONFIG_DATA_BUFFER_SIZE=102400
    -D__BYTE_ORDER=__LITTLE_ENDIAN
    -DHAVE_STDLIB_H
    -DHAVE_STRING_H
    -DHAVE_STDINT_H
    -DHAVE_INTTYPES_H
    # -DGCM deliberately NOT defined. It gates registration of the AES-GCM
    # cipher suites in crypto_kernel_init(), and this port's
    # aes_gcm_mbedtls.c fails its known-answer self-test
    # ("libsrtp cipher self-test FAILED: id=6 status=2", id 6 =
    # SRTP_AES_GCM_128, status 2 = bad_param). srtp_init() aborts if ANY
    # registered algorithm fails self-test, so a broken GCM took down SRTP
    # entirely — leaving srtp_in/srtp_out NULL and the RTP path unencrypted.
    # WebRTC here negotiates AES128_CM_HMAC_SHA1_80 (srtp_profile=1, cipher
    # id 1), so GCM is not needed; skipping it avoids the bad self-test
    # rather than shipping a crypto implementation known to be wrong.
    -DMBEDTLS
    -DSRTP_SUPPORT_MBEDTLS
    # libsrtp's own upstream CMakeLists.txt sets this (add_definitions(-DHAVE_CONFIG_H));
    # every libsrtp .c file gates its own "#include config.h" behind
    # "#ifdef HAVE_CONFIG_H" at the very top, so without this flag they never
    # pick up crypto/include/srtp_config.h's HAVE_NETINET_IN_H/etc defines,
    # which is what be32_to_cpu/be64_to_cpu in datatypes.h depend on.
    -DHAVE_CONFIG_H
)
