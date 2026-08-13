> ## 🔱 This is the Anedya fork of libpeer
>
> Fork of **[sepfy/libpeer](https://github.com/sepfy/libpeer)**, ported to the
> **Beken BK7258**. It exists to support
> [anedya-camera-livestream-example-beken](https://github.com/anedyaio/anedya-camera-livestream-example-beken),
> which consumes it as a git submodule.
>
> **Looking for upstream libpeer? Go to [sepfy/libpeer](https://github.com/sepfy/libpeer).**
> This branch is not a general-purpose libpeer and is not maintained as one.
>
> ```
> main         untouched mirror of upstream
> anedya/main  the port
> ```
>
> [`main...anedya/main`](https://github.com/anedyaio/libpeer/compare/main...anedya/main)
> shows the full diff. Each commit explains one change.
>
> ### What the port changes
>
> | Area | Change |
> |---|---|
> | **DTLS-SRTP** | `dtls_srtp.c` replaced with an mbedTLS **3.x** implementation. Upstream targets 2.x and does not build against 3.x. Also fixes a dangling pointer on session reset, and a zero-backoff handshake retry that starved the network driver |
> | **TURN relay** | Device-side relay implemented: Allocate with 401/nonce and 438 stale-nonce handling, CreatePermission, ChannelBind, ChannelData framing, and the periodic **Allocate Refresh** without which a long session dies mid-stream |
> | **STUN** | Transaction IDs were three fixed constants, so servers replayed cached responses — an authenticated Allocate could be answered with the 401 cached from the unauthenticated one. Now randomised. Adds ERROR-CODE and LIFETIME parsing |
> | **ICE** | Candidates were appended after the SDP was built, landing on the last m-section; with BUNDLE the browser discarded every one of them. Now written to the BUNDLE tag section. Adds a wall-clock deadline |
> | **RTP** | Payload extraction ignored CSRC count and the extension bit, so the pointer was wrong on essentially every inbound packet from a browser. Adds NACK-driven retransmission and FU-A burst pacing |
> | **SDP** | SAVPF transport profile, `sendrecv` audio, and the H.264 payload type taken from the offer instead of a hardcoded 96 |
> | **Threading** | The outgoing media path is serialised — libSRTP is not thread-safe, and audio and video are produced by different tasks |
> | **SCTP** | Stubbed out. DataChannel is out of scope for the current example; `usrsctp` sources are retained so enabling it later is a build change, not a dependency change |
> | **third_party** | Vendored rather than submoduled, so a single-level clone is enough. `mbedtls`, `coreHTTP` and `coreMQTT` are dropped (the platform supplies mbedTLS; signalling uses the application's own MQTT). `miniz` added for SDP compression |
>
> Several of these are upstream bugs rather than platform adaptations — the RTP
> header-extension handling and the 32-bit epoch clock in particular affect any
> libpeer user. They are candidates for contributing back.

---

# libpeer - Portable WebRTC Library for IoT/Embedded Device

![build](https://github.com/sepfy/pear/actions/workflows/build.yml/badge.svg)

libpeer is a WebRTC implementation written in C, developed with BSD socket. The library aims to integrate IoT/Embedded device video/audio streaming with WebRTC, such as ESP32 and Raspberry Pi

### Features

- Video/Audio Codec
  - H264
  - G.711 PCM (A-law)
  - G.711 PCM (µ-law)
  - OPUS
- DataChannel
- STUN/TURN
- IPV4/IPV6
- Signaling
  - [WHIP](https://www.ietf.org/archive/id/draft-ietf-wish-whip-01.html)
  - MQTT

### Dependencies

* [mbedtls](https://github.com/Mbed-TLS/mbedtls)
* [libsrtp](https://github.com/cisco/libsrtp)
* [usrsctp](https://github.com/sctplab/usrsctp)
* [cJSON](https://github.com/DaveGamble/cJSON.git)
* [coreHTTP](https://github.com/FreeRTOS/coreHTTP)
* [coreMQTT](https://github.com/FreeRTOS/coreMQTT)

### Getting Started with Generic Example
- Copy URL from the test [website](https://sepfy.github.io/libpeer)
- Build and run the example
```bash
$ sudo apt -y install git cmake
$ git clone --recursive https://github.com/sepfy/libpeer
$ cd libpeer
$ cmake -S . -B build && cmake --build build
$ wget http://www.live555.com/liveMedia/public/264/test.264 # Download test video file
$ wget https://mauvecloud.net/sounds/alaw08m.wav # Download test audio file
$ ./examples/generic/sample -u <URL>
```
- Click Connect button on the website

### Examples for Platforms
- [ESP32](https://github.com/sepfy/libpeer/tree/main/examples/esp32): MJPEG over datachannel
- [PICO](https://github.com/sepfy/libpeer/tree/main/examples/pico): Ping pong with datachannel
- [Raspberry Pi](https://github.com/sepfy/libpeer/tree/main/examples/raspberrypi): Video and two-way audio stream
