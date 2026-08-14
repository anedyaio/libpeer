#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "agent.h"
#include "config.h"
#include "dtls_srtp.h"
#include "peer_connection.h"
#include "ports.h"
#include "rtcp.h"
#include "rtp.h"
#include "sctp.h"
#include "sdp.h"

#include <os/os.h>
#include <os/mem.h>

/* ── NACK retransmission (RFC 4585 Generic NACK) ──────────────────────────
 *
 * The answer has always advertised "a=rtcp-fb:<pt> nack" (see sdp.c), so the
 * browser has been sending NACKs the whole time — peer_connection_incoming_rtcp
 * simply dropped RTCP_RTPFB in its default: case. Every lost fragment therefore
 * cost its entire H.264 frame and could only be recovered by a PLI, which the
 * browser rate-limits: one dropped packet turned into a 1-2 second freeze.
 *
 * Sent video packets are kept in a ring so they can be resent on request.
 * Indexed by sequence number, so lookup is O(1) and no search is needed; the
 * stored seq is re-checked on read because a slot may have been overwritten by
 * a newer packet before the NACK arrived.
 *
 * The ring holds the packet as it went on the wire — AFTER srtp_protect(). A
 * retransmission must be byte-identical to the original, and re-encrypting is
 * not an option: srtp_protect() advances per-stream cipher state, so running it
 * twice over one packet corrupts the stream for everything that follows.
 *
 * Sizing: at the ~400 pkt/s this device sustains, 128 slots is ~320 ms of
 * history, which covers a TURN-relayed round trip plus the browser's NACK
 * delay. A 720p IDR is ~58 packets, so a whole keyframe fits with room spare.
 * Video only — audio is PCMA at 160 B/packet where a loss costs 20 ms and
 * cannot cascade, so buffering it would spend memory to fix nothing.
 */
#define RTX_RING_SLOTS 128
/* CONFIG_MTU plus room for the SRTP auth tag (10 B for AES128_CM_HMAC_SHA1_80).
 * Observed on the wire as 1310-byte packets for a 1300-byte CONFIG_MTU. */
#define RTX_SLOT_BYTES (CONFIG_MTU + 16)

typedef struct RtxSlot {
  uint16_t seq;   /* sequence number of the packet held here */
  uint16_t size;  /* 0 = empty */
  uint8_t data[RTX_SLOT_BYTES];
} RtxSlot;

#define STATE_CHANGED(pc, curr_state)                                 \
  if (pc->oniceconnectionstatechange && pc->state != curr_state) {    \
    pc->oniceconnectionstatechange(curr_state, pc->config.user_data); \
    pc->state = curr_state;                                           \
  }

struct PeerConnection {
  PeerConfiguration config;
  PeerConnectionState state;
  Agent agent;
  DtlsSrtp dtls_srtp;
  Sctp sctp;

  char sdp[CONFIG_SDP_BUFFER_SIZE];

  void (*onicecandidate)(char* sdp, void* user_data);
  void (*oniceconnectionstatechange)(PeerConnectionState state, void* user_data);
  void (*on_connected)(void* userdata);
  void (*on_receiver_packet_loss)(float fraction_loss, uint32_t total_loss, void* user_data);

  uint8_t temp_buf[CONFIG_MTU];
  uint8_t agent_buf[CONFIG_MTU];
  int agent_ret;
  int b_local_description_created;

  RtpEncoder artp_encoder;
  RtpEncoder vrtp_encoder;
  RtpDecoder vrtp_decoder;
  RtpDecoder artp_decoder;

  uint32_t remote_assrc;
  uint32_t remote_vssrc;

  /* mid values the offer actually used for its video/audio m= sections.
   * JSEP requires the answer's Nth m= section to echo back the offer's Nth
   * section's mid exactly — hardcoding "video"/"audio" regardless of what
   * the offer sent breaks that and Chrome rejects the whole answer with
   * "The order of m-lines in answer doesn't match order in offer." even
   * when the video-then-audio section order itself is correct. Defaults
   * match the old hardcoded behavior in case a line is ever missing. */
  char remote_video_mid[32];
  char remote_audio_mid[32];

  /* H.264 is a DYNAMIC payload type: the answer must reuse a payload
   * number the offer actually proposed (RFC 3264), otherwise the browser
   * has no decoder bound to it and silently drops every RTP packet. The
   * hardcoded PT_H264 (96) is not in Chrome's offer (it proposes 102/104/
   * 108/...), which is why video never rendered. Learned from the offer in
   * peer_connection_set_remote_description(); defaults preserve the old
   * behavior if the offer carries no usable H.264 line.
   * (PCMA needs none of this — 8 is a static PT from RFC 3551.) */
  int video_pt;
  char video_profile_level_id[16];

  /* Scratch used while parsing the offer's rtpmap/fmtp pairs. */
  int h264_pts[8];
  int h264_pts_count;

  /* Serialises the outgoing media path (srtp_protect + agent_send).
   *
   * Audio and video are produced by DIFFERENT tasks in this port — video from
   * trs_app_task via webrtc_video_frame_cb(), audio from the voice service's
   * voc_rd task via the voice-read callback — and both funnel into
   * peer_connection_outgoing_rtp_packet(). That calls srtp_protect() on the
   * single shared dtls_srtp.srtp_out, and libSRTP is explicitly NOT
   * thread-safe: concurrent calls corrupt per-stream sequence/ROC and cipher
   * state, so the receiver's auth check fails and it silently discards the
   * packet. The loss is indistinguishable from network loss — and worse, SRTP
   * corruption is NOT recoverable by the NACK path added since: a retransmitted
   * copy would be corrupted the same way. This lock is what prevents the
   * corruption; NACK only covers packets lost intact.
   *
   * This is why video streamed cleanly at 720p until audio was enabled and
   * fell apart immediately afterwards: enabling audio introduced the second
   * concurrent sender. agent_send() needs the same protection — the TURN
   * relay path writes through a single static ChannelData frame buffer. */
  beken_mutex_t send_mutex;

  /* Retransmit ring for outgoing video — see RTX_RING_SLOTS. PSRAM-allocated
   * (~169 KB) because the internal SRAM heap has nothing like that spare. NULL
   * if the allocation failed, in which case retransmission is simply disabled
   * and the connection behaves as it did before: a lost packet costs a frame.
   * Guarded by send_mutex, which the writer already holds and the NACK handler
   * takes to resend. */
  RtxSlot* rtx_ring;

  /* Diagnostics for the NACK path. Read under ANEDYA_WEBRTC_DEBUG. */
  uint32_t rtx_nacks_received;   /* RTCP Generic NACK packets parsed */
  uint32_t rtx_packets_asked;    /* individual sequence numbers requested */
  uint32_t rtx_packets_sent;     /* found in the ring and resent */
  uint32_t rtx_packets_missed;   /* aged out of the ring before the NACK arrived */
};

/* Store a just-sent packet for possible retransmission. Called with
 * send_mutex held, from peer_connection_outgoing_rtp_packet(). `data` is the
 * post-srtp_protect() wire bytes; SRTP leaves the RTP header in the clear, so
 * SSRC and sequence number are readable here. */
static void peer_connection_rtx_store(PeerConnection* pc, const uint8_t* data, size_t size) {
  if (!pc->rtx_ring || size < sizeof(RtpHeader) || size > RTX_SLOT_BYTES) {
    return;
  }

  const RtpHeader* header = (const RtpHeader*)data;

  /* Video only. SSRC_H264 is what rtp_encoder_init() stamps on this stream. */
  if (ntohl(header->ssrc) != SSRC_H264) {
    return;
  }

  uint16_t seq = ntohs(header->seq_number);
  RtxSlot* slot = &pc->rtx_ring[seq % RTX_RING_SLOTS];

  slot->seq = seq;
  slot->size = (uint16_t)size;
  memcpy(slot->data, data, size);
}

/* Resend one sequence number if it is still in the ring. Takes send_mutex —
 * the caller (the RTCP path in peer_connection_loop) does not hold it, and
 * agent_send/the TURN ChannelData buffer require it. */
static void peer_connection_rtx_resend(PeerConnection* pc, uint16_t seq) {
  if (!pc->rtx_ring) {
    return;
  }

  pc->rtx_packets_asked++;

  rtos_lock_mutex(&pc->send_mutex);

  RtxSlot* slot = &pc->rtx_ring[seq % RTX_RING_SLOTS];

  /* The slot may hold a newer packet that wrapped onto the same index, so the
   * stored seq must match — otherwise this would resend the wrong bytes under
   * the requested sequence number, which is worse than not answering at all. */
  if (slot->size > 0 && slot->seq == seq) {
    agent_send(&pc->agent, slot->data, slot->size);
    pc->rtx_packets_sent++;
  } else {
    pc->rtx_packets_missed++;
  }

  rtos_unlock_mutex(&pc->send_mutex);
}

static void peer_connection_outgoing_rtp_packet(uint8_t* data, size_t size, void* user_data) {
  PeerConnection* pc = (PeerConnection*)user_data;

#if ANEDYA_WEBRTC_DEBUG
  /* Proves whether the H264 packetizer emits anything at all.
   * rtp_encoder_encode_h264() returns 0 even when its NAL scan finds no
   * Annex-B start codes and sends nothing, so this is the only way to tell
   * "streaming" apart from "silently producing zero packets". */
  static uint32_t s_rtp_tx_count = 0;
  if ((s_rtp_tx_count++ % 500) == 0) {
    LOGI("RTP packets emitted: %u (this one %u bytes)", (unsigned)s_rtp_tx_count, (unsigned)size);
  }
#endif

  /* Held across BOTH the encrypt and the send: srtp_protect() mutates shared
   * per-stream SRTP state, and releasing between the two would also let the
   * audio and video tasks interleave their datagrams mid-frame. See the
   * send_mutex comment on struct PeerConnection. */
  rtos_lock_mutex(&pc->send_mutex);
  dtls_srtp_encrypt_rtp_packet(&pc->dtls_srtp, data, (int*)&size);
  agent_send(&pc->agent, data, size);
  /* After encryption and inside the lock: the ring must hold exactly what went
   * on the wire, and a NACK for this packet can arrive as soon as it is sent. */
  peer_connection_rtx_store(pc, data, size);
  rtos_unlock_mutex(&pc->send_mutex);
}

static int peer_connection_dtls_srtp_recv(void* ctx, unsigned char* buf, size_t len) {
  int recv_max = 0;
  int ret = -1;
  DtlsSrtp* dtls_srtp = (DtlsSrtp*)ctx;
  PeerConnection* pc = (PeerConnection*)dtls_srtp->user_data;

  if (pc->agent_ret > 0 && pc->agent_ret <= len) {
    memcpy(buf, pc->agent_buf, pc->agent_ret);
    return pc->agent_ret;
  }

  while (recv_max < CONFIG_TLS_READ_TIMEOUT && pc->state == PEER_CONNECTION_CONNECTED) {
    ret = agent_recv(&pc->agent, buf, len);

    if (ret > 0) {
      return ret;
    }

    recv_max++;
  }

  /* Nothing arrived within the poll window. This MUST report "no data yet"
   * rather than the raw agent_recv() result.
   *
   * agent_recv() returns 0 when select() times out, and a BIO callback
   * returning 0 tells mbedTLS the connection was closed by the peer: the
   * handshake then fails outright with MBEDTLS_ERR_SSL_CONN_EOF (-0x7280)
   * instead of retransmitting. A DTLS ClientHello that simply takes longer
   * than the poll window to be answered — a browser still finishing its own
   * ICE, or any path slower than a LAN — killed the connection permanently,
   * and every subsequent retry died the same way at the same interval.
   *
   * WANT_READ is what the caller is written for: dtls_srtp_do_handshake()
   * loops on it with a short yield, and mbedTLS's own retransmission timer
   * decides when to resend and when to give up. */
  return MBEDTLS_ERR_SSL_WANT_READ;
}

static int peer_connection_dtls_srtp_send(void* ctx, const uint8_t* buf, size_t len) {
  DtlsSrtp* dtls_srtp = (DtlsSrtp*)ctx;
  PeerConnection* pc = (PeerConnection*)dtls_srtp->user_data;

  // LOGD("send %.4x %.4x, %ld", *(uint16_t*)buf, *(uint16_t*)(buf + 2), len);
  return agent_send(&pc->agent, buf, len);
}

static void peer_connection_incoming_rtcp(PeerConnection* pc, uint8_t* buf, size_t len) {
  RtcpHeader* rtcp_header;
  size_t pos = 0;

  while (pos < len) {
    rtcp_header = (RtcpHeader*)(buf + pos);

    switch (rtcp_header->type) {
      case RTCP_RR:
        LOGD("RTCP_PR");
        if (rtcp_header->rc > 0) {
// TODO: REMB, GCC ...etc
#if 0
          RtcpRr rtcp_rr = rtcp_parse_rr(buf);
          uint32_t fraction = ntohl(rtcp_rr.report_block[0].flcnpl) >> 24;
          uint32_t total = ntohl(rtcp_rr.report_block[0].flcnpl) & 0x00FFFFFF;
          if(pc->on_receiver_packet_loss && fraction > 0) {

            pc->on_receiver_packet_loss((float)fraction/256.0, total, pc->config.user_data);
          }
#endif
        }
        break;
      case RTCP_PSFB: {
        int fmt = rtcp_header->rc;
        LOGD("RTCP_PSFB %d", fmt);
        // PLI and FIR
        if ((fmt == 1 || fmt == 4) && pc->config.on_request_keyframe) {
          pc->config.on_request_keyframe(pc->config.user_data);
        }
        break;
      }
      case RTCP_RTPFB: {
        /* Generic NACK is RTPFB with fmt (the rc field) == 1 — RFC 4585 §6.2.1.
         * Layout after the 12-byte header+SSRC+media block is a list of 4-byte
         * FCI entries:
         *
         *   0               1               2               3
         *  +-------+-------+-------+-------+-------+-------+-------+-------+
         *  |            PID (16)           |            BLP (16)           |
         *  +-------------------------------+-------------------------------+
         *
         * PID is a lost sequence number; BLP is a bitmask where bit i set means
         * PID+1+i was also lost. So one entry can request up to 17 packets. */
        int fmt = rtcp_header->rc;
        if (fmt != 1) {
          break;
        }

        size_t pkt_bytes = (size_t)(4 * ntohs(rtcp_header->length) + 4);
        /* Guard against a truncated or malformed report walking off the end of
         * the receive buffer — this is attacker-influenced input. */
        if (pkt_bytes < sizeof(RtcpFb) || pos + pkt_bytes > len) {
          break;
        }

        RtcpFb* fb = (RtcpFb*)rtcp_header;
        size_t fci_bytes = pkt_bytes - 12; /* header(4) + ssrc(4) + media(4) */
        size_t fci_count = fci_bytes / 4;

        pc->rtx_nacks_received++;

        for (size_t i = 0; i < fci_count; i++) {
          const uint8_t* fci = (const uint8_t*)fb->fci + (i * 4);
          uint16_t pid = (uint16_t)((fci[0] << 8) | fci[1]);
          uint16_t blp = (uint16_t)((fci[2] << 8) | fci[3]);

          peer_connection_rtx_resend(pc, pid);

          for (int bit = 0; bit < 16; bit++) {
            if (blp & (1u << bit)) {
              /* Sequence numbers wrap at 16 bits; the addition is meant to. */
              peer_connection_rtx_resend(pc, (uint16_t)(pid + 1 + bit));
            }
          }
        }

#if ANEDYA_WEBRTC_DEBUG
        if ((pc->rtx_nacks_received % 50) == 1) {
          LOGI("NACK: %u reports, %u asked, %u resent, %u aged out",
               (unsigned)pc->rtx_nacks_received, (unsigned)pc->rtx_packets_asked,
               (unsigned)pc->rtx_packets_sent, (unsigned)pc->rtx_packets_missed);
        }
#endif
        break;
      }
      default:
        break;
    }

    pos += 4 * ntohs(rtcp_header->length) + 4;
  }
}

const char* peer_connection_state_to_string(PeerConnectionState state) {
  switch (state) {
    case PEER_CONNECTION_NEW:
      return "new";
    case PEER_CONNECTION_CHECKING:
      return "checking";
    case PEER_CONNECTION_CONNECTED:
      return "connected";
    case PEER_CONNECTION_COMPLETED:
      return "completed";
    case PEER_CONNECTION_FAILED:
      return "failed";
    case PEER_CONNECTION_CLOSED:
      return "closed";
    case PEER_CONNECTION_DISCONNECTED:
      return "disconnected";
    default:
      return "unknown";
  }
}

PeerConnectionState peer_connection_get_state(PeerConnection* pc) {
  return pc->state;
}

void* peer_connection_get_sctp(PeerConnection* pc) {
  return &pc->sctp;
}

PeerConnection* peer_connection_create(PeerConfiguration* config) {
  PeerConnection* pc = calloc(1, sizeof(PeerConnection));
  if (!pc) {
    return NULL;
  }

  memcpy(&pc->config, config, sizeof(PeerConfiguration));

  /* Created before anything can produce media (peer_connection_send_audio /
   * _send_video both reject until PEER_CONNECTION_COMPLETED), so the encoders
   * wired up below can never reach the send path with an uninitialised
   * mutex. */
  if (rtos_init_mutex(&pc->send_mutex) != BK_OK) {
    LOGE("Failed to create send mutex");
    free(pc);
    return NULL;
  }

  /* Retransmit ring. PSRAM because ~169 KB will not come out of the internal
   * SRAM heap. A failure here is NOT fatal: without the ring the NACK handler
   * becomes a no-op and behaviour reverts to "a lost packet costs a frame",
   * which is exactly how this port ran before NACK existed. Losing video
   * entirely because a diagnostic buffer would not fit is the worse trade. */
  pc->rtx_ring = psram_zalloc(sizeof(RtxSlot) * RTX_RING_SLOTS);
  if (!pc->rtx_ring) {
    LOGW("NACK retransmit ring (%u bytes) failed to allocate — retransmission disabled",
         (unsigned)(sizeof(RtxSlot) * RTX_RING_SLOTS));
  } else {
    LOGI("NACK retransmit ring: %u slots, %u bytes",
         (unsigned)RTX_RING_SLOTS, (unsigned)(sizeof(RtxSlot) * RTX_RING_SLOTS));
  }

  /* Fallback defaults, overwritten by whatever mid the remote offer's
   * m=video/m=audio sections actually use (see
   * peer_connection_set_remote_description). */
  strncpy(pc->remote_video_mid, "video", sizeof(pc->remote_video_mid) - 1);
  strncpy(pc->remote_audio_mid, "audio", sizeof(pc->remote_audio_mid) - 1);

  /* -1 = "not negotiated yet"; falls back to PT_H264 when building an SDP
   * if the offer never yielded a usable H.264 payload type. */
  pc->video_pt = -1;
  pc->h264_pts_count = 0;
  strncpy(pc->video_profile_level_id, "42e01f", sizeof(pc->video_profile_level_id) - 1);

  agent_create(&pc->agent);

  memset(&pc->sctp, 0, sizeof(pc->sctp));

  if (pc->config.audio_codec) {
    rtp_encoder_init(&pc->artp_encoder, pc->config.audio_codec,
                     peer_connection_outgoing_rtp_packet, (void*)pc);

    rtp_decoder_init(&pc->artp_decoder, pc->config.audio_codec,
                     pc->config.onaudiotrack, pc->config.user_data);
  }

  if (pc->config.video_codec) {
    rtp_encoder_init(&pc->vrtp_encoder, pc->config.video_codec,
                     peer_connection_outgoing_rtp_packet, (void*)pc);

    rtp_decoder_init(&pc->vrtp_decoder, pc->config.video_codec,
                     pc->config.onvideotrack, pc->config.user_data);
  }

  return pc;
}

void peer_connection_destroy(PeerConnection* pc) {
  if (pc) {
    sctp_destroy_association(&pc->sctp);
    dtls_srtp_deinit(&pc->dtls_srtp);
    agent_destroy(&pc->agent);
    /* After the media tasks are stopped by the caller — anedya_cam_webrtc's
     * stop_media() unregisters the video frame callback and turns audio off
     * before destroying the PeerConnection. */
    rtos_deinit_mutex(&pc->send_mutex);
    /* Freed after the mutex that guarded it, and after the senders are gone —
     * 169 KB of PSRAM leaked per session would not survive many reconnects.
     * psram_free is os_free (see os/mem.h) and tolerates NULL. */
    if (pc->rtx_ring) {
      psram_free(pc->rtx_ring);
      pc->rtx_ring = NULL;
    }
    free(pc);
    pc = NULL;
  }
}

void peer_connection_close(PeerConnection* pc) {
  pc->state = PEER_CONNECTION_CLOSED;
}

int peer_connection_send_audio(PeerConnection* pc, const uint8_t* buf, size_t len) {
  if (pc->state != PEER_CONNECTION_COMPLETED) {
    // LOGE("dtls_srtp not connected");
    return -1;
  }
  return rtp_encoder_encode(&pc->artp_encoder, buf, len);
}

int peer_connection_send_video(PeerConnection* pc, const uint8_t* buf, size_t len) {
  if (pc->state != PEER_CONNECTION_COMPLETED) {
    // LOGE("dtls_srtp not connected");
    return -1;
  }
  return rtp_encoder_encode(&pc->vrtp_encoder, buf, len);
}

int peer_connection_datachannel_send(PeerConnection* pc, char* message, size_t len) {
  return peer_connection_datachannel_send_sid(pc, message, len, 0);
}

int peer_connection_datachannel_send_sid(PeerConnection* pc, char* message, size_t len, uint16_t sid) {
  if (!sctp_is_connected(&pc->sctp)) {
    LOGE("sctp not connected");
    return -1;
  }
  if (pc->config.datachannel == DATA_CHANNEL_STRING)
    return sctp_outgoing_data(&pc->sctp, message, len, PPID_STRING, sid);
  else
    return sctp_outgoing_data(&pc->sctp, message, len, PPID_BINARY, sid);
}

int peer_connection_create_datachannel(PeerConnection* pc, DecpChannelType channel_type, uint16_t priority, uint32_t reliability_parameter, char* label, char* protocol) {
  return peer_connection_create_datachannel_sid(pc, channel_type, priority, reliability_parameter, label, protocol, 0);
}

int peer_connection_create_datachannel_sid(PeerConnection* pc, DecpChannelType channel_type, uint16_t priority, uint32_t reliability_parameter, char* label, char* protocol, uint16_t sid) {
  int rtrn = -1;

  if (!sctp_is_connected(&pc->sctp)) {
    LOGE("sctp not connected");
    return rtrn;
  }

  //  0                   1                   2                   3
  //  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |  Message Type |  Channel Type |            Priority           |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |                    Reliability Parameter                      |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |         Label Length          |       Protocol Length         |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |                                                               |
  // |                             Label                             |
  // |                                                               |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |                                                               |
  // |                            Protocol                           |
  // |                                                               |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  int msg_size = 12 + strlen(label) + strlen(protocol);
  uint16_t priority_big_endian = htons(priority);
  uint32_t reliability_big_endian = ntohl(reliability_parameter);
  uint16_t label_length = htons(strlen(label));
  uint16_t protocol_length = htons(strlen(protocol));
  char* msg = calloc(1, msg_size);
  if (!msg) {
    return rtrn;
  }

  msg[0] = DATA_CHANNEL_OPEN;
  memcpy(msg + 2, &priority_big_endian, sizeof(uint16_t));
  memcpy(msg + 4, &reliability_big_endian, sizeof(uint32_t));
  memcpy(msg + 8, &label_length, sizeof(uint16_t));
  memcpy(msg + 10, &protocol_length, sizeof(uint16_t));
  memcpy(msg + 12, label, strlen(label));
  memcpy(msg + 12 + strlen(label), protocol, strlen(protocol));

  rtrn = sctp_outgoing_data(&pc->sctp, msg, msg_size, PPID_CONTROL, sid);
  free(msg);
  return rtrn;
}

static char* peer_connection_dtls_role_setup_value(DtlsSrtpRole d) {
  return d == DTLS_SRTP_ROLE_SERVER ? "a=setup:passive" : "a=setup:active";
}

int peer_connection_loop(PeerConnection* pc) {
  uint32_t ssrc = 0;
  memset(pc->agent_buf, 0, sizeof(pc->agent_buf));
  pc->agent_ret = -1;

  switch (pc->state) {
    case PEER_CONNECTION_NEW:
      break;

    case PEER_CONNECTION_CHECKING:
      if (agent_select_candidate_pair(&pc->agent) < 0) {
        STATE_CHANGED(pc, PEER_CONNECTION_FAILED);
      } else if (agent_connectivity_check(&pc->agent) == 0) {
        /* Which pair actually won was previously unlogged — the only way to
         * know whether media ended up single-hop (device host/srflx paired
         * against the browser's relay) or double-hop (both ends relaying,
         * which roughly doubles TURN server load per RTP packet: one relay
         * leg for each side) was to infer it from data-usage numbers after
         * the fact. Log it plainly instead. */
        IceCandidatePair* sel = pc->agent.selected_pair;
        LOGI("ICE selected pair: local type=%d -> remote type=%d (0=host 1=srflx 2=prflx 3=relay)",
             (int)sel->local->type, (int)sel->remote->type);
        STATE_CHANGED(pc, PEER_CONNECTION_CONNECTED);
      }
      break;

    case PEER_CONNECTION_CONNECTED:

      if (dtls_srtp_handshake(&pc->dtls_srtp, NULL) == 0) {
        LOGD("DTLS-SRTP handshake done");

        if (pc->config.datachannel) {
          LOGI("SCTP create socket");
          sctp_create_association(&pc->sctp, &pc->dtls_srtp);
          pc->sctp.userdata = pc->config.user_data;
        }

        /* binding_request_time is otherwise only touched in
         * agent_process_stun_request() — i.e. it stays 0 (calloc) until the
         * peer's first post-connect consent-freshness STUN ping arrives,
         * which can be many seconds away. The COMPLETED case below closes
         * the connection if (epoch_now - binding_request_time) exceeds
         * CONFIG_KEEPALIVE_TIMEOUT (10s); against a 0 baseline that's
         * always true, so the very first loop iteration after COMPLETED
         * closed the connection instantly in testing. Seed it fresh here so
         * the timeout is measured from actual connect time. */
        pc->agent.binding_request_time = ports_get_epoch_time();

        STATE_CHANGED(pc, PEER_CONNECTION_COMPLETED);
      } else {
        /* peer_loop_task calls peer_connection_loop() in a tight while()
         * with no delay of its own — a failed handshake attempt here (state
         * stays CONNECTED) was immediately retried from scratch on the very
         * next iteration, with zero backoff. In testing this produced
         * dozens of sendto() "Not enough space" failures within the same
         * millisecond and eventually crashed the device outright, the same
         * self-inflicted starvation as the WANT_READ/WANT_WRITE busy-loop
         * fixed earlier in dtls_srtp_do_handshake(), just one level up. */
        rtos_delay_milliseconds(20);
      }
      break;
    case PEER_CONNECTION_COMPLETED:
      if ((pc->agent_ret = agent_recv(&pc->agent, pc->agent_buf, sizeof(pc->agent_buf))) > 0) {
        LOGD("agent_recv %d", pc->agent_ret);

        if (rtcp_probe(pc->agent_buf, pc->agent_ret)) {
          LOGD("Got RTCP packet");
          dtls_srtp_decrypt_rtcp_packet(&pc->dtls_srtp, pc->agent_buf, &pc->agent_ret);
          peer_connection_incoming_rtcp(pc, pc->agent_buf, pc->agent_ret);

        } else if (dtls_srtp_probe(pc->agent_buf)) {
          int ret = dtls_srtp_read(&pc->dtls_srtp, pc->temp_buf, sizeof(pc->temp_buf));
          LOGD("Got DTLS data %d", ret);

          if (ret > 0) {
            sctp_incoming_data(&pc->sctp, (char*)pc->temp_buf, ret);
          }

        } else if (rtp_packet_validate(pc->agent_buf, pc->agent_ret)) {
          LOGD("Got RTP packet");

          dtls_srtp_decrypt_rtp_packet(&pc->dtls_srtp, pc->agent_buf, &pc->agent_ret);

          ssrc = rtp_get_ssrc(pc->agent_buf);
          if (ssrc == pc->remote_assrc) {
            rtp_decoder_decode(&pc->artp_decoder, pc->agent_buf, pc->agent_ret);
          } else if (ssrc == pc->remote_vssrc) {
            rtp_decoder_decode(&pc->vrtp_decoder, pc->agent_buf, pc->agent_ret);
          } else {
            /* No SSRC match. Rather than drop (which was silent, and looked
             * exactly like the peer sending nothing), fall back to the RTP
             * payload type and latch the SSRC so later packets take the fast
             * path above.
             *
             * The expected SSRCs come from a=ssrc: lines in the offer, and a
             * peer is under no obligation to send them — the browser page here
             * was stripping them to fit a signalling size budget, which left
             * remote_assrc at 0 and silently killed browser->device audio.
             * Payload type is negotiated in the SDP either way, so it is the
             * more dependable discriminator of the two. */
            RtpHeader* rtp_header = (RtpHeader*)pc->agent_buf;

            if (pc->config.audio_codec && rtp_header->type == pc->artp_decoder.type) {
              LOGI("Learned remote audio SSRC %" PRIu32 " from payload type %d",
                   ssrc, (int)rtp_header->type);
              pc->remote_assrc = ssrc;
              rtp_decoder_decode(&pc->artp_decoder, pc->agent_buf, pc->agent_ret);

            } else if (pc->config.video_codec && rtp_header->type == pc->vrtp_decoder.type) {
              LOGI("Learned remote video SSRC %" PRIu32 " from payload type %d",
                   ssrc, (int)rtp_header->type);
              pc->remote_vssrc = ssrc;
              rtp_decoder_decode(&pc->vrtp_decoder, pc->agent_buf, pc->agent_ret);

            } else {
              static uint32_t s_unmatched = 0;
              if ((s_unmatched++ % 200) == 0) {
                LOGW("RTP dropped: SSRC %" PRIu32 " pt %d matches neither audio "
                     "(ssrc=%" PRIu32 " pt=%d) nor video (ssrc=%" PRIu32 " pt=%d), count %" PRIu32,
                     ssrc, (int)rtp_header->type, pc->remote_assrc, (int)pc->artp_decoder.type,
                     pc->remote_vssrc, (int)pc->vrtp_decoder.type, s_unmatched);
              }
            }
          }

        } else {
          LOGW("Unknown data");
        }
      }

      if (CONFIG_KEEPALIVE_TIMEOUT > 0 && (ports_get_epoch_time() - pc->agent.binding_request_time) > CONFIG_KEEPALIVE_TIMEOUT) {
        LOGI("binding request timeout");
        STATE_CHANGED(pc, PEER_CONNECTION_CLOSED);
      }

      break;
    case PEER_CONNECTION_FAILED:
      break;
    case PEER_CONNECTION_DISCONNECTED:
      break;
    case PEER_CONNECTION_CLOSED:
      break;
    default:
      break;
  }

  return 0;
}

/* Finds the end of the current line, accepting either "\r\n" or a bare "\n"
 * terminator — see the matching helper/comment in agent.c
 * (agent_find_line_end): some SDP producers strip \r to save bytes, and a
 * strict strstr(start, "\r\n") would then never match, silently skipping
 * every a=fingerprint/a=setup/a=ssrc line in the whole description. */
static char* pc_find_line_end(char* start, char** next_line) {
  char* nl = strchr(start, '\n');
  if (!nl) {
    return NULL;
  }
  *next_line = nl + 1;
  return (nl > start && *(nl - 1) == '\r') ? nl - 1 : nl;
}

void peer_connection_set_remote_description(PeerConnection* pc, const char* sdp, SdpType type) {
  char* start = (char*)sdp;
  char* line = NULL;
  char* next_line = NULL;
  char buf[256];
  char* val_start = NULL;
  uint32_t* ssrc = NULL;
  char* mid_dest = NULL;
  DtlsSrtpRole role = DTLS_SRTP_ROLE_SERVER;
  int is_update = 0;
  Agent* agent = &pc->agent;
  (void)role;

  while ((line = pc_find_line_end(start, &next_line))) {
    /* line - start is unbounded against sizeof(buf) — a line over 255 bytes
     * (e.g. a long a=candidate or a codec-heavy m=line) overflows buf and
     * trips the stack canary (__stack_chk_fail). Every check below only
     * needs a bounded prefix/substring match, so truncate safely instead of
     * requiring the whole line to fit. */
    size_t line_len = (size_t)(line - start);
    if (line_len >= sizeof(buf)) {
      line_len = sizeof(buf) - 1;
    }
    strncpy(buf, start, line_len);
    buf[line_len] = '\0';

    if (strstr(buf, "a=setup:passive")) {
      role = DTLS_SRTP_ROLE_CLIENT;
    }

    if (strstr(buf, "a=fingerprint")) {
      strncpy(pc->dtls_srtp.remote_fingerprint, buf + 22, DTLS_SRTP_FINGERPRINT_LENGTH);
    }

    if (strstr(buf, "a=ice-ufrag") &&
        strlen(agent->remote_ufrag) != 0 &&
        (strncmp(buf + strlen("a=ice-ufrag:"), agent->remote_ufrag, strlen(agent->remote_ufrag)) == 0)) {
      is_update = 1;
    }

    /* Note which payload numbers the offer maps to H.264 ("a=rtpmap:<pt>
     * H264/90000"), so the fmtp pass below can pick among them. */
    if (strncmp(buf, "a=rtpmap:", strlen("a=rtpmap:")) == 0 && strstr(buf, "H264/90000")) {
      if (pc->h264_pts_count < (int)(sizeof(pc->h264_pts) / sizeof(pc->h264_pts[0]))) {
        pc->h264_pts[pc->h264_pts_count++] = atoi(buf + strlen("a=rtpmap:"));
      }
    }

    /* Choose the H.264 payload type to answer with. rtp_encoder_encode_h264_fu_a()
     * splits NAL units into FU-A fragments, which is only legal under
     * packetization-mode=1 — answering with a mode-0 payload type would have
     * the browser expecting one whole NAL per packet and reject our fragments.
     * Among mode-1 candidates prefer profile-level-id=42e01f (constrained
     * baseline, what this encoder actually produces); otherwise take the first
     * mode-1 offer and echo back its own profile so the fmtp we send matches
     * what the browser proposed for that number. */
    if (strncmp(buf, "a=fmtp:", strlen("a=fmtp:")) == 0 && strstr(buf, "packetization-mode=1")) {
      int fmtp_pt = atoi(buf + strlen("a=fmtp:"));
      int is_h264 = 0;
      for (int i = 0; i < pc->h264_pts_count; i++) {
        if (pc->h264_pts[i] == fmtp_pt) {
          is_h264 = 1;
          break;
        }
      }

      if (is_h264) {
        int is_preferred = (strstr(buf, "profile-level-id=42e01f") != NULL);
        if (pc->video_pt < 0 || is_preferred) {
          char* profile = strstr(buf, "profile-level-id=");
          if (profile) {
            profile += strlen("profile-level-id=");
            size_t n = strspn(profile, "0123456789abcdefABCDEF");
            if (n > 0 && n < sizeof(pc->video_profile_level_id)) {
              memcpy(pc->video_profile_level_id, profile, n);
              pc->video_profile_level_id[n] = '\0';
            }
          }
          pc->video_pt = fmtp_pt;
          LOGI("Negotiated H264 payload type %d (profile-level-id=%s)", pc->video_pt, pc->video_profile_level_id);
        }
      }
    }

    if (strstr(buf, "m=video")) {
      ssrc = &pc->remote_vssrc;
      mid_dest = pc->remote_video_mid;
    } else if (strstr(buf, "m=audio")) {
      ssrc = &pc->remote_assrc;
      mid_dest = pc->remote_audio_mid;
    }

    if ((val_start = strstr(buf, "a=ssrc:")) && ssrc) {
      *ssrc = strtoul(val_start + 7, NULL, 10);
      LOGD("SSRC: %" PRIu32, *ssrc);
    }

    /* The offer's mid for the m= section we're currently in — echoed back
     * verbatim in the answer instead of a hardcoded "video"/"audio" (see
     * the PeerConnection struct comment on remote_video_mid/audio_mid). */
    if ((val_start = strstr(buf, "a=mid:")) && mid_dest) {
      strncpy(mid_dest, val_start + strlen("a=mid:"), 31);
      mid_dest[31] = '\0';
      LOGD("mid: %s", mid_dest);
    }

    start = next_line;
  }

  /* At LOGI because the inbound demux in peer_connection_loop() keys entirely
   * off these: a zero here means that direction's media will be dropped
   * without further trace. */
  LOGI("Remote SSRCs parsed: audio=%" PRIu32 " video=%" PRIu32,
       pc->remote_assrc, pc->remote_vssrc);

  if (is_update) {
    return;
  }

  agent_set_remote_description(&pc->agent, (char*)sdp);
  if (type == SDP_TYPE_ANSWER) {
    agent_update_candidate_pairs(&pc->agent);
    STATE_CHANGED(pc, PEER_CONNECTION_CHECKING);
  }
}

static const char* peer_connection_create_sdp(PeerConnection* pc, SdpType sdp_type) {
  char* description = (char*)pc->temp_buf;

  memset(pc->temp_buf, 0, sizeof(pc->temp_buf));
  DtlsSrtpRole role = DTLS_SRTP_ROLE_SERVER;

  pc->sctp.connected = 0;

  switch (sdp_type) {
    case SDP_TYPE_OFFER:
      role = DTLS_SRTP_ROLE_SERVER;
      agent_clear_candidates(&pc->agent);
      pc->agent.mode = AGENT_MODE_CONTROLLING;
      break;
    case SDP_TYPE_ANSWER:
      role = DTLS_SRTP_ROLE_CLIENT;
      pc->agent.local_candidates_count = 0;   /* keep remote — set by set_remote_description */
      pc->agent.candidate_pairs_num    = 0;   /* pairs rebuilt by create_answer after gather */
      pc->agent.mode = AGENT_MODE_CONTROLLED;
      break;
    default:
      break;
  }

  dtls_srtp_reset_session(&pc->dtls_srtp);
  dtls_srtp_init(&pc->dtls_srtp, role, pc);
  pc->dtls_srtp.udp_recv = peer_connection_dtls_srtp_recv;
  pc->dtls_srtp.udp_send = peer_connection_dtls_srtp_send;

  memset(pc->sdp, 0, sizeof(pc->sdp));
  // TODO: check if we have video or audio codecs
  sdp_create(pc->sdp,
             pc->config.video_codec != CODEC_NONE,
             pc->config.audio_codec != CODEC_NONE,
             pc->config.datachannel,
             pc->remote_video_mid,
             pc->remote_audio_mid);

  agent_create_ice_credential(&pc->agent);
  sdp_append(pc->sdp, "a=ice-ufrag:%s", pc->agent.local_ufrag);
  sdp_append(pc->sdp, "a=ice-pwd:%s", pc->agent.local_upwd);
  sdp_append(pc->sdp, "a=fingerprint:sha-256 %s", pc->dtls_srtp.local_fingerprint);
  sdp_append(pc->sdp, peer_connection_dtls_role_setup_value(role));

  /* Echo back the offer's own mid per section (defaults to "video"/"audio"
   * if this is building an offer, not an answer, or no remote description
   * has been set yet — see the PeerConnection struct comment). */
  /* Gather before emitting any media section.
   *
   * The candidate lines must land inside the FIRST m-section — the one named by
   * the a=group:BUNDLE tag. They used to be appended after the whole SDP was
   * built, which attached them to whichever section happened to come last (the
   * audio m-line). Chrome bundles the non-tag sections onto the tag and discards
   * their transport parameters, so it accepted the answer and then silently
   * threw every candidate away: it formed no candidate pair, never entered
   * "checking", and never installed the TURN permission that would have let our
   * own connectivity checks reach it. The device saw rx_total=0 and blamed its
   * own relay code for four days. */
  agent_gather_candidate(&pc->agent, NULL, NULL, NULL);  // host address
  for (int i = 0; i < sizeof(pc->config.ice_servers) / sizeof(pc->config.ice_servers[0]); ++i) {
    if (pc->config.ice_servers[i].urls) {
      LOGI("ice server: %s", pc->config.ice_servers[i].urls);
      agent_gather_candidate(&pc->agent, pc->config.ice_servers[i].urls, pc->config.ice_servers[i].username, pc->config.ice_servers[i].credential);
    }
  }

  memset(description, 0, sizeof(pc->temp_buf));
  agent_get_local_description(&pc->agent, description, sizeof(pc->temp_buf));
  int candidates_placed = 0;

  /* Echo back the offer's own mid per section (defaults to "video"/"audio"
   * if this is building an offer, not an answer, or no remote description
   * has been set yet — see the PeerConnection struct comment). */
  if (pc->config.video_codec == CODEC_H264) {
    int video_pt = (pc->video_pt > 0) ? pc->video_pt : PT_H264;

    sdp_append_h264(pc->sdp, pc->remote_video_mid, video_pt, pc->video_profile_level_id);

    /* The RTP header's payload type must match what the SDP advertises —
     * rtp_encoder_init() defaulted it to PT_H264 before the offer was
     * parsed, so re-apply the negotiated value here. */
    pc->vrtp_encoder.type = video_pt;

    sdp_append(pc->sdp, description);
    candidates_placed = 1;
  }

  switch (pc->config.audio_codec) {
    case CODEC_PCMA:
      sdp_append_pcma(pc->sdp, pc->remote_audio_mid);
      break;
    case CODEC_PCMU:
      sdp_append_pcmu(pc->sdp, pc->remote_audio_mid);
      break;
    case CODEC_OPUS:
      sdp_append_opus(pc->sdp, pc->remote_audio_mid);
      break;
    default:
      break;
  }

  if (!candidates_placed && pc->config.audio_codec != CODEC_NONE) {
    sdp_append(pc->sdp, description);
    candidates_placed = 1;
  }

  if (pc->config.datachannel) {
    sdp_append_datachannel(pc->sdp);
    if (!candidates_placed) {
      sdp_append(pc->sdp, description);
      candidates_placed = 1;
    }
  }

  if (!candidates_placed) {
    LOGE("SDP has no media section to carry ICE candidates — peer cannot reach us.");
  }

  pc->b_local_description_created = 1;

  if (pc->onicecandidate) {
    pc->onicecandidate(pc->sdp, pc->config.user_data);
  }

  return pc->sdp;
}

const char* peer_connection_create_offer(PeerConnection* pc) {
  return peer_connection_create_sdp(pc, SDP_TYPE_OFFER);
}

const char* peer_connection_create_answer(PeerConnection* pc) {
  const char* sdp = peer_connection_create_sdp(pc, SDP_TYPE_ANSWER);
  agent_update_candidate_pairs(&pc->agent);
  STATE_CHANGED(pc, PEER_CONNECTION_CHECKING);
  return sdp;
}

int peer_connection_send_rtcp_pil(PeerConnection* pc, uint32_t ssrc) {
  int ret = -1;
  uint8_t plibuf[128];
  rtcp_get_pli(plibuf, 12, ssrc);

  // TODO: encrypt rtcp packet
  // guint size = 12;
  // dtls_transport_encrypt_rctp_packet(pc->dtls_transport, plibuf, &size);
  // ret = nice_agent_send(pc->nice_agent, pc->stream_id, pc->component_id, size, (gchar*)plibuf);

  return ret;
}

// callbacks
void peer_connection_on_connected(PeerConnection* pc, void (*on_connected)(void* userdata)) {
  pc->on_connected = on_connected;
}

void peer_connection_on_receiver_packet_loss(PeerConnection* pc,
                                             void (*on_receiver_packet_loss)(float fraction_loss, uint32_t total_loss, void* userdata)) {
  pc->on_receiver_packet_loss = on_receiver_packet_loss;
}

void peer_connection_onicecandidate(PeerConnection* pc, void (*onicecandidate)(char* sdp, void* userdata)) {
  pc->onicecandidate = onicecandidate;
}

void peer_connection_oniceconnectionstatechange(PeerConnection* pc,
                                                void (*oniceconnectionstatechange)(PeerConnectionState state, void* userdata)) {
  pc->oniceconnectionstatechange = oniceconnectionstatechange;
}

void peer_connection_ondatachannel(PeerConnection* pc,
                                   void (*onmessage)(char* msg, size_t len, void* userdata, uint16_t sid),
                                   void (*onopen)(void* userdata),
                                   void (*onclose)(void* userdata)) {
  if (pc) {
    sctp_onopen(&pc->sctp, onopen);
    sctp_onclose(&pc->sctp, onclose);
    sctp_onmessage(&pc->sctp, onmessage);
  }
}

int peer_connection_lookup_sid(PeerConnection* pc, const char* label, uint16_t* sid) {
  for (int i = 0; i < pc->sctp.stream_count; i++) {
    if (strncmp(pc->sctp.stream_table[i].label, label, sizeof(pc->sctp.stream_table[i].label)) == 0) {
      *sid = pc->sctp.stream_table[i].sid;
      return 0;
    }
  }
  return -1;  // Not found
}

char* peer_connection_lookup_sid_label(PeerConnection* pc, uint16_t sid) {
  for (int i = 0; i < pc->sctp.stream_count; i++) {
    if (pc->sctp.stream_table[i].sid == sid) {
      return pc->sctp.stream_table[i].label;
    }
  }
  return NULL;  // Not found
}

int peer_connection_add_ice_candidate(PeerConnection* pc, char* candidate) {
  Agent* agent = &pc->agent;
  if (ice_candidate_from_description(&agent->remote_candidates[agent->remote_candidates_count], candidate, candidate + strlen(candidate)) != 0) {
    return -1;
  }
  LOGD("Add candidate: %s", candidate);
  agent->remote_candidates_count++;
  return 0;
}
