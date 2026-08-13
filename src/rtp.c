#include <stdio.h>
#include <string.h>

#include "address.h"
#include "config.h"
#include "peer_connection.h"
#include "ports.h"
#include "rtp.h"
#include "utils.h"

typedef enum RtpH264Type {

  NALU = 23,
  FU_A = 28,

} RtpH264Type;

typedef struct NaluHeader {
  uint8_t type : 5;
  uint8_t nri : 2;
  uint8_t f : 1;
} NaluHeader;

typedef struct FuHeader {
  uint8_t type : 5;
  uint8_t r : 1;
  uint8_t e : 1;
  uint8_t s : 1;
} FuHeader;

#define RTP_PAYLOAD_SIZE (CONFIG_MTU - sizeof(RtpHeader))
#define FU_PAYLOAD_SIZE (CONFIG_MTU - sizeof(RtpHeader) - sizeof(FuHeader) - sizeof(NaluHeader))

/* Pacing for the FU-A fragment burst in rtp_encoder_encode_h264_fu_a().
 *
 * That loop fragments one NAL unit and emits every fragment back-to-back with
 * zero delay. A 720p IDR measured ~75 KB here = ~58 fragments in a burst, on
 * top of a ~4 Mbps steady-state feed. lwIP's TX pool (MEM_MAX_TX_SIZE, 125000)
 * cannot absorb that: sendto() begins returning ENOMEM, udp_socket_sendto()
 * exhausts its retry budget, and the packet is dropped locally.
 *
 * That drop used to be expensive out of all proportion to its size: before the
 * NACK path existed (see peer_connection_incoming_rtcp's RTCP_RTPFB case) a
 * lost fragment could not be retransmitted and took its whole frame with it.
 * The browser then sent a PLI, and the device answered with another IDR —
 * another 58-fragment burst, into the same full queue that caused the loss.
 * Observed live as a ~2.5 s freeze: a drop cluster, then a 75 KB IDR, then a
 * second drop cluster caused by that IDR.
 *
 * Retransmission now recovers most of those, but pacing is still worth having:
 * a packet that is never dropped costs no round trip, and the retransmit ring
 * is finite, so keeping the loss rate low is what keeps NACK cheap.
 *
 * Yielding briefly every few fragments spreads the burst across the queue's
 * drain rate instead. Two effects, both wanted:
 *   - the TX pool gets a chance to drain mid-frame;
 *   - on_packet() takes and releases PeerConnection.send_mutex per fragment,
 *     so this gap is also the only window the audio sender gets during a long
 *     IDR. Without it a 58-fragment burst holds that mutex almost
 *     continuously, starving a stream that must keep a 20 ms cadence.
 *
 * Cost: ~7 ms added to a 58-fragment IDR, ~2 ms to a typical 30 KB P-frame,
 * against the ~72 ms frame interval at the ~14 fps this device sustains.
 * This is open-loop pacing, not congestion control — it bounds burst rate but
 * cannot adapt to a degrading link. See "Known limitations" in
 * docs/PORTING_REPORT.md. */
#define RTP_FU_A_PACING_FRAGMENTS 8
#define RTP_FU_A_PACING_MS        1

int rtp_packet_validate(uint8_t* packet, size_t size) {
  if (size < 12)
    return 0;

  RtpHeader* rtp_header = (RtpHeader*)packet;
  return ((rtp_header->type < 64) || (rtp_header->type >= 96));
}

uint32_t rtp_get_ssrc(uint8_t* packet) {
  RtpHeader* rtp_header = (RtpHeader*)packet;
  return ntohl(rtp_header->ssrc);
}

static int rtp_encoder_encode_h264_single(RtpEncoder* rtp_encoder, uint8_t* buf, size_t size) {
  RtpPacket* rtp_packet = (RtpPacket*)rtp_encoder->buf;

  rtp_packet->header.version = 2;
  rtp_packet->header.padding = 0;
  rtp_packet->header.extension = 0;
  rtp_packet->header.csrccount = 0;
  rtp_packet->header.markerbit = 0;
  rtp_packet->header.type = rtp_encoder->type;
  rtp_packet->header.seq_number = htons(rtp_encoder->seq_number++);
  rtp_packet->header.timestamp = htonl(rtp_encoder->timestamp);
  rtp_packet->header.ssrc = htonl(rtp_encoder->ssrc);

  // I frame and P frame
  if ((*buf & 0x1f) == 0x05 || (*buf & 0x1f) == 0x01) {
    rtp_packet->header.markerbit = 1;
    rtp_encoder->timestamp += rtp_encoder->timestamp_increment;
  }
#if 0
  LOGI("markbit: %d, timestamp: %d, nalu type: %d", rtp_packet->header.markerbit, rtp_encoder->timestamp, buf[0] & 0x1f);
#endif

  memcpy(rtp_packet->payload, buf, size);
  rtp_encoder->on_packet(rtp_encoder->buf, size + sizeof(RtpHeader), rtp_encoder->user_data);
  return 0;
}

static int rtp_encoder_encode_h264_fu_a(RtpEncoder* rtp_encoder, uint8_t* buf, size_t size) {
  RtpPacket* rtp_packet = (RtpPacket*)rtp_encoder->buf;

  rtp_packet->header.version = 2;
  rtp_packet->header.padding = 0;
  rtp_packet->header.extension = 0;
  rtp_packet->header.csrccount = 0;
  rtp_packet->header.markerbit = 0;
  rtp_packet->header.type = rtp_encoder->type;
  rtp_packet->header.timestamp = htonl(rtp_encoder->timestamp);
  rtp_packet->header.ssrc = htonl(rtp_encoder->ssrc);
  uint8_t type = buf[0] & 0x1f;
  uint8_t nri = (buf[0] & 0x60) >> 5;
  buf = buf + 1;
  size = size - 1;

  // increase timestamp if I, P frame
  if (type == 0x05 || type == 0x01) {
    rtp_encoder->timestamp += rtp_encoder->timestamp_increment;
  }

  NaluHeader* fu_indicator = (NaluHeader*)rtp_packet->payload;
  FuHeader* fu_header = (FuHeader*)rtp_packet->payload + sizeof(NaluHeader);
  fu_header->s = 1;

  /* Fragments emitted so far, for pacing — see RTP_FU_A_PACING_FRAGMENTS. */
  unsigned fragments_sent = 0;

  while (size > 0) {
    fu_indicator->type = FU_A;
    fu_indicator->nri = nri;
    fu_indicator->f = 0;
    fu_header->type = type;
    fu_header->r = 0;
    rtp_packet->header.seq_number = htons(rtp_encoder->seq_number++);

    if (size <= FU_PAYLOAD_SIZE) {
      fu_header->e = 1;
      rtp_packet->header.markerbit = 1;
      memcpy(rtp_packet->payload + sizeof(NaluHeader) + sizeof(FuHeader), buf, size);
      rtp_encoder->on_packet(rtp_encoder->buf, size + sizeof(RtpHeader) + sizeof(NaluHeader) + sizeof(FuHeader), rtp_encoder->user_data);
      break;
    }

    fu_header->e = 0;

    memcpy(rtp_packet->payload + sizeof(NaluHeader) + sizeof(FuHeader), buf, FU_PAYLOAD_SIZE);
    rtp_encoder->on_packet(rtp_encoder->buf, CONFIG_MTU, rtp_encoder->user_data);
    size -= FU_PAYLOAD_SIZE;
    buf += FU_PAYLOAD_SIZE;

    fu_header->s = 0;

    /* Only reached by fragments that are NOT the last one — the final
     * fragment leaves via the `break` above — so a frame never ends on a
     * sleep. The yield happens between on_packet() calls, i.e. with
     * send_mutex released, which is what lets the audio sender in. */
    if (++fragments_sent % RTP_FU_A_PACING_FRAGMENTS == 0) {
      ports_sleep_ms(RTP_FU_A_PACING_MS);
    }
  }
  return 0;
}

static uint8_t* h264_find_nalu(uint8_t* buf_start, uint8_t* buf_end) {
  uint8_t* p = buf_start + 2;

  while (p < buf_end) {
    if (*(p - 2) == 0x00 && *(p - 1) == 0x00 && *p == 0x01)
      return p + 1;
    p++;
  }

  return buf_end;
}

static int rtp_encoder_encode_h264(RtpEncoder* rtp_encoder, uint8_t* buf, size_t size) {
  uint8_t* buf_end = buf + size;
  uint8_t *pstart, *pend;
  size_t nalu_size;

  for (pstart = h264_find_nalu(buf, buf_end); pstart < buf_end; pstart = pend) {
    pend = h264_find_nalu(pstart, buf_end);
    nalu_size = pend - pstart;

    if (pend != buf_end)
      nalu_size--;

    while (pstart[nalu_size - 1] == 0x00)
      nalu_size--;

    if (nalu_size <= RTP_PAYLOAD_SIZE) {
      rtp_encoder_encode_h264_single(rtp_encoder, pstart, nalu_size);

    } else {
      rtp_encoder_encode_h264_fu_a(rtp_encoder, pstart, nalu_size);
    }
  }

  return 0;
}

static int rtp_encoder_encode_generic(RtpEncoder* rtp_encoder, uint8_t* buf, size_t size) {
  RtpHeader* rtp_header = (RtpHeader*)rtp_encoder->buf;
  rtp_header->version = 2;
  rtp_header->padding = 0;
  rtp_header->extension = 0;
  rtp_header->csrccount = 0;
  rtp_header->markerbit = 0;
  rtp_header->type = rtp_encoder->type;
  rtp_header->seq_number = htons(rtp_encoder->seq_number++);
  rtp_header->timestamp = htonl(rtp_encoder->timestamp);
  rtp_encoder->timestamp += rtp_encoder->timestamp_increment;
  rtp_header->ssrc = htonl(rtp_encoder->ssrc);
  memcpy(rtp_encoder->buf + sizeof(RtpHeader), buf, size);

  rtp_encoder->on_packet(rtp_encoder->buf, size + sizeof(RtpHeader), rtp_encoder->user_data);

  return 0;
}

void rtp_encoder_init(RtpEncoder* rtp_encoder, MediaCodec codec, RtpOnPacket on_packet, void* user_data) {
  rtp_encoder->on_packet = on_packet;
  rtp_encoder->user_data = user_data;
  rtp_encoder->timestamp = 0;
  rtp_encoder->seq_number = 0;

  switch (codec) {
    case CODEC_H264:
      rtp_encoder->type = PT_H264;
      rtp_encoder->ssrc = SSRC_H264;
      rtp_encoder->timestamp_increment = 90000 / 30;  // 30 FPS.
      rtp_encoder->encode_func = rtp_encoder_encode_h264;
      break;
    case CODEC_PCMA:
      rtp_encoder->type = PT_PCMA;
      rtp_encoder->ssrc = SSRC_PCMA;
      rtp_encoder->timestamp_increment = CONFIG_AUDIO_DURATION * 8000 / 1000;
      rtp_encoder->encode_func = rtp_encoder_encode_generic;
      break;
    case CODEC_PCMU:
      rtp_encoder->type = PT_PCMU;
      rtp_encoder->ssrc = SSRC_PCMU;
      rtp_encoder->timestamp_increment = CONFIG_AUDIO_DURATION * 8000 / 1000;
      rtp_encoder->encode_func = rtp_encoder_encode_generic;
      break;
    case CODEC_OPUS:
      rtp_encoder->type = PT_OPUS;
      rtp_encoder->ssrc = SSRC_OPUS;
      rtp_encoder->timestamp_increment = CONFIG_AUDIO_DURATION * 48000 / 1000;
      rtp_encoder->encode_func = rtp_encoder_encode_generic;
      break;
    default:
      break;
  }
}

int rtp_encoder_encode(RtpEncoder* rtp_encoder, const uint8_t* buf, size_t size) {
  return rtp_encoder->encode_func(rtp_encoder, (uint8_t*)buf, size);
}

/* NOTE: this has the same flat-12-byte payload assumption that
 * rtp_decode_generic() had — see rtp_payload_offset(). It is not fixed here
 * because this device never receives video (onvideotrack is NULL in
 * create_peer_connection), so the path is dead. Route it through
 * rtp_payload_offset() before enabling inbound video. */
static int rtp_decode_h264(RtpDecoder* rtp_decoder, uint8_t* buf, size_t size) {
  static const uint32_t nalu_start_4bytecode = 0x01000000;
  static uint8_t nalu_buf[CONFIG_MAX_NALU_SIZE];
  static int offset = 0;
  RtpPacket* rtp_packet = (RtpPacket*)buf;
  uint8_t nalu_type = *rtp_packet->payload & 0x1f;
  int payload_size = size - sizeof(RtpHeader);
  if (nalu_type > 0 && nalu_type < 24) {
    // NALU type 1-23 are single NALUs
    memcpy(nalu_buf, &nalu_start_4bytecode, sizeof(nalu_start_4bytecode));
    offset = sizeof(nalu_start_4bytecode);
    memcpy(nalu_buf + offset, rtp_packet->payload, payload_size);
    offset += payload_size;
    if (rtp_decoder->on_packet != NULL) {
      rtp_decoder->on_packet(nalu_buf, offset, rtp_decoder->user_data);
    }
    return (int)size;
  } else {
    NaluHeader* fu_indicator = (NaluHeader*)rtp_packet->payload;
    FuHeader* fu_header = (FuHeader*)(rtp_packet->payload + sizeof(NaluHeader));
    uint8_t reconstructed_nalu_type = (fu_indicator->f << 7) |
                                      (fu_indicator->nri << 5) |
                                      fu_header->type;
    payload_size -= sizeof(NaluHeader) + sizeof(FuHeader);
    if (fu_header->s) {
      memcpy(nalu_buf, &nalu_start_4bytecode, sizeof(nalu_start_4bytecode));
      offset = sizeof(nalu_start_4bytecode);
      memcpy(nalu_buf + offset, &reconstructed_nalu_type, 1);
      offset += 1;
      memcpy(nalu_buf + offset, rtp_packet->payload + 2, payload_size);
      offset += payload_size;
    } else if (offset < CONFIG_MAX_NALU_SIZE) {
      memcpy(nalu_buf + offset, rtp_packet->payload + 2, payload_size);
      offset += payload_size;
      if (fu_header->e) {
        // end of fragmented NALU
        if (rtp_decoder->on_packet != NULL) {
          rtp_decoder->on_packet(nalu_buf, offset, rtp_decoder->user_data);
        }
        offset = 0;  // reset for next NALU
      }
    }
  }
  return 0;
}

/* Locate the RTP payload within a received packet (RFC 3550 §5.1).
 *
 * The fixed header is 12 bytes, but the payload does NOT necessarily start
 * there: it is preceded by csrccount 32-bit CSRC identifiers, and then — if the
 * X bit is set — a header extension of a 4-byte (profile, length) prefix plus
 * length 32-bit words. libpeer's decode path assumed a flat 12 bytes and
 * ignored both, even though RtpHeader declares `extension` and `csrc[0]`.
 *
 * That assumption survived G.711 because A-law/µ-law decode any byte sequence:
 * a mis-offset payload was just a short click at the head of each packet, which
 * nobody noticed. It is fatal for Opus, whose first byte must be the TOC byte —
 * an offset error makes every packet undecodable and opus_decode() returns
 * OPUS_INVALID_PACKET (-4), which stops the SDK's decoder element permanently:
 *
 *   OPUS_DEC:E [decode] _opus_dec_process err:-4
 *   AUD_ELE:E  [decode] ERROR_PROCESS, AEL_PROCESS_FAIL
 *
 * Chrome sends header extensions (transport-cc, abs-send-time, mid) by default,
 * so this fires on essentially every browser session.
 *
 * Returns the payload offset, or -1 if the packet is too short to be valid —
 * every length here comes off the wire and must be bounds-checked before use.
 */
static int rtp_payload_offset(const uint8_t* buf, size_t size) {
  if (size < sizeof(RtpHeader)) {
    return -1;
  }

  const RtpHeader* header = (const RtpHeader*)buf;
  size_t offset = sizeof(RtpHeader) + (4u * header->csrccount);

  if (header->extension) {
    /* Need the 4-byte extension prefix before its length can be read. */
    if (size < offset + 4u) {
      return -1;
    }
    uint16_t ext_words = (uint16_t)((buf[offset + 2] << 8) | buf[offset + 3]);
    offset += 4u + (4u * (size_t)ext_words);
  }

  if (offset > size) {
    return -1;
  }

  return (int)offset;
}

/* Payload length, discounting RTP padding (P bit) — the final octet gives the
 * number of padding bytes to ignore, and passing them to a codec is the same
 * class of error as getting the offset wrong. */
static int rtp_payload_length(const uint8_t* buf, size_t size, int offset) {
  const RtpHeader* header = (const RtpHeader*)buf;
  size_t len = size - (size_t)offset;

  if (header->padding && len > 0) {
    uint8_t pad = buf[size - 1];
    if (pad > 0 && (size_t)pad <= len) {
      len -= pad;
    }
  }

  return (int)len;
}

static int rtp_decode_generic(RtpDecoder* rtp_decoder, uint8_t* buf, size_t size) {
  int offset = rtp_payload_offset(buf, size);
  if (offset < 0) {
    LOGW("Malformed RTP packet (%d bytes) — dropped", (int)size);
    return -1;
  }

  int payload_len = rtp_payload_length(buf, size, offset);
  if (payload_len <= 0) {
    /* Empty payload is legitimate (e.g. Opus DTX), just nothing to hand on. */
    return (int)size;
  }

  if (rtp_decoder->on_packet != NULL)
    rtp_decoder->on_packet(buf + offset, (size_t)payload_len, rtp_decoder->user_data);
  // even if there is no callback set, assume everything is ok for caller and do not return an error
  return (int)size;
}

void rtp_decoder_init(RtpDecoder* rtp_decoder, MediaCodec codec, RtpOnPacket on_packet, void* user_data) {
  rtp_decoder->on_packet = on_packet;
  rtp_decoder->user_data = user_data;

  /* ->type was never assigned here (unlike rtp_encoder_init), leaving it at
   * whatever the containing struct was zeroed to. Nothing read it until the
   * payload-type fallback in peer_connection_loop() needed it to identify
   * inbound media whose SSRC was not advertised in the SDP.
   *
   * These are the static payload types from RFC 3551. H.264 is dynamic — the
   * value actually negotiated lands in PeerConnection.video_pt, which is
   * parsed from the offer well after this runs — so PT_H264 here is only a
   * placeholder and inbound H.264 should not be matched on it. */
  switch (codec) {
    case CODEC_H264:
      rtp_decoder->type = PT_H264;
      rtp_decoder->decode_func = rtp_decode_h264;
      break;
    case CODEC_PCMA:
      rtp_decoder->type = PT_PCMA;
      rtp_decoder->decode_func = rtp_decode_generic;
      break;
    case CODEC_PCMU:
      rtp_decoder->type = PT_PCMU;
      rtp_decoder->decode_func = rtp_decode_generic;
      break;
    case CODEC_OPUS:
      rtp_decoder->type = PT_OPUS;
      rtp_decoder->decode_func = rtp_decode_generic;
      break;
    default:
      break;
  }
}

int rtp_decoder_decode(RtpDecoder* rtp_decoder, const uint8_t* buf, size_t size) {
  if (rtp_decoder->decode_func == NULL)
    return -1;
  return rtp_decoder->decode_func(rtp_decoder, (uint8_t*)buf, size);
}
