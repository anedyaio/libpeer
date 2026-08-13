#include <stdarg.h>
#include <stdio.h>

#include "sdp.h"

int sdp_append(char* sdp, const char* format, ...) {
  va_list argptr;

  va_start(argptr, format);

  if (sdp[0] == '\0') {
    vsnprintf(sdp, CONFIG_SDP_BUFFER_SIZE, format, argptr);
  } else {
    vsnprintf(sdp + strlen(sdp), CONFIG_SDP_BUFFER_SIZE - strlen(sdp), format, argptr);
  }

  if (sdp[strlen(sdp) - 1] != '\n') {
    strcat(sdp, "\r\n");
  }

  va_end(argptr);
  return 0;
}

void sdp_reset(char* sdp) {
  memset(sdp, 0, CONFIG_SDP_BUFFER_SIZE);
}

void sdp_append_h264(char* sdp, const char* mid, int pt, const char* profile_level_id) {
  /* pt/profile_level_id come from the offer (see PeerConnection.video_pt) —
   * H.264 is a dynamic payload type, so answering with a number the offer
   * never proposed leaves the browser with no decoder bound to it and every
   * RTP packet is dropped. packetization-mode=1 is required because the
   * encoder emits FU-A fragments. */
  sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF %d", pt);
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtcp-fb:%d nack", pt);
  sdp_append(sdp, "a=rtcp-fb:%d nack pli", pt);
  sdp_append(sdp, "a=fmtp:%d profile-level-id=%s;level-asymmetry-allowed=1;packetization-mode=1", pt, profile_level_id);
  sdp_append(sdp, "a=rtpmap:%d H264/90000", pt);
  sdp_append(sdp, "a=ssrc:1 cname:webrtc-h264");
  sdp_append(sdp, "a=sendonly");  /* device only sends camera/mic, never receives (see create_peer_connection) — a recvonly offer requires a sendonly answer, not sendrecv, per JSEP */
  sdp_append(sdp, "a=mid:%s", mid);
  sdp_append(sdp, "a=rtcp-mux");
}

/* SAVPF, not SAVP: RFC 3264 requires the answer's transport profile to match
 * the offer's, and browsers always offer audio as UDP/TLS/RTP/SAVPF. Answering
 * SAVP is a profile mismatch that gets the whole audio m-line rejected. */
void sdp_append_pcma(char* sdp, const char* mid) {
  sdp_append(sdp, "m=audio 9 UDP/TLS/RTP/SAVPF 8");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtpmap:8 PCMA/8000");
  sdp_append(sdp, "a=ssrc:4 cname:webrtc-pcma");
  /* sendrecv, not sendonly: this device plays inbound audio to its onboard
   * speaker (see PeerConfiguration.onaudiotrack in the app's
   * create_peer_connection()), so unlike video it genuinely receives too.
   * Per RFC 3264/JSEP the answer's direction must be compatible with the
   * offer's — this requires the browser to offer sendrecv (or recvonly, in
   * which case this would need to fall back to sendonly) on its audio
   * m-line. */
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:%s", mid);
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_pcmu(char* sdp, const char* mid) {
  sdp_append(sdp, "m=audio 9 UDP/TLS/RTP/SAVPF 0");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtpmap:0 PCMU/8000");
  sdp_append(sdp, "a=ssrc:5 cname:webrtc-pcmu");
  sdp_append(sdp, "a=sendonly");  /* device only sends camera/mic, never receives (see create_peer_connection) — a recvonly offer requires a sendonly answer, not sendrecv, per JSEP */
  sdp_append(sdp, "a=mid:%s", mid);
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_opus(char* sdp, const char* mid) {
  sdp_append(sdp, "m=audio 9 UDP/TLS/RTP/SAVPF 111");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  /* 48000/2 is mandatory in the rtpmap regardless of what the codec actually
   * runs at — RFC 7587 §7 fixes the declared clock rate at 48 kHz and the
   * channel count at 2 for Opus, even for a 16 kHz mono stream. Advertising
   * 16000/1 here is a common mistake and browsers reject the m-line. The real
   * rate is negotiated out of band by the encoder itself. */
  sdp_append(sdp, "a=rtpmap:111 opus/48000/2");
  /* Mono, and no in-band FEC/DTX: the device encodes a single channel at a
   * fixed 16 kbps, so telling the browser otherwise would have it decode
   * something we never send. */
  sdp_append(sdp, "a=fmtp:111 stereo=0;sprop-stereo=0;useinbandfec=0");
  sdp_append(sdp, "a=ssrc:6 cname:webrtc-opus");
  /* sendrecv, not sendonly: this device plays inbound audio through its onboard
   * speaker (PeerConfiguration.onaudiotrack), so unlike video it genuinely
   * receives too. Left at sendonly, the browser never negotiates sending its
   * microphone and the speaker stays silent — the same bug that had to be fixed
   * for PCMA (see sdp_append_pcma). */
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:%s", mid);
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_datachannel(char* sdp) {
  sdp_append(sdp, "m=application 50712 UDP/DTLS/SCTP webrtc-datachannel");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=mid:datachannel");
  sdp_append(sdp, "a=sctp-port:5000");
  sdp_append(sdp, "a=max-message-size:262144");
}

void sdp_create(char* sdp, int b_video, int b_audio, int b_datachannel, const char* video_mid, const char* audio_mid) {
  /* SDP_ATTR_LENGTH (128), not the mid literals' old fixed length ("video"/
   * "audio" always fit 64) — video_mid/audio_mid can now be whatever the
   * offer used (up to 31 bytes each, see PeerConnection.remote_video_mid),
   * and strcat below was previously unbounded against this buffer. */
  char bundle[SDP_ATTR_LENGTH];
  sdp_append(sdp, "v=0");
  sdp_append(sdp, "o=- 1495799811084970 1495799811084970 IN IP4 0.0.0.0");
  sdp_append(sdp, "s=-");
  sdp_append(sdp, "t=0 0");
  sdp_append(sdp, "a=msid-semantic: iot");
#if ICE_LITE
  sdp_append(sdp, "a=ice-lite");
#endif
  memset(bundle, 0, sizeof(bundle));

  strncat(bundle, "a=group:BUNDLE", sizeof(bundle) - strlen(bundle) - 1);

  /* Must list the SAME mid values actually used on each m= section's
   * a=mid: line below (see peer_connection_create_sdp) — a mismatch (e.g.
   * the old hardcoded "video"/"audio" vs. an offer using mid "0"/"1") gets
   * the whole answer rejected: "A BUNDLE group contains a MID='video'
   * matching no m= section." */
  if (b_video) {
    strncat(bundle, " ", sizeof(bundle) - strlen(bundle) - 1);
    strncat(bundle, video_mid, sizeof(bundle) - strlen(bundle) - 1);
  }

  if (b_audio) {
    strncat(bundle, " ", sizeof(bundle) - strlen(bundle) - 1);
    strncat(bundle, audio_mid, sizeof(bundle) - strlen(bundle) - 1);
  }

  if (b_datachannel) {
    strncat(bundle, " datachannel", sizeof(bundle) - strlen(bundle) - 1);
  }

  sdp_append(sdp, bundle);
}
