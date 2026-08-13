#include <errno.h>
#include <string.h>
#include <unistd.h>

#include "ports.h"
#include "socket.h"
#include "utils.h"

/* ENOMEM backoff budget for udp_socket_sendto() — see the comment there.
 * Kept modest (~12 ms worst case) because callers reach here holding
 * PeerConnection.send_mutex, so stalling here also stalls the other media
 * stream; audio runs on a 20 ms cadence and cannot afford much more. */
#define UDP_SEND_ENOMEM_MAX_ATTEMPTS 6
#define UDP_SEND_ENOMEM_BACKOFF_MS   2

/* Minimum interval between dropped-packet reports. See udp_socket_report_drop(). */
#define UDP_SEND_DROP_REPORT_MS 1000

/* Report a packet lost to TX exhaustion, aggregated rather than per-packet.
 *
 * The report this replaces fired once per dropped packet, and it fires with
 * PeerConnection.send_mutex held — agent_send() is called from inside
 * peer_connection_outgoing_rtp_packet()'s critical section — while BK_LOG*
 * writes to the UART synchronously. A congestion burst produced ~60 of these
 * lines in 5 s in testing: 60 serialized UART writes inside the lock that also
 * gates the audio sender, lengthening the outage being reported. Diagnostics
 * that make the fault worse are worse than no diagnostics.
 *
 * Aggregating is also strictly more informative: packet and byte counts show
 * the size of a burst, which a wall of identical lines did not.
 *
 * Counts are "since the previous report", so a burst that stops before the
 * interval elapses has its tail folded into the next report rather than
 * printed on the spot. That is the intended trade: the numbers stay honest
 * and the log stays bounded.
 *
 * The statics are touched from every sending task — video (trs_app_task),
 * audio (voc_rd), and the peer loop's STUN/DTLS sends, which do not hold
 * send_mutex at all — so they are deliberately unlocked. A lost increment
 * under a race costs one unit of accuracy in a counter and nothing else;
 * taking a lock here would reintroduce exactly the serialization this exists
 * to remove. */
static void udp_socket_report_drop(int len) {
  static uint32_t pending_drops = 0;
  static uint32_t pending_bytes = 0;
  static uint32_t last_report_ms = 0;

  uint32_t now = ports_get_epoch_time();

  pending_drops++;
  pending_bytes += (uint32_t)len;

  /* last_report_ms starts at 0, so the first drop after boot always reports
   * immediately rather than waiting out an interval. */
  if ((now - last_report_ms) < UDP_SEND_DROP_REPORT_MS) {
    return;
  }

  LOGE("sendto dropped %u packet(s) / %u bytes since last report: TX buffers "
       "exhausted after %d ms of retries",
       (unsigned)pending_drops, (unsigned)pending_bytes,
       UDP_SEND_ENOMEM_MAX_ATTEMPTS * UDP_SEND_ENOMEM_BACKOFF_MS);

  last_report_ms = now;
  pending_drops = 0;
  pending_bytes = 0;
}

int udp_socket_add_multicast_group(UdpSocket* udp_socket, Address* mcast_addr) {
  int ret = 0;
  struct ip_mreq imreq = {0};
  struct in_addr iaddr = {0};

  imreq.imr_interface.s_addr = INADDR_ANY;
  // IPV4 only
  imreq.imr_multiaddr.s_addr = mcast_addr->sin.sin_addr.s_addr;

  if ((ret = setsockopt(udp_socket->fd, IPPROTO_IP, IP_MULTICAST_IF, &iaddr, sizeof(struct in_addr))) < 0) {
    LOGE("Failed to set IP_MULTICAST_IF: %d", ret);
    return ret;
  }

  if ((ret = setsockopt(udp_socket->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &imreq, sizeof(struct ip_mreq))) < 0) {
    LOGE("Failed to set IP_ADD_MEMBERSHIP: %d", ret);
    return ret;
  }

  return 0;
}

int udp_socket_open(UdpSocket* udp_socket, int family, int port) {
  int ret;
  int reuse = 1;
  struct sockaddr* sa;
  socklen_t sock_len;

  udp_socket->bind_addr.family = family;
  switch (family) {
#if CONFIG_IPV6
    case AF_INET6:
      udp_socket->fd = socket(AF_INET6, SOCK_DGRAM, 0);
      udp_socket->bind_addr.sin6.sin6_family = AF_INET6;
      udp_socket->bind_addr.sin6.sin6_port = htons(port);
      udp_socket->bind_addr.sin6.sin6_addr = in6addr_any;
      udp_socket->bind_addr.port = ntohs(udp_socket->bind_addr.sin6.sin6_port);
      sa = (struct sockaddr*)&udp_socket->bind_addr.sin6;
      sock_len = sizeof(struct sockaddr_in6);
      break;
#endif
    case AF_INET:
    default:
      udp_socket->fd = socket(AF_INET, SOCK_DGRAM, 0);
      udp_socket->bind_addr.sin.sin_family = AF_INET;
      udp_socket->bind_addr.sin.sin_port = htons(port);
      udp_socket->bind_addr.sin.sin_addr.s_addr = htonl(INADDR_ANY);
      sa = (struct sockaddr*)&udp_socket->bind_addr.sin;
      sock_len = sizeof(struct sockaddr_in);
      break;
  }

  if (udp_socket->fd < 0) {
    LOGE("Failed to create socket");
    return -1;
  }

  do {
    if ((ret = setsockopt(udp_socket->fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse))) < 0) {
      LOGW("reuse failed. ignore");
    }

    if ((ret = bind(udp_socket->fd, sa, sock_len)) < 0) {
      LOGE("Failed to bind socket: %d", ret);
      break;
    }

    if (getsockname(udp_socket->fd, sa, &sock_len) < 0) {
      LOGE("Get socket info failed");
      break;
    }
  } while (0);

  if (ret < 0) {
    udp_socket_close(udp_socket);
    return -1;
  }

  switch (udp_socket->bind_addr.family) {
#if CONFIG_IPV6
    case AF_INET6:
      udp_socket->bind_addr.port = ntohs(udp_socket->bind_addr.sin6.sin6_port);
      break;
#endif
    case AF_INET:
    default:
      udp_socket->bind_addr.port = ntohs(udp_socket->bind_addr.sin.sin_port);
      break;
  }

  return 0;
}

void udp_socket_close(UdpSocket* udp_socket) {
  if (udp_socket->fd > 0) {
    close(udp_socket->fd);
  }
}

int udp_socket_sendto(UdpSocket* udp_socket, Address* addr, const uint8_t* buf, int len) {
  struct sockaddr* sa;
  socklen_t sock_len;
  int ret = -1;

  if (udp_socket->fd < 0) {
    LOGE("sendto before socket init");
    return -1;
  }

  switch (addr->family) {
#if CONFIG_IPV6
    case AF_INET6:
      addr->sin6.sin6_family = AF_INET6;
      sa = (struct sockaddr*)&addr->sin6;
      sock_len = sizeof(struct sockaddr_in6);
      break;
#endif
    case AF_INET:
    default:
      addr->sin.sin_family = AF_INET;
      sa = (struct sockaddr*)&addr->sin;
      sock_len = sizeof(struct sockaddr_in);
      break;
  }

  /* agent_socket_send() (STUN/TURN/RTP/RTCP/DTLS — every UDP send in this
   * component funnels through here) is called from tight, unpaced loops in
   * several places (e.g. rtp_encoder_encode_h264_fu_a() fragmenting one
   * H264 NAL unit into many back-to-back sendto() calls with zero delay
   * between them). Under load that outruns the lwIP/WiFi TX queue's drain
   * rate, sendto() fails with ENOMEM ("Not enough space" — see
   * ap/include/posix/errno.h). Immediately trying the *next* packet with
   * no pause just re-hits the same full queue, producing the same runaway
   * failure storm already fixed at the DTLS-handshake and peer-loop layers
   * — this is the same self-inflicted-starvation pattern at the socket
   * layer, the one place that covers every caller at once. A short bounded
   * retry gives the queue a chance to drain instead.
   *
   * The retry budget is deliberately generous (was 3 attempts / ~4 ms).
   * Dropping a video RTP packet is more expensive than stalling this sender
   * for a few milliseconds. It is no longer catastrophic — the NACK path
   * (peer_connection_incoming_rtcp's RTCP_RTPFB case) can retransmit it — but
   * recovery still costs a round trip, and a packet dropped here may age out
   * of the retransmit ring before the NACK for it arrives. Blocking briefly
   * instead applies real backpressure to the encoder feed.
   *
   * The budget cannot grow much beyond this: these sleeps happen with
   * PeerConnection.send_mutex held, so they stall the *other* media stream
   * too, and audio runs on a 20 ms cadence. ~12 ms worst case is already over
   * half of that. Burst pacing is done where it belongs instead — see
   * RTP_FU_A_PACING_FRAGMENTS in rtp.c, which yields between packets with the
   * mutex released. */
  for (int attempt = 0; attempt < UDP_SEND_ENOMEM_MAX_ATTEMPTS; attempt++) {
    if ((ret = sendto(udp_socket->fd, buf, len, 0, sa, sock_len)) >= 0) {
      return ret;
    }

    if (errno != ENOMEM) {
      LOGE("Failed to sendto: %s", strerror(errno));
      return -1;
    }

    if (attempt == UDP_SEND_ENOMEM_MAX_ATTEMPTS - 1) {
      /* Genuinely out of TX capacity after the full budget — this packet is
       * lost on the wire. The browser will NACK it and it will usually be
       * retransmitted from the ring, so this is a latency cost rather than a
       * lost frame. Reported distinctly from other errno values so it is
       * identifiable in a capture, but aggregated: see
       * udp_socket_report_drop(). */
      udp_socket_report_drop(len);
      return -1;
    }

    ports_sleep_ms(UDP_SEND_ENOMEM_BACKOFF_MS);
  }

  return -1;
}

int udp_socket_recvfrom(UdpSocket* udp_socket, Address* addr, uint8_t* buf, int len) {
#if CONFIG_IPV6
  struct sockaddr_in6 sin6;
#endif
  struct sockaddr_in sin;
  struct sockaddr* sa;
  socklen_t sock_len;
  int ret;

  if (udp_socket->fd < 0) {
    LOGE("recvfrom before socket init");
    return -1;
  }

  switch (udp_socket->bind_addr.family) {
#if CONFIG_IPV6
    case AF_INET6:
      sin6.sin6_family = AF_INET6;
      sa = (struct sockaddr*)&sin6;
      sock_len = sizeof(struct sockaddr_in6);
      break;
#endif
    case AF_INET:
    default:
      sin.sin_family = AF_INET;
      sa = (struct sockaddr*)&sin;
      sock_len = sizeof(struct sockaddr_in);
      break;
  }

  if ((ret = recvfrom(udp_socket->fd, buf, len, 0, sa, &sock_len)) < 0) {
    LOGE("Failed to recvfrom: %s", strerror(errno));
    return -1;
  }

  if (addr) {
    switch (udp_socket->bind_addr.family) {
#if CONFIG_IPV6
      case AF_INET6:
        addr->family = AF_INET6;
        addr->port = htons(sin6.sin6_port);
        memcpy(&addr->sin6, &sin6, sizeof(struct sockaddr_in6));
        break;
#endif
      case AF_INET:
      default:
        addr->family = AF_INET;
        addr->port = htons(sin.sin_port);
        memcpy(&addr->sin, &sin, sizeof(struct sockaddr_in));
        break;
    }
  }

  return ret;
}

int tcp_socket_open(TcpSocket* tcp_socket, int family) {
  tcp_socket->bind_addr.family = family;
  switch (family) {
#if CONFIG_IPV6
    case AF_INET6:
      tcp_socket->fd = socket(AF_INET6, SOCK_STREAM, 0);
      break;
#endif
    case AF_INET:
    default:
      tcp_socket->fd = socket(AF_INET, SOCK_STREAM, 0);
      break;
  }

  if (tcp_socket->fd < 0) {
    LOGE("Failed to create socket");
    return -1;
  }
  return 0;
}

int tcp_socket_connect(TcpSocket* tcp_socket, Address* addr) {
  char addr_string[ADDRSTRLEN];
  int ret;
  struct sockaddr* sa;
  socklen_t sock_len;

  if (tcp_socket->fd < 0) {
    LOGE("Connect before socket init");
    return -1;
  }

  switch (addr->family) {
#if CONFIG_IPV6
    case AF_INET6:
      addr->sin6.sin6_family = AF_INET6;
      sa = (struct sockaddr*)&addr->sin6;
      sock_len = sizeof(struct sockaddr_in6);
      break;
#endif
    case AF_INET:
    default:
      addr->sin.sin_family = AF_INET;
      sa = (struct sockaddr*)&addr->sin;
      sock_len = sizeof(struct sockaddr_in);
      break;
  }

  addr_to_string(addr, addr_string, sizeof(addr_string));
  LOGI("Connecting to server: %s:%d", addr_string, addr->port);
  if ((ret = connect(tcp_socket->fd, sa, sock_len)) < 0) {
    LOGE("Failed to connect to server");
    return -1;
  }

  LOGI("Server is connected");
  return 0;
}

void tcp_socket_close(TcpSocket* tcp_socket) {
  if (tcp_socket->fd > 0) {
    close(tcp_socket->fd);
  }
}

int tcp_socket_send(TcpSocket* tcp_socket, const uint8_t* buf, int len) {
  int ret;

  if (tcp_socket->fd < 0) {
    LOGE("sendto before socket init");
    return -1;
  }

  ret = send(tcp_socket->fd, buf, len, 0);
  if (ret < 0) {
    LOGE("Failed to send: %s", strerror(errno));
    return -1;
  }
  return ret;
}

int tcp_socket_recv(TcpSocket* tcp_socket, uint8_t* buf, int len) {
  int ret;

  if (tcp_socket->fd < 0) {
    LOGE("recvfrom before socket init");
    return -1;
  }

  ret = recv(tcp_socket->fd, buf, len, 0);
  if (ret < 0) {
    LOGE("Failed to recv: %s", strerror(errno));
    return -1;
  }
  return ret;
}
