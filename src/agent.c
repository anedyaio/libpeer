#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

#include "agent.h"
#include "base64.h"
#include "ice.h"
#include "ports.h"
#include "socket.h"
#include "stun.h"
#include "utils.h"

#define AGENT_POLL_TIMEOUT 1
#define AGENT_CONNCHECK_MAX 1000
#define AGENT_CONNCHECK_PERIOD 100
#define AGENT_STUN_RECV_MAXTIMES 1000

/* Every connectivity-check iteration blocks ~AGENT_POLL_TIMEOUT ms inside
 * select(), so these counts are roughly milliseconds — but only roughly, since
 * a busy CPU stretches them. They bound how long a single pair is tried before
 * moving to the next, not how long ICE runs overall; that is a wall clock
 * deadline (AGENT_ICE_TIMEOUT_MS) so it cannot drift with load.
 *
 * Keep these short. Cycling the whole list quickly and repeatedly beats giving
 * any one pair a long uninterrupted turn: the peer typically becomes reachable
 * partway through, and a short cycle finds that within seconds. */
#define AGENT_CONNCHECK_MAX_RELAY 1500

/* Total wall clock budget for connectivity checks.
 *
 * The device used to give up after ~12 s of iteration counting, which it spent
 * mostly before the peer was even listening: it starts checking the instant it
 * publishes its answer, and the answer still has to cross MQTT, get polled by
 * the browser, be applied, and have TURN permissions installed for our
 * candidates before a single check can come back. On a slow uplink (a phone
 * tether, say) that easily costs 5-10 s. Quitting first is also actively
 * harmful, because publishing "failure" tears down the browser's attempt while
 * it is still trying. The browser's own watchdog waits 20 s; outlast it. */
#define AGENT_ICE_TIMEOUT_MS 25000

#define AGENT_TURN_TIMEOUT_MS 1000
#define AGENT_TURN_SETUP_ATTEMPTS 3
#define AGENT_TURN_CHANNEL_NUM 0x4000

/* Allocation refresh. RFC 5766 §2.2's default allocation lifetime is 600s;
 * request that explicitly on every Refresh rather than trusting whatever the
 * server originally granted, so our own expiry bookkeeping stays simple
 * regardless of what that was.
 *
 * MARGIN is how much lifetime must remain before we bother refreshing — checked
 * on essentially every agent_recv() call, so it just needs to be bigger than one
 * check interval, not tightly tuned. RETRY throttles re-attempts after a failed
 * Refresh so a persistently unreachable TURN server doesn't turn the RTP
 * forwarding loop into a busy-retry (each attempt blocks up to ~2s). */
#define AGENT_TURN_REFRESH_LIFETIME_SEC 600
#define AGENT_TURN_REFRESH_MARGIN_MS (120 * 1000)
#define AGENT_TURN_REFRESH_RETRY_MS (5 * 1000)

void agent_clear_candidates(Agent* agent) {
  agent->local_candidates_count = 0;
  agent->remote_candidates_count = 0;
  agent->candidate_pairs_num = 0;
  agent->ice_round = 0;
  agent->ice_start_time = 0;
  agent->rx_total = 0;
  agent->rx_channel_data = 0;
  agent->rx_indication = 0;
  agent->rx_binding_req = 0;
  agent->rx_binding_resp = 0;
  agent->rx_integrity_fail = 0;
  agent->rx_wrong_source = 0;
#if CONFIG_TURN_RELAY
  agent->turn_channel_bound = 0;
  agent->turn_channel_num = 0;
  agent->turn_setup_attempts = 0;
  agent->turn_allocation_expiry = 0;
  agent->turn_next_refresh_attempt = 0;
#endif
}

int agent_create(Agent* agent) {
  int ret;
  if ((ret = udp_socket_open(&agent->udp_sockets[0], AF_INET, 0)) < 0) {
    LOGE("Failed to create UDP socket.");
    return ret;
  }
  LOGI("create IPv4 UDP socket: %d", agent->udp_sockets[0].fd);

#if CONFIG_IPV6
  if ((ret = udp_socket_open(&agent->udp_sockets[1], AF_INET6, 0)) < 0) {
    LOGE("Failed to create IPv6 UDP socket.");
    return ret;
  }
  LOGI("create IPv6 UDP socket: %d", agent->udp_sockets[1].fd);
#endif

  agent_clear_candidates(agent);
  memset(agent->remote_ufrag, 0, sizeof(agent->remote_ufrag));
  memset(agent->remote_upwd, 0, sizeof(agent->remote_upwd));
  return 0;
}

void agent_destroy(Agent* agent) {
  if (agent->udp_sockets[0].fd > 0) {
    udp_socket_close(&agent->udp_sockets[0]);
  }

#if CONFIG_IPV6
  if (agent->udp_sockets[1].fd > 0) {
    udp_socket_close(&agent->udp_sockets[1]);
  }
#endif
}

static int agent_socket_recv(Agent* agent, Address* addr, uint8_t* buf, int len) {
  int ret = -1;
  int i = 0;
  int maxfd = -1;
  fd_set rfds;
  struct timeval tv;
  int addr_type[] = { AF_INET,
#if CONFIG_IPV6
                      AF_INET6,
#endif
  };

  tv.tv_sec = 0;
  tv.tv_usec = AGENT_POLL_TIMEOUT * 1000;
  FD_ZERO(&rfds);

  for (i = 0; i < sizeof(addr_type) / sizeof(addr_type[0]); i++) {
    if (agent->udp_sockets[i].fd > maxfd) {
      maxfd = agent->udp_sockets[i].fd;
    }
    if (agent->udp_sockets[i].fd >= 0) {
      FD_SET(agent->udp_sockets[i].fd, &rfds);
    }
  }

  ret = select(maxfd + 1, &rfds, NULL, NULL, &tv);
  if (ret < 0) {
    LOGE("select error");
  } else if (ret == 0) {
    // timeout
  } else {
    for (i = 0; i < 2; i++) {
      if (FD_ISSET(agent->udp_sockets[i].fd, &rfds)) {
        memset(buf, 0, len);
        ret = udp_socket_recvfrom(&agent->udp_sockets[i], addr, buf, len);
        break;
      }
    }
  }

  return ret;
}

static int agent_socket_recv_attempts(Agent* agent, Address* addr, uint8_t* buf, int len, int maxtimes) {
  int ret = -1;
  int i = 0;
  for (i = 0; i < maxtimes; i++) {
    if ((ret = agent_socket_recv(agent, addr, buf, len)) != 0) {
      break;
    }
  }
  return ret;
}

/* Waits for a STUN response of the given method, discarding anything else, and
 * leaves the parsed result in msg (the caller must not parse it again).
 *
 * Gathering sends a STUN Binding request (for srflx) and a TURN Allocate to the
 * same server address back to back, so a late Binding response routinely lands
 * while the Allocate is being awaited. Accepting the first datagram let that
 * response masquerade as the Allocate reply, which failed TURN gathering with a
 * bogus "expected 401 challenge" and cost us the relay candidate entirely. */
static int agent_recv_stun_method(Agent* agent, StunMessage* msg, StunMethod method, int maxtimes) {
  int i, ret;

  for (i = 0; i < maxtimes; i++) {
    ret = agent_socket_recv(agent, NULL, msg->buf, sizeof(msg->buf));
    if (ret <= 0 || stun_probe(msg->buf, ret) != 0) {
      continue;
    }

    msg->size = ret;
    stun_parse_msg_buf(msg);
    if (msg->stunmethod == method) {
      return ret;
    }
    LOGD("Discarding STUN method %d while awaiting method %d", (int)msg->stunmethod, (int)method);
  }
  return -1;
}

static int agent_socket_send(Agent* agent, Address* addr, const uint8_t* buf, int len) {
  switch (addr->family) {
    case AF_INET6:
      return udp_socket_sendto(&agent->udp_sockets[1], addr, buf, len);
    case AF_INET:
    default:
      return udp_socket_sendto(&agent->udp_sockets[0], addr, buf, len);
  }
  return -1;
}

static int agent_create_host_addr(Agent* agent) {
  int i, j;
  const char* iface_prefx[] = {CONFIG_IFACE_PREFIX};
  IceCandidate* ice_candidate;
  int addr_type[] = { AF_INET,
#if CONFIG_IPV6
                      AF_INET6,
#endif
  };

  for (i = 0; i < sizeof(addr_type) / sizeof(addr_type[0]); i++) {
    for (j = 0; j < sizeof(iface_prefx) / sizeof(iface_prefx[0]); j++) {
      ice_candidate = agent->local_candidates + agent->local_candidates_count;
      // only copy port and family to addr of ice candidate
      ice_candidate_create(ice_candidate, agent->local_candidates_count, ICE_CANDIDATE_TYPE_HOST,
                           &agent->udp_sockets[i].bind_addr);
      // if resolve host addr, add to local candidate
      if (ports_get_host_addr(&ice_candidate->addr, iface_prefx[j])) {
        agent->local_candidates_count++;
      }
    }
  }

  return 0;
}

static int agent_create_stun_addr(Agent* agent, Address* serv_addr) {
  int ret = -1;
  Address bind_addr;
  StunMessage send_msg;
  StunMessage recv_msg;
  memset(&send_msg, 0, sizeof(send_msg));
  memset(&recv_msg, 0, sizeof(recv_msg));

  stun_msg_create(&send_msg, STUN_CLASS_REQUEST | STUN_METHOD_BINDING);

  ret = agent_socket_send(agent, serv_addr, send_msg.buf, send_msg.size);

  if (ret == -1) {
    LOGE("Failed to send STUN Binding Request.");
    return ret;
  }

  ret = agent_socket_recv_attempts(agent, NULL, recv_msg.buf, sizeof(recv_msg.buf), AGENT_STUN_RECV_MAXTIMES);
  if (ret <= 0) {
    LOGE("Failed to receive STUN Binding Response (ret=%d, after %d attempts).", ret, AGENT_STUN_RECV_MAXTIMES);
    return ret;
  }

  stun_parse_msg_buf(&recv_msg);
  memcpy(&bind_addr, &recv_msg.mapped_addr, sizeof(Address));
  IceCandidate* ice_candidate = agent->local_candidates + agent->local_candidates_count++;
  ice_candidate_create(ice_candidate, agent->local_candidates_count, ICE_CANDIDATE_TYPE_SRFLX, &bind_addr);
  return ret;
}

static int agent_create_turn_addr(Agent* agent, Address* serv_addr, const char* username, const char* credential) {
  int ret = -1;
  uint32_t attr = ntohl(0x11000000);
  Address turn_addr;
  StunMessage send_msg;
  StunMessage recv_msg;
  int retry;

  memset(&recv_msg, 0, sizeof(recv_msg));
  memset(&send_msg, 0, sizeof(send_msg));

  /* Step 1: unauthenticated Allocate to solicit the server's 401+nonce+realm */
  stun_msg_create(&send_msg, STUN_METHOD_ALLOCATE);
  stun_msg_write_attr(&send_msg, STUN_ATTR_TYPE_REQUESTED_TRANSPORT, sizeof(attr), (char*)&attr);
  stun_msg_write_attr(&send_msg, STUN_ATTR_TYPE_USERNAME, strlen(username), (char*)username);

  ret = agent_socket_send(agent, serv_addr, send_msg.buf, send_msg.size);
  if (ret < 0) {
    LOGE("TURN: failed to send initial Allocate.");
    return -1;
  }

  ret = agent_recv_stun_method(agent, &recv_msg, STUN_METHOD_ALLOCATE, AGENT_STUN_RECV_MAXTIMES);
  if (ret <= 0) {
    LOGE("TURN: no response to initial Allocate (ret=%d).", ret);
    return ret;
  }

  if (recv_msg.stunclass != STUN_CLASS_ERROR || recv_msg.stunmethod != STUN_METHOD_ALLOCATE) {
    LOGE("TURN Allocate: expected 401 challenge, got class=%d method=%d",
         (int)recv_msg.stunclass, (int)recv_msg.stunmethod);
    return -1;
  }

  /* Step 2: authenticated Allocate, with one retry if the server returns 438
   * Stale Nonce (the nonce was replaced between the 401 and our request). */
  for (retry = 0; retry < 2; retry++) {
    memset(&send_msg, 0, sizeof(send_msg));
    stun_msg_create(&send_msg, STUN_METHOD_ALLOCATE);
    stun_msg_write_attr(&send_msg, STUN_ATTR_TYPE_REQUESTED_TRANSPORT, sizeof(attr), (char*)&attr);
    stun_msg_write_attr(&send_msg, STUN_ATTR_TYPE_USERNAME, strlen(username), (char*)username);
    stun_msg_write_attr(&send_msg, STUN_ATTR_TYPE_NONCE, strlen(recv_msg.nonce), recv_msg.nonce);
    stun_msg_write_attr(&send_msg, STUN_ATTR_TYPE_REALM, strlen(recv_msg.realm), recv_msg.realm);
    stun_msg_finish(&send_msg, STUN_CREDENTIAL_LONG_TERM, credential, strlen(credential));

    ret = agent_socket_send(agent, serv_addr, send_msg.buf, send_msg.size);
    if (ret < 0) {
      LOGE("TURN: failed to send authenticated Allocate (retry=%d).", retry);
      return -1;
    }

    ret = agent_recv_stun_method(agent, &recv_msg, STUN_METHOD_ALLOCATE, AGENT_STUN_RECV_MAXTIMES);
    if (ret <= 0) {
      LOGE("TURN: no response to authenticated Allocate (ret=%d, retry=%d).", ret, retry);
      return ret;
    }

    if (recv_msg.stunclass == STUN_CLASS_RESPONSE && recv_msg.stunmethod == STUN_METHOD_ALLOCATE) {
      break;  /* success */
    }

    /* 438 Stale Nonce: server supplied a fresh nonce in recv_msg.nonce — retry once */
    if (recv_msg.stunclass == STUN_CLASS_ERROR && recv_msg.error_code == 438 && retry == 0) {
      LOGI("TURN Allocate: 438 Stale Nonce, retrying with fresh nonce.");
      continue;
    }

    LOGE("TURN Allocate: error %d (class=%d method=%d, retry=%d).",
         (int)recv_msg.error_code, (int)recv_msg.stunclass, (int)recv_msg.stunmethod, retry);
    return -1;
  }

  if (recv_msg.stunclass != STUN_CLASS_RESPONSE || recv_msg.stunmethod != STUN_METHOD_ALLOCATE) {
    LOGE("TURN Allocate: still failing after retries (class=%d error=%d).",
         (int)recv_msg.stunclass, (int)recv_msg.error_code);
    return -1;
  }

  /* Guard: success response MUST include XOR-RELAYED-ADDRESS (RFC 5766 §6.3).
   * If family is 0 the attribute was missing and we would add a 0.0.0.0
   * candidate that can never pair with anything. */
  memcpy(&turn_addr, &recv_msg.relayed_addr, sizeof(Address));
  if (turn_addr.family == 0) {
    LOGE("TURN Allocate: success response missing XOR-RELAYED-ADDRESS.");
    return -1;
  }

  IceCandidate* ice_candidate = agent->local_candidates + agent->local_candidates_count++;
  ice_candidate_create(ice_candidate, agent->local_candidates_count, ICE_CANDIDATE_TYPE_RELAY, &turn_addr);

#if CONFIG_TURN_RELAY
  /* Save everything needed for ChannelBind/CreatePermission later.
   * recv_msg.realm and recv_msg.nonce still hold the challenge values (the
   * Allocate success response per RFC 5766 §6.3 does not include them, so the
   * fields keep whatever the last error response wrote). */
  memcpy(&agent->turn_serv_addr, serv_addr, sizeof(Address));
  snprintf(agent->turn_relay_user,  sizeof(agent->turn_relay_user),  "%s", username);
  snprintf(agent->turn_relay_pwd,   sizeof(agent->turn_relay_pwd),   "%s", credential);
  snprintf(agent->turn_relay_realm, sizeof(agent->turn_relay_realm), "%s", recv_msg.realm);
  snprintf(agent->turn_relay_nonce, sizeof(agent->turn_relay_nonce), "%s", recv_msg.nonce);
  agent->turn_channel_bound = 0;
  agent->turn_channel_num   = 0;

  /* Granted lifetime was previously parsed and discarded (see stun.c) — never
   * captured anywhere, so nothing could know when to refresh. Default to the
   * RFC 5766 §2.2 value only for the pathological case of a server omitting
   * LIFETIME from a success response entirely; a compliant one always sends it. */
  {
    uint32_t granted = recv_msg.lifetime ? recv_msg.lifetime : 600;
    agent->turn_allocation_expiry = ports_get_epoch_time() + (uint64_t)granted * 1000;
    agent->turn_next_refresh_attempt = 0;
    LOGI("TURN Allocate: granted lifetime %u s", granted);
  }

  LOGI("TURN relay allocated: saved serv_addr, user=%s realm=%s for ChannelBind.",
       agent->turn_relay_user, agent->turn_relay_realm);
#endif

  return ret;
}

void agent_gather_candidate(Agent* agent, const char* urls, const char* username, const char* credential) {
  char* pos;
  int port;
  char hostname[64];
  char addr_string[ADDRSTRLEN];
  int i;
  int addr_type[1] = {AF_INET};  // ipv6 no need stun
  Address resolved_addr;
  memset(hostname, 0, sizeof(hostname));

  if (urls == NULL) {
    agent_create_host_addr(agent);
    return;
  }

  if ((pos = strstr(urls + 5, ":")) == NULL) {
    LOGE("Invalid URL");
    return;
  }

  port = atoi(pos + 1);
  if (port <= 0) {
    LOGE("Cannot parse port");
    return;
  }

  snprintf(hostname, pos - urls - 5 + 1, "%s", urls + 5);

  for (i = 0; i < sizeof(addr_type) / sizeof(addr_type[0]); i++) {
    if (ports_resolve_addr(hostname, &resolved_addr) == 0) {
      addr_set_port(&resolved_addr, port);
      addr_to_string(&resolved_addr, addr_string, sizeof(addr_string));
      LOGI("Resolved stun/turn server %s:%d", addr_string, port);

      if (strncmp(urls, "stun:", 5) == 0) {
        LOGD("Create stun addr");
        agent_create_stun_addr(agent, &resolved_addr);
      } else if (strncmp(urls, "turn:", 5) == 0) {
        LOGD("Create turn addr");
        agent_create_turn_addr(agent, &resolved_addr, username, credential);
      }
    } else {
      /* Previously silent — if DNS resolution of the STUN/TURN hostname
       * itself fails, agent_create_stun_addr/agent_create_turn_addr are
       * never even called, with no indication why gathering came up
       * empty. */
      LOGE("Failed to resolve stun/turn server hostname: %s", hostname);
    }
  }
}

void agent_create_ice_credential(Agent* agent) {
  memset(agent->local_ufrag, 0, sizeof(agent->local_ufrag));
  memset(agent->local_upwd, 0, sizeof(agent->local_upwd));

  utils_random_string(agent->local_ufrag, 4);
  utils_random_string(agent->local_upwd, 24);
}

void agent_get_local_description(Agent* agent, char* description, int length) {
  for (int i = 0; i < agent->local_candidates_count; i++) {
    ice_candidate_to_description(&agent->local_candidates[i], description + strlen(description), length - strlen(description));
  }

  // remove last \n
  description[strlen(description)] = '\0';
  /* At LOGI, not LOGD: this is exactly what the peer receives in our answer, so
   * it is the first thing to check when the peer never sends us anything. */
  LOGI("local candidates advertised:\n%s", description);
}

#if CONFIG_TURN_RELAY

/* Defined further down; the TURN request driver below has to hand off ICE
 * traffic that lands while it is waiting for a TURN response. */
static void agent_create_binding_response(Agent* agent, StunMessage* msg, Address* addr);
void agent_process_stun_request(Agent* agent, StunMessage* stun_msg, Address* addr);
void agent_process_stun_response(Agent* agent, StunMessage* stun_msg, const Address* src);
static int agent_turn_send_channel_data(Agent* agent, const uint8_t* buf, int len);
static int agent_turn_handle_channel_data(Agent* agent, uint8_t* buf, int len);

/* Handles an ICE Binding packet that the TURN server relayed to us, already
 * unwrapped out of its ChannelData frame or Data indication. Always consumes
 * the packet (returns 0). */
static int agent_turn_handle_relayed_stun(Agent* agent, uint8_t* buf, int len) {
  StunMessage stun_msg;

  if (len > (int)sizeof(stun_msg.buf)) {
    LOGE("TURN: relayed STUN message too large for parse buffer (%d bytes)", len);
    return 0;
  }

  memset(&stun_msg, 0, sizeof(stun_msg));
  memcpy(stun_msg.buf, buf, len);
  stun_msg.size = len;
  stun_parse_msg_buf(&stun_msg);

  switch (stun_msg.stunclass) {
    case STUN_CLASS_REQUEST:
      if (stun_msg.stunmethod == STUN_METHOD_BINDING &&
          stun_msg_is_valid(stun_msg.buf, stun_msg.size, agent->local_upwd) == 0) {
        StunMessage resp;
        StunHeader* hdr = (StunHeader*)stun_msg.buf;

        if (!agent->turn_channel_bound) {
          /* No channel to answer on yet. Our own outbound checks still drive
           * the pair to SUCCEEDED, so this is not fatal. */
          LOGD("TURN: relayed Binding request before ChannelBind, not answering");
          break;
        }
        memcpy(agent->transaction_id, hdr->transaction_id, sizeof(agent->transaction_id));
        /* The response has to go back out through the same channel: the packet
         * appears to come from the TURN server, so answering its source address
         * with a plain datagram just lands on the TURN server's control port
         * and is discarded. */
        agent_create_binding_response(agent, &resp, &agent->turn_channel_peer);
        agent_turn_send_channel_data(agent, resp.buf, resp.size);
        agent->binding_request_time = ports_get_epoch_time();
      }
      break;
    case STUN_CLASS_RESPONSE:
      /* Relayed: the datagram's source is the TURN server, so the peer address
       * the symmetry check needs is the one bound to the channel. */
      agent_process_stun_response(agent, &stun_msg, &agent->turn_channel_peer);
      break;
    default:
      break;
  }
  return 0;
}

/* Unwraps a TURN ChannelData frame in place. Returns the payload length when
 * the payload is media the caller should process, or 0 when the frame was
 * consumed internally (ICE traffic) or was unusable. */
static int agent_turn_handle_channel_data(Agent* agent, uint8_t* buf, int len) {
  uint16_t chan, data_len;

  if (len < 4) {
    LOGE("TURN: ChannelData frame too short (%d bytes)", len);
    return 0;
  }

  chan = ((uint16_t)buf[0] << 8) | buf[1];
  data_len = ((uint16_t)buf[2] << 8) | buf[3];

  if (!agent->turn_channel_bound || chan != agent->turn_channel_num) {
    LOGW("TURN: ChannelData on unexpected channel 0x%04x (bound=%d num=0x%04x)", (int)chan,
         agent->turn_channel_bound, (int)agent->turn_channel_num);
    return 0;
  }
  if (data_len > (uint16_t)(len - 4)) {
    LOGE("TURN: ChannelData claimed length %d > frame body %d", (int)data_len, len - 4);
    return 0;
  }

  agent->rx_channel_data++;
  memmove(buf, buf + 4, data_len);

  if (data_len >= sizeof(StunHeader) && stun_probe(buf, data_len) == 0) {
    return agent_turn_handle_relayed_stun(agent, buf, data_len);
  }
  return (int)data_len;
}

/* Locates the DATA attribute of a TURN Data indication by walking the message
 * in place. Returns its length and sets *off to its offset within buf, else -1.
 *
 * Walking it in place rather than going through stun_parse_msg_buf() is
 * deliberate: StunMessage.buf is STUN_ATTR_BUF_SIZE (256) bytes, so an
 * indication carrying a relayed 1200-byte media packet would overrun it.
 *
 * Indications matter because the TURN server wraps everything the peer sends
 * this way until our ChannelBind is installed, and they were previously
 * dropped by the default case of the class switch in agent_recv() — so the
 * browser's opening ICE checks were never seen at all. */
static int agent_turn_indication_data(const uint8_t* buf, int len, int* off) {
  int pos = sizeof(StunHeader);
  int msg_len = (int)ntohs(((const StunHeader*)buf)->length) + (int)sizeof(StunHeader);

  if (msg_len > len) {
    msg_len = len;
  }

  while (pos + 4 <= msg_len) {
    uint16_t atype = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
    uint16_t alen = ((uint16_t)buf[pos + 2] << 8) | buf[pos + 3];

    if (pos + 4 + (int)alen > msg_len) {
      break;
    }
    if (atype == STUN_ATTR_TYPE_DATA) {
      *off = pos + 4;
      return (int)alen;
    }
    pos += 4 + (((int)alen + 3) & ~3);
  }
  return -1;
}

/* Waits for the response that carries req's transaction ID and the given
 * method, for up to timeout_ms (each poll burns ~AGENT_POLL_TIMEOUT ms).
 *
 * The previous implementation took the first datagram that arrived and assumed
 * it was the answer. It very often is not: while a TURN transaction runs, the
 * browser is sending ICE Binding requests continuously, so the "response" was
 * routinely somebody else's packet. That failed the TURN transaction *and*
 * destroyed the ICE check that got swallowed. Anything that is not our response
 * is dispatched through the normal paths instead of being discarded.
 *
 * Returns 0 with resp populated, or -1 on timeout. */
static int agent_turn_await(Agent* agent, const StunMessage* req, StunMethod method,
                            StunMessage* resp, int timeout_ms) {
  /* Static, not on the stack: this sits underneath agent_connectivity_check's
   * own 1400-byte buffer plus two StunMessages, which together would put ~4.5 KB
   * on a FreeRTOS task stack. Single WebRTC task, so not re-entrant — same
   * rationale as s_channel_frame below. */
  static uint8_t s_await_buf[CONFIG_MTU];
  uint8_t* buf = s_await_buf;
  const uint32_t* req_tid = ((const StunHeader*)req->buf)->transaction_id;
  Address from;
  int i;

  for (i = 0; i < timeout_ms; i++) {
    int n = agent_socket_recv(agent, &from, buf, CONFIG_MTU);
    if (n <= 0) {
      continue;
    }

    if ((buf[0] & 0xC0) == 0x40) {
      agent_turn_handle_channel_data(agent, buf, n);
      continue;
    }

    if (stun_probe(buf, n) != 0 || n > (int)sizeof(resp->buf)) {
      continue;
    }

    memset(resp, 0, sizeof(*resp));
    memcpy(resp->buf, buf, n);
    resp->size = n;
    stun_parse_msg_buf(resp);

    if (resp->stunmethod == method &&
        memcmp(((const StunHeader*)resp->buf)->transaction_id, req_tid,
               sizeof(((StunHeader*)0)->transaction_id)) == 0) {
      return 0;
    }

    switch (resp->stunclass) {
      case STUN_CLASS_REQUEST:
        agent_process_stun_request(agent, resp, &from);
        break;
      case STUN_CLASS_RESPONSE:
        agent_process_stun_response(agent, resp, &from);
        break;
      default:
        break;
    }
  }
  return -1;
}

/* Builds a CreatePermission or ChannelBind request against the currently
 * cached nonce. Rebuilt from scratch on every attempt because a 438 retry needs
 * both a fresh nonce and a fresh transaction ID. */
static void agent_turn_build(Agent* agent, StunMessage* msg, StunMethod method,
                             Address* peer_addr, uint16_t channel_num) {
  uint8_t mask[16];
  char xor_peer[20];
  char chan_attr[4];
  char lifetime_attr[4];
  int xor_len;

  memset(msg, 0, sizeof(*msg));
  stun_msg_create(msg, STUN_CLASS_REQUEST | method);

  if (method == STUN_METHOD_CHANNELBIND) {
    /* CHANNEL-NUMBER: [channel (2 BE)][RFFU (2 bytes, zero)] */
    chan_attr[0] = (channel_num >> 8) & 0xFF;
    chan_attr[1] = channel_num & 0xFF;
    chan_attr[2] = 0;
    chan_attr[3] = 0;
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_CHANNEL_NUMBER, 4, chan_attr);
  }

  if (method == STUN_METHOD_REFRESH) {
    /* Refresh has no peer — it targets the allocation itself — and asks for a
     * fixed lifetime rather than whatever the server originally granted, so
     * our own expiry bookkeeping stays simple regardless of what that was. */
    uint32_t lifetime_be = htonl(AGENT_TURN_REFRESH_LIFETIME_SEC);
    memcpy(lifetime_attr, &lifetime_be, 4);
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_LIFETIME, 4, lifetime_attr);
  } else {
    /* XOR mask: magic cookie (network order) followed by the transaction ID */
    *((uint32_t*)mask) = htonl(MAGIC_COOKIE);
    memcpy(mask + 4, ((StunHeader*)msg->buf)->transaction_id, 12);
    xor_len = stun_set_mapped_address(xor_peer, mask, peer_addr);
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_XOR_PEER_ADDRESS, xor_len, xor_peer);
  }

  stun_msg_write_attr(msg, STUN_ATTR_TYPE_USERNAME, strlen(agent->turn_relay_user), agent->turn_relay_user);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_NONCE, strlen(agent->turn_relay_nonce), agent->turn_relay_nonce);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_REALM, strlen(agent->turn_relay_realm), agent->turn_relay_realm);
  stun_msg_finish(msg, STUN_CREDENTIAL_LONG_TERM, agent->turn_relay_pwd, strlen(agent->turn_relay_pwd));
}

/* Runs one authenticated TURN transaction, retrying once with the server's
 * fresh nonce on 438 Stale Nonce.
 *
 * The nonce cached at Allocate time is routinely stale by the time ICE reaches
 * CreatePermission — TURN servers rotate nonces aggressively — and the previous
 * code treated that rotation as a permanent failure. */
static int agent_turn_transact(Agent* agent, StunMethod method, Address* peer_addr,
                               uint16_t channel_num, const char* what, StunMessage* out_resp) {
  StunMessage req, resp;
  int attempt;

  for (attempt = 0; attempt < 2; attempt++) {
    agent_turn_build(agent, &req, method, peer_addr, channel_num);

    if (agent_socket_send(agent, &agent->turn_serv_addr, req.buf, req.size) < 0) {
      LOGE("TURN %s: send failed", what);
      return -1;
    }

    memset(&resp, 0, sizeof(resp));
    if (agent_turn_await(agent, &req, method, &resp, AGENT_TURN_TIMEOUT_MS) < 0) {
      LOGE("TURN %s: no matching response within %d ms", what, AGENT_TURN_TIMEOUT_MS);
      return -1;
    }

    if (resp.stunclass == STUN_CLASS_RESPONSE) {
      LOGI("TURN %s: success", what);
      if (out_resp) {
        *out_resp = resp;
      }
      return 0;
    }

    if (resp.stunclass == STUN_CLASS_ERROR && resp.error_code == 438 && attempt == 0) {
      LOGI("TURN %s: 438 Stale Nonce, retrying with the fresh nonce", what);
      snprintf(agent->turn_relay_nonce, sizeof(agent->turn_relay_nonce), "%s", resp.nonce);
      if (resp.realm[0] != '\0') {
        snprintf(agent->turn_relay_realm, sizeof(agent->turn_relay_realm), "%s", resp.realm);
      }
      continue;
    }

    LOGE("TURN %s: error %d (class=%d)", what, (int)resp.error_code, (int)resp.stunclass);
    return -1;
  }
  return -1;
}

static int agent_turn_create_permission(Agent* agent, Address* peer_addr) {
  return agent_turn_transact(agent, STUN_METHOD_CREATEPERMISSION, peer_addr, 0, "CreatePermission", NULL);
}

static int agent_turn_channel_bind(Agent* agent, Address* peer_addr) {
  if (agent_turn_transact(agent, STUN_METHOD_CHANNELBIND, peer_addr,
                          AGENT_TURN_CHANNEL_NUM, "ChannelBind", NULL) < 0) {
    return -1;
  }

  agent->turn_channel_num = AGENT_TURN_CHANNEL_NUM;
  agent->turn_channel_peer = *peer_addr;
  agent->turn_channel_bound = 1;
  LOGI("TURN ChannelBind: channel 0x%04x bound", AGENT_TURN_CHANNEL_NUM);
  return 0;
}

/* Wraps data in a TURN ChannelData frame and sends it to the TURN server.
 * Frame: [channel (2 BE)][length (2 BE)][data][0-pad to 4-byte boundary] */
static int agent_turn_send_channel_data(Agent* agent, const uint8_t* buf, int len) {
  /* Static buffer: this runs in a single WebRTC task, not re-entrant.
   * 4-byte header + up to CONFIG_MTU payload + up to 3 padding bytes. */
  static uint8_t s_channel_frame[4 + CONFIG_MTU + 3];
  int padded = (len + 3) & ~3;

  if (len <= 0 || len > CONFIG_MTU) {
    LOGE("TURN ChannelData: invalid length %d", len);
    return -1;
  }
  if (!agent->turn_channel_bound) {
    LOGE("TURN ChannelData: no channel bound");
    return -1;
  }

  s_channel_frame[0] = (agent->turn_channel_num >> 8) & 0xFF;
  s_channel_frame[1] = agent->turn_channel_num & 0xFF;
  s_channel_frame[2] = (len >> 8) & 0xFF;
  s_channel_frame[3] = len & 0xFF;
  memcpy(s_channel_frame + 4, buf, len);
  if (padded > len) {
    memset(s_channel_frame + 4 + len, 0, padded - len);
  }

  return agent_socket_send(agent, &agent->turn_serv_addr, s_channel_frame, 4 + padded);
}

/* Keeps the TURN allocation itself alive for as long as the relay pair is
 * actually carrying media.
 *
 * CreatePermission and ChannelBind get refreshed for free by ongoing
 * ChannelData traffic (RFC 5766 §11 — any Send/ChannelData through the
 * channel resets both timers). The allocation's own lifetime is a separate,
 * server-enforced timer (RFC 5766 §2.2, 600s default) that ONLY an explicit
 * Refresh extends. Nothing sent one before this: a session that outlived
 * whatever the server granted would have the server silently tear the
 * allocation down mid-stream — media just stops, both ends eventually hit
 * their own consent/keepalive timeouts, and nothing in either log says why.
 *
 * Called from agent_recv() so it runs on every pass through the receive loop
 * during PEER_CONNECTION_COMPLETED, not just during the initial connectivity
 * checks — that's the state a long-lived stream actually spends its time in. */
static void agent_turn_maybe_refresh_allocation(Agent* agent) {
  StunMessage resp;
  uint64_t now;

  if (agent->turn_allocation_expiry == 0) {
    return;  /* no allocation (or Allocate never succeeded) */
  }
  if (!agent->selected_pair || agent->selected_pair->local->type != ICE_CANDIDATE_TYPE_RELAY) {
    return;  /* a relay candidate was gathered but isn't the pair carrying media */
  }

  now = ports_get_epoch_time();
  if (now < agent->turn_next_refresh_attempt) {
    return;  /* backing off after a recent failed attempt */
  }
  if (agent->turn_allocation_expiry > now + AGENT_TURN_REFRESH_MARGIN_MS) {
    return;  /* not due yet */
  }

  /* Set the retry throttle before attempting, not after: agent_turn_transact
   * blocks for up to ~2 * AGENT_TURN_TIMEOUT_MS, and if the server is simply
   * unreachable we want the NEXT check to back off too, not immediately
   * re-block the RTP forwarding loop for another 2s. */
  agent->turn_next_refresh_attempt = now + AGENT_TURN_REFRESH_RETRY_MS;

  memset(&resp, 0, sizeof(resp));
  if (agent_turn_transact(agent, STUN_METHOD_REFRESH, NULL, 0, "Refresh", &resp) < 0) {
    LOGE("TURN Refresh failed, retrying in %d ms (allocation expires in %lld ms)",
         AGENT_TURN_REFRESH_RETRY_MS, (long long)(agent->turn_allocation_expiry - now));
    return;
  }

  {
    uint32_t granted = resp.lifetime ? resp.lifetime : AGENT_TURN_REFRESH_LIFETIME_SEC;
    agent->turn_allocation_expiry = now + (uint64_t)granted * 1000;
    LOGI("TURN Refresh: allocation extended, granted %u s", granted);
  }
}

#endif /* CONFIG_TURN_RELAY */

int agent_send(Agent* agent, const uint8_t* buf, int len) {
#if CONFIG_TURN_RELAY
  if (agent->nominated_pair->local->type == ICE_CANDIDATE_TYPE_RELAY &&
      agent->turn_channel_bound) {
    return agent_turn_send_channel_data(agent, buf, len);
  }
#endif
  return agent_socket_send(agent, &agent->nominated_pair->remote->addr, buf, len);
}

static void agent_create_binding_response(Agent* agent, StunMessage* msg, Address* addr) {
  int size = 0;
  char username[584];
  char mapped_address[32];
  uint8_t mask[16];
  StunHeader* header;
  stun_msg_create(msg, STUN_CLASS_RESPONSE | STUN_METHOD_BINDING);
  header = (StunHeader*)msg->buf;
  memcpy(header->transaction_id, agent->transaction_id, sizeof(header->transaction_id));
  snprintf(username, sizeof(username), "%s:%s", agent->local_ufrag, agent->remote_ufrag);
  *((uint32_t*)mask) = htonl(MAGIC_COOKIE);
  memcpy(mask + 4, agent->transaction_id, sizeof(agent->transaction_id));
  size = stun_set_mapped_address(mapped_address, mask, addr);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, size, mapped_address);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_USERNAME, strlen(username), username);
  stun_msg_finish(msg, STUN_CREDENTIAL_SHORT_TERM, agent->local_upwd, strlen(agent->local_upwd));
}

static void agent_create_binding_request(Agent* agent, StunMessage* msg) {
  uint64_t tie_breaker = 0;  // always be controlled
  // send binding request
  stun_msg_create(msg, STUN_CLASS_REQUEST | STUN_METHOD_BINDING);
  char username[584];
  memset(username, 0, sizeof(username));
  snprintf(username, sizeof(username), "%s:%s", agent->remote_ufrag, agent->local_ufrag);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_USERNAME, strlen(username), username);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_PRIORITY, 4, (char*)&agent->nominated_pair->priority);
  if (agent->mode == AGENT_MODE_CONTROLLING) {
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_USE_CANDIDATE, 0, NULL);
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_ICE_CONTROLLING, 8, (char*)&tie_breaker);
  } else {
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_ICE_CONTROLLED, 8, (char*)&tie_breaker);
  }
  stun_msg_finish(msg, STUN_CREDENTIAL_SHORT_TERM, agent->remote_upwd, strlen(agent->remote_upwd));
}

void agent_process_stun_request(Agent* agent, StunMessage* stun_msg, Address* addr) {
  StunMessage msg;
  StunHeader* header;
  switch (stun_msg->stunmethod) {
    case STUN_METHOD_BINDING:
      agent->rx_binding_req++;
      if (stun_msg_is_valid(stun_msg->buf, stun_msg->size, agent->local_upwd) != 0) {
        /* The peer did reach us and we threw its check away: our local_upwd
         * disagrees with the ice-pwd we published in the answer. Silent before,
         * which made this indistinguishable from receiving nothing at all. */
        agent->rx_integrity_fail++;
        LOGW("ICE: Binding request failed MESSAGE-INTEGRITY against local_upwd");
      } else {
        header = (StunHeader*)stun_msg->buf;
        memcpy(agent->transaction_id, header->transaction_id, sizeof(header->transaction_id));
        agent_create_binding_response(agent, &msg, addr);
        agent_socket_send(agent, addr, msg.buf, msg.size);
        agent->binding_request_time = ports_get_epoch_time();
      }
      break;
    default:
      break;
  }
}

void agent_process_stun_response(Agent* agent, StunMessage* stun_msg, const Address* src) {
  switch (stun_msg->stunmethod) {
    case STUN_METHOD_BINDING:
      /* nominated_pair is NULL until the first pair is selected. A stray
       * Binding response can arrive before that — the STUN server's reply to
       * the srflx probe is still in flight while TURN Allocate runs against the
       * same address — and dereferencing it here crashed the device. */
      agent->rx_binding_resp++;
      if (agent->nominated_pair == NULL) {
        break;
      }

      if (stun_msg_is_valid(stun_msg->buf, stun_msg->size, agent->remote_upwd) != 0) {
        agent->rx_integrity_fail++;
        LOGW("ICE: Binding response failed MESSAGE-INTEGRITY against remote_upwd");
        break;
      }

      /* The response must come back from the address the request was sent to.
       * RFC 8445 7.2.5.2.1 requires a non-symmetric response to fail the check
       * rather than complete it.
       *
       * Without this, ANY valid Binding response completed whichever pair
       * happened to be nominated at the time. ICE credentials are per-session,
       * not per-candidate, so MESSAGE-INTEGRITY passes for a response arriving
       * over any path — the browser probes from all of its candidates at once,
       * and one of those replies would mark an entirely different, unreachable
       * pair SUCCEEDED. ICE then reported "connected" on a path that had never
       * carried a packet, and the DTLS handshake sent over it timed out with no
       * indication of why (mbedtls_ssl_handshake returning SSL_TIMEOUT, then
       * SSL_CONN_EOF on every retry). */
      if (src != NULL && addr_equal(src, &agent->nominated_pair->remote->addr) == 0) {
        char got[ADDRSTRLEN];
        char want[ADDRSTRLEN];
        addr_to_string(src, got, sizeof(got));
        addr_to_string(&agent->nominated_pair->remote->addr, want, sizeof(want));
        agent->rx_wrong_source++;
        LOGW("ICE: Binding response from %s:%d but nominated pair is %s:%d — ignoring",
             got, src->port, want, agent->nominated_pair->remote->addr.port);
        break;
      }

      agent->nominated_pair->state = ICE_CANDIDATE_STATE_SUCCEEDED;
      break;
    default:
      break;
  }
}

int agent_recv(Agent* agent, uint8_t* buf, int len) {
  int ret = -1;
  StunMessage stun_msg;
  Address addr;

#if CONFIG_TURN_RELAY
  /* Runs here rather than only in the connectivity-check path so the
   * allocation keeps getting refreshed for the entire lifetime of a stream,
   * including PEER_CONNECTION_COMPLETED — the state a long session actually
   * spends nearly all of its time in. Cheap no-op (two comparisons) on every
   * call except when a refresh is actually due. */
  agent_turn_maybe_refresh_allocation(agent);
#endif

  if ((ret = agent_socket_recv(agent, &addr, buf, len)) > 0) {
    agent->rx_total++;
#if CONFIG_TURN_RELAY
    /* ChannelData detection: TURN channel numbers are 0x4000-0x7FFF, so the
     * first byte is always 0x40-0x7F (top 2 bits = 01). STUN messages start
     * with 0x00-0x3F (top 2 bits = 00), so there is no ambiguity. */
    if ((buf[0] & 0xC0) == 0x40) {
      return agent_turn_handle_channel_data(agent, buf, ret);
    }
#endif /* CONFIG_TURN_RELAY */

    if (stun_probe(buf, ret) == 0) {
#if CONFIG_TURN_RELAY
      /* TURN Data indication. The server wraps everything the peer sends this
       * way until our ChannelBind is installed, so the browser's opening ICE
       * checks arrive here — the old code let them fall through to the class
       * switch below, where INDICATION hit the default case and was dropped. */
      if (ret >= (int)sizeof(StunHeader)) {
        uint16_t mtype = ntohs(((StunHeader*)buf)->type);

        if ((mtype & 0x000F) == STUN_METHOD_DATA && (mtype & STUN_CLASS_INDICATION)) {
          int off = 0;
          int dlen;

          agent->rx_indication++;
          dlen = agent_turn_indication_data(buf, ret, &off);

          if (dlen <= 0) {
            return 0;
          }
          memmove(buf, buf + off, dlen);
          if (dlen >= (int)sizeof(StunHeader) && stun_probe(buf, dlen) == 0) {
            return agent_turn_handle_relayed_stun(agent, buf, dlen);
          }
          return dlen;
        }
      }
#endif /* CONFIG_TURN_RELAY */

      /* StunMessage.buf is only STUN_ATTR_BUF_SIZE bytes while buf holds a full
       * MTU, so an oversized packet claiming to be STUN would smash the stack. */
      if (ret > (int)sizeof(stun_msg.buf)) {
        LOGE("STUN message too large for parse buffer (%d bytes)", ret);
        return 0;
      }

      memset(&stun_msg, 0, sizeof(stun_msg));
      memcpy(stun_msg.buf, buf, ret);
      stun_msg.size = ret;
      stun_parse_msg_buf(&stun_msg);
      switch (stun_msg.stunclass) {
        case STUN_CLASS_REQUEST:
          agent_process_stun_request(agent, &stun_msg, &addr);
          break;
        case STUN_CLASS_RESPONSE:
          agent_process_stun_response(agent, &stun_msg, &addr);
          break;
        case STUN_CLASS_ERROR:
          break;
        default:
          break;
      }
      ret = 0;
    }
  }
  return ret;
}

/* Finds the end of the current line, accepting either "\r\n" or a bare "\n"
 * terminator. Some SDP producers (e.g. a browser trimming payload size for a
 * constrained transport) strip the \r to save bytes, which a strict
 * strstr(start, "\r\n") search would never find, silently skipping every
 * a=ice-ufrag/a=ice-pwd/a=candidate line in the whole description. Returns a
 * pointer to the first character of the terminator (the \r if present, else
 * the \n), or NULL if there are no more line breaks. *next_line is set to
 * just past the terminator. */
static char* agent_find_line_end(char* start, char** next_line) {
  char* nl = strchr(start, '\n');
  if (!nl) {
    return NULL;
  }
  *next_line = nl + 1;
  return (nl > start && *(nl - 1) == '\r') ? nl - 1 : nl;
}

void agent_set_remote_description(Agent* agent, char* description) {
  /*
  a=ice-ufrag:Iexb
  a=ice-pwd:IexbSoY7JulyMbjKwISsG9
  a=candidate:1 1 UDP 1 36.231.28.50 38143 typ srflx
  */
  int i;

  LOGD("Set remote description:\n%s", description);

  char* line_start = description;
  char* line_end = NULL;
  char* next_line = NULL;

  while ((line_end = agent_find_line_end(line_start, &next_line)) != NULL) {
    /* Field lengths below are unbounded against the destination array sizes
     * (see peer_connection.c's pc_find_line_end callers for the same class
     * of bug, which did overflow in testing) — real ufrag/pwd values are
     * short, but don't trust that blindly. */
    if (strncmp(line_start, "a=ice-ufrag:", strlen("a=ice-ufrag:")) == 0) {
      size_t val_len = line_end - line_start - strlen("a=ice-ufrag:");
      if (val_len >= sizeof(agent->remote_ufrag)) {
        val_len = sizeof(agent->remote_ufrag) - 1;
      }
      strncpy(agent->remote_ufrag, line_start + strlen("a=ice-ufrag:"), val_len);
      agent->remote_ufrag[val_len] = '\0';

    } else if (strncmp(line_start, "a=ice-pwd:", strlen("a=ice-pwd:")) == 0) {
      size_t val_len = line_end - line_start - strlen("a=ice-pwd:");
      if (val_len >= sizeof(agent->remote_upwd)) {
        val_len = sizeof(agent->remote_upwd) - 1;
      }
      strncpy(agent->remote_upwd, line_start + strlen("a=ice-pwd:"), val_len);
      agent->remote_upwd[val_len] = '\0';

    } else if (strncmp(line_start, "a=candidate:", strlen("a=candidate:")) == 0) {
      if (ice_candidate_from_description(&agent->remote_candidates[agent->remote_candidates_count], line_start, line_end) == 0) {
        for (i = 0; i < agent->remote_candidates_count; i++) {
          if (strcmp(agent->remote_candidates[i].foundation, agent->remote_candidates[agent->remote_candidates_count].foundation) == 0) {
            break;
          }
        }
        if (i == agent->remote_candidates_count) {
          IceCandidate* rc = &agent->remote_candidates[agent->remote_candidates_count];
          char rc_str[ADDRSTRLEN];
          addr_to_string(&rc->addr, rc_str, sizeof(rc_str));
          LOGI("remote candidate[%d]: type=%d %s:%d", agent->remote_candidates_count,
               (int)rc->type, rc_str, rc->addr.port);
          agent->remote_candidates_count++;
        }
      }
    }

    line_start = next_line;
  }

  LOGD("remote ufrag: %s", agent->remote_ufrag);
  LOGD("remote upwd: %s", agent->remote_upwd);
}

void agent_update_candidate_pairs(Agent* agent) {
  int i, j;
  // Please set gather candidates before set remote description
  for (i = 0; i < agent->local_candidates_count; i++) {
    for (j = 0; j < agent->remote_candidates_count; j++) {
      if (agent->local_candidates[i].addr.family == agent->remote_candidates[j].addr.family) {
        agent->candidate_pairs[agent->candidate_pairs_num].local = &agent->local_candidates[i];
        agent->candidate_pairs[agent->candidate_pairs_num].remote = &agent->remote_candidates[j];
        agent->candidate_pairs[agent->candidate_pairs_num].priority = agent->local_candidates[i].priority + agent->remote_candidates[j].priority;
        agent->candidate_pairs[agent->candidate_pairs_num].state = ICE_CANDIDATE_STATE_FROZEN;
        agent->candidate_pairs_num++;
      }
    }
  }
  LOGI("candidate pairs: %d (local=%d remote=%d)", agent->candidate_pairs_num,
       agent->local_candidates_count, agent->remote_candidates_count);
}

int agent_connectivity_check(Agent* agent) {
  char addr_string[ADDRSTRLEN];
  uint8_t buf[1400];
  StunMessage msg;

  if (agent->nominated_pair->state != ICE_CANDIDATE_STATE_INPROGRESS) {
    LOGI("nominated pair is not in progress");
    return -1;
  }

  memset(&msg, 0, sizeof(msg));

#if CONFIG_TURN_RELAY
  /* A relay pair needs CreatePermission + ChannelBind installed before its
   * first check, because its Binding requests reach the peer wrapped in
   * ChannelData rather than as plain datagrams aimed at the peer's relay
   * address (nothing of ours is listening there).
   *
   * Do this once per pair rather than on every check period: each attempt
   * blocks for up to two TURN round trips, which would otherwise consume the
   * pair's entire check budget and starve the checks it is meant to enable. */
  if (agent->nominated_pair->local->type == ICE_CANDIDATE_TYPE_RELAY &&
      !agent->turn_channel_bound &&
      agent->turn_setup_attempts < AGENT_TURN_SETUP_ATTEMPTS) {
    Address* peer_addr = &agent->nominated_pair->remote->addr;
    char peer_str[ADDRSTRLEN];

    agent->turn_setup_attempts++;
    addr_to_string(peer_addr, peer_str, sizeof(peer_str));
    LOGI("TURN relay setup (attempt %d/%d) for peer %s:%d", agent->turn_setup_attempts,
         AGENT_TURN_SETUP_ATTEMPTS, peer_str, peer_addr->port);

    if (agent_turn_create_permission(agent, peer_addr) == 0) {
      agent_turn_channel_bind(agent, peer_addr);
    }
  }
#endif /* CONFIG_TURN_RELAY */

  if (agent->nominated_pair->conncheck % AGENT_CONNCHECK_PERIOD == 0) {
    addr_to_string(&agent->nominated_pair->remote->addr, addr_string, sizeof(addr_string));
    LOGD("send binding request to remote ip: %s, port: %d", addr_string, agent->nominated_pair->remote->addr.port);
    agent_create_binding_request(agent, &msg);

#if CONFIG_TURN_RELAY
    if (agent->nominated_pair->local->type == ICE_CANDIDATE_TYPE_RELAY) {
      if (agent->turn_channel_bound) {
        agent_turn_send_channel_data(agent, msg.buf, msg.size);
      }
    } else
#endif /* CONFIG_TURN_RELAY */
    {
      agent_socket_send(agent, &agent->nominated_pair->remote->addr, msg.buf, msg.size);
    }
  }

  agent_recv(agent, buf, sizeof(buf));

  if (agent->nominated_pair->state == ICE_CANDIDATE_STATE_SUCCEEDED) {
    agent->selected_pair = agent->nominated_pair;
    return 0;
  }

  return -1;
}

/* Relay pairs get a larger check budget than host/srflx — see the comment on
 * AGENT_CONNCHECK_MAX_RELAY. */
static int agent_conncheck_max(IceCandidatePair* pair) {
#if CONFIG_TURN_RELAY
  if (pair->local->type == ICE_CANDIDATE_TYPE_RELAY) {
    return AGENT_CONNCHECK_MAX_RELAY;
  }
#else
  (void)pair;
#endif
  return AGENT_CONNCHECK_MAX;
}

int agent_select_candidate_pair(Agent* agent) {
  int i;

  if (agent->ice_start_time == 0) {
    agent->ice_start_time = ports_get_epoch_time();
  }

  for (i = 0; i < agent->candidate_pairs_num; i++) {
    if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_FROZEN) {
      // nominate this pair
      agent->nominated_pair = &agent->candidate_pairs[i];
      agent->candidate_pairs[i].conncheck = 0;
      agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_INPROGRESS;
      return 0;
    } else if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_INPROGRESS) {
      agent->candidate_pairs[i].conncheck++;
      if (agent->candidate_pairs[i].conncheck < agent_conncheck_max(&agent->candidate_pairs[i])) {
        return 0;
      }
      agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_FAILED;
    } else if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_FAILED) {
    } else if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_SUCCEEDED) {
      agent->selected_pair = &agent->candidate_pairs[i];
      return 0;
    }
  }
  /* One full pass over every pair failed. That alone is weak evidence: a pair
   * can fail purely because the peer was not ready yet. The browser only
   * installs its TURN permission for us after our answer reaches it over MQTT,
   * and that signalling round trip routinely outlasts the first pass — after
   * which the single-pass walk never revisited the pair. Re-arm the list and
   * try again a bounded number of times before giving up. */
  if ((ports_get_epoch_time() - agent->ice_start_time) < AGENT_ICE_TIMEOUT_MS) {
    agent->ice_round++;
    LOGW("ICE: pass %d failed for all %d pairs, retrying (%u ms of %d elapsed, rx_total=%u)",
         agent->ice_round, agent->candidate_pairs_num,
         (unsigned)(ports_get_epoch_time() - agent->ice_start_time), AGENT_ICE_TIMEOUT_MS,
         agent->rx_total);
    for (i = 0; i < agent->candidate_pairs_num; i++) {
      agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_FROZEN;
      agent->candidate_pairs[i].conncheck = 0;
    }
    /* Re-arm pair 0 here rather than waiting for the next call: nominated_pair
     * still points at the pair we just froze, so returning without it made the
     * caller run one connectivity check against a non-INPROGRESS pair and log a
     * spurious "nominated pair is not in progress". */
    agent->nominated_pair = &agent->candidate_pairs[0];
    agent->candidate_pairs[0].state = ICE_CANDIDATE_STATE_INPROGRESS;
    return 0;
  }

  LOGE("ICE: all %d candidate pairs FAILED after %d passes / %u ms", agent->candidate_pairs_num,
       agent->ice_round, (unsigned)(ports_get_epoch_time() - agent->ice_start_time));
  /* All-zero rx means the peer never reached us: look at signalling and at the
   * peer's TURN permissions, not at this file. Non-zero rx with a non-zero
   * integrity_fail means the credentials disagree. */
  LOGE("  rx: total=%u channeldata=%u indication=%u binding_req=%u binding_resp=%u integrity_fail=%u",
       agent->rx_total, agent->rx_channel_data, agent->rx_indication,
       agent->rx_binding_req, agent->rx_binding_resp, agent->rx_integrity_fail);
  LOGE("  local ufrag=%s upwd=%s / remote ufrag=%s upwd=%s", agent->local_ufrag,
       agent->local_upwd, agent->remote_ufrag, agent->remote_upwd);
  for (i = 0; i < agent->candidate_pairs_num; i++) {
    char l[ADDRSTRLEN], r[ADDRSTRLEN];
    addr_to_string(&agent->candidate_pairs[i].local->addr, l, sizeof(l));
    addr_to_string(&agent->candidate_pairs[i].remote->addr, r, sizeof(r));
    LOGE("  pair[%d] state=%d conncheck=%d  local(type=%d %s:%d) -> remote(type=%d %s:%d)",
         i, (int)agent->candidate_pairs[i].state, agent->candidate_pairs[i].conncheck,
         (int)agent->candidate_pairs[i].local->type, l, agent->candidate_pairs[i].local->addr.port,
         (int)agent->candidate_pairs[i].remote->type, r, agent->candidate_pairs[i].remote->addr.port);
  }
  return -1;
}
