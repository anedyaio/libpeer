#ifndef AGENT_H_
#define AGENT_H_

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "base64.h"
#include "config.h"
#include "ice.h"
#include "socket.h"
#include "stun.h"
#include "utils.h"

#ifndef AGENT_MAX_DESCRIPTION
#define AGENT_MAX_DESCRIPTION 40960
#endif

#ifndef AGENT_MAX_CANDIDATES
#define AGENT_MAX_CANDIDATES 10
#endif

#ifndef AGENT_MAX_CANDIDATE_PAIRS
#define AGENT_MAX_CANDIDATE_PAIRS 100
#endif

typedef enum AgentState {

  AGENT_STATE_GATHERING_ENDED = 0,
  AGENT_STATE_GATHERING_STARTED,
  AGENT_STATE_GATHERING_COMPLETED,

} AgentState;

typedef enum AgentMode {

  AGENT_MODE_CONTROLLED = 0,
  AGENT_MODE_CONTROLLING

} AgentMode;

typedef struct Agent Agent;

struct Agent {
  char remote_ufrag[ICE_UFRAG_LENGTH + 1];
  char remote_upwd[ICE_UPWD_LENGTH + 1];

  char local_ufrag[ICE_UFRAG_LENGTH + 1];
  char local_upwd[ICE_UPWD_LENGTH + 1];

  IceCandidate local_candidates[AGENT_MAX_CANDIDATES];
  IceCandidate remote_candidates[AGENT_MAX_CANDIDATES];

  int local_candidates_count;
  int remote_candidates_count;

  UdpSocket udp_sockets[2];

  Address host_addr;
  int b_host_addr;
  uint64_t binding_request_time;
  AgentState state;

  AgentMode mode;

  IceCandidatePair candidate_pairs[AGENT_MAX_CANDIDATE_PAIRS];
  IceCandidatePair* selected_pair;
  IceCandidatePair* nominated_pair;

  int candidate_pairs_num;
  int use_candidate;
  uint32_t transaction_id[3];

  int ice_round;            /* completed passes over the pair list */
  uint64_t ice_start_time;  /* epoch ms when checking began; 0 until the first pair is nominated */

  /* Receive diagnostics, dumped when every pair fails. The distinction that
   * matters is "the peer sent us nothing" (all zero => signalling/permission
   * problem, look at the browser) versus "the peer sent us something we
   * rejected" (rx_integrity_fail => credential problem, look here). */
  uint32_t rx_total;
  uint32_t rx_channel_data;
  uint32_t rx_indication;
  uint32_t rx_binding_req;
  uint32_t rx_binding_resp;
  uint32_t rx_integrity_fail;
  /* Binding responses discarded because their source address did not match the
   * pair being probed. Some of these are expected while checks are in flight;
   * they only indicate a problem if every pair ends up failing. */
  uint32_t rx_wrong_source;

#if CONFIG_TURN_RELAY
  /* TURN relay state — populated when a TURN Allocate succeeds.
   * Used to set up ChannelBind once the relay pair is nominated. */
  Address turn_serv_addr;       /* address of the TURN server */
  char    turn_relay_user[128]; /* username (for re-auth) */
  char    turn_relay_pwd[128];  /* credential / password */
  char    turn_relay_realm[64]; /* realm from 401 challenge */
  char    turn_relay_nonce[64]; /* nonce from 401 challenge */

  /* ChannelBind state */
  uint16_t turn_channel_num;    /* bound channel (0x4000 once set) */
  Address  turn_channel_peer;   /* remote address the channel is bound to */
  int      turn_channel_bound;  /* 1 after a successful ChannelBind */
  int      turn_setup_attempts; /* bounds the blocking CreatePermission/ChannelBind retries */

  /* Allocation lifetime. CreatePermission/ChannelBind get refreshed for free
   * by ongoing ChannelData traffic (RFC 5766 §11), but the allocation itself
   * is a separate timer that only an explicit Refresh extends — see
   * agent_turn_maybe_refresh_allocation() in agent.c. */
  uint64_t turn_allocation_expiry;    /* epoch ms; 0 = no allocation */
  uint64_t turn_next_refresh_attempt; /* epoch ms; throttles retry after a failed Refresh */
#endif
};

void agent_gather_candidate(Agent* agent, const char* urls, const char* username, const char* credential);

void agent_create_ice_credential(Agent* agent);

void agent_get_local_description(Agent* agent, char* description, int length);

int agent_send(Agent* agent, const uint8_t* buf, int len);

int agent_recv(Agent* agent, uint8_t* buf, int len);

void agent_set_remote_description(Agent* agent, char* description);

int agent_select_candidate_pair(Agent* agent);

int agent_connectivity_check(Agent* agent);

void agent_clear_candidates(Agent* agent);

int agent_create(Agent* agent);

void agent_destroy(Agent* agent);

void agent_update_candidate_pairs(Agent* agent);

#endif  // AGENT_H_
