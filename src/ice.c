#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "ice.h"
#include "mdns.h"
#include "ports.h"
#include "socket.h"
#include "utils.h"

static uint8_t ice_candidate_type_preference(IceCandidateType type) {
  switch (type) {
    case ICE_CANDIDATE_TYPE_HOST:
      return 126;
    case ICE_CANDIDATE_TYPE_SRFLX:
      return 100;
    case ICE_CANDIDATE_TYPE_RELAY:
      return 0;
    default:
      return 0;
  }
}

static uint16_t ice_candidate_local_preference(IceCandidate* candidate) {
  return candidate->addr.port;
}

static void ice_candidate_priority(IceCandidate* candidate) {
  // priority = (2^24)*(type preference) + (2^8)*(local preference) + (256 - component ID)
  candidate->priority = (1 << 24) * ice_candidate_type_preference(candidate->type) + (1 << 8) * ice_candidate_local_preference(candidate) + (256 - candidate->component);
}

void ice_candidate_create(IceCandidate* candidate, int foundation, IceCandidateType type, Address* addr) {
  memcpy(&candidate->addr, addr, sizeof(Address));
  candidate->type = type;

  /* raddr was never initialised here, yet ice_candidate_to_description() emits
   * "raddr %s rport %d" for srflx and relay candidates. Candidate slots are
   * reused across sessions (agent_clear_candidates only resets the count), so
   * the answer advertised whatever a previous session left behind. Zero it to
   * a well-formed 0.0.0.0:0, which is what a device that does not track its
   * base address should report. */
  memset(&candidate->raddr, 0, sizeof(candidate->raddr));
  candidate->raddr.family = AF_INET;

  snprintf(candidate->foundation, sizeof(candidate->foundation), "%d", foundation);
  // 1: RTP, 2: RTCP
  candidate->component = 1;

  ice_candidate_priority(candidate);

  snprintf(candidate->transport, sizeof(candidate->transport), "%s", "UDP");
}

void ice_candidate_to_description(IceCandidate* candidate, char* description, int length) {
  char addr_string[ADDRSTRLEN];
  char typ_raddr[128];

  memset(typ_raddr, 0, sizeof(typ_raddr));
  addr_to_string(&candidate->raddr, addr_string, sizeof(addr_string));

  switch (candidate->type) {
    case ICE_CANDIDATE_TYPE_HOST:
      snprintf(typ_raddr, sizeof(typ_raddr), "host");
      break;
    case ICE_CANDIDATE_TYPE_SRFLX:
      snprintf(typ_raddr, sizeof(typ_raddr), "srflx raddr %s rport %d", addr_string, candidate->raddr.port);
      break;
    case ICE_CANDIDATE_TYPE_RELAY:
      snprintf(typ_raddr, sizeof(typ_raddr), "relay raddr %s rport %d", addr_string, candidate->raddr.port);
      break;
    default:
      break;
  }

  addr_to_string(&candidate->addr, addr_string, sizeof(addr_string));
  snprintf(description, length, "a=candidate:%s %d %s %" PRIu32 " %s %d typ %s\r\n",
           candidate->foundation,
           candidate->component,
           candidate->transport,
           candidate->priority,
           addr_string,
           candidate->addr.port,
           typ_raddr);
}

int ice_candidate_from_description(IceCandidate* candidate, char* description, char* end) {
  char* candidate_start = description;
  uint32_t port;
  char type[16];
  /* Not ADDRSTRLEN (16, sized only for a dotted-decimal IPv4 string) —
   * Chrome/Firefox obfuscate host candidates behind an mDNS hostname by
   * default ("<uuid>.local", ~42 chars; see the strstr(addrstring, "local")
   * + mdns_resolve_addr() handling below, which already existed for exactly
   * this case). A field width shorter than the actual token doesn't just
   * truncate what's stored — sscanf's read cursor stops mid-token, so every
   * subsequent %-conversion in this call desyncs and the whole line fails
   * to parse, not just the address. */
  char addrstring[64];

  if (strncmp("a=", candidate_start, strlen("a=")) == 0) {
    candidate_start += strlen("a=");
  }
  candidate_start += strlen("candidate:");

  // a=candidate:448736988 1 udp 2122260223 172.17.0.1 49250 typ host generation 0 network-id 1 network-cost 50
  // a=candidate:udpcandidate 1 udp 120 192.168.1.102 8000 typ host
  //
  // %s with no field width is unbounded — sscanf will write past
  // candidate->foundation/transport (33 bytes each) or addrstring/type
  // (ADDRSTRLEN/16 bytes) for any over-length token, smashing the stack
  // canary. Field widths below must stay in sync with those buffer sizes
  // (each is one less than the destination array size, for the NUL).
  if (sscanf(candidate_start, "%32s %d %32s %" PRIu32 " %63s %" PRIu32 " typ %15s",
             candidate->foundation,
             &candidate->component,
             candidate->transport,
             &candidate->priority,
             addrstring,
             &port,
             type) != 7) {
    /* No visibility into *why* — dump the actual line so the next failure
     * shows exactly which token(s) didn't match, instead of guessing. */
    LOGE("Failed to parse ICE candidate description: '%s'", description);
    return -1;
  }

  if (strncmp(candidate->transport, "UDP", 3) != 0 && strncmp(candidate->transport, "udp", 3) != 0) {
    LOGE("Only UDP transport is supported");
    return -1;
  }

  if (strncmp(type, "host", 4) == 0) {
    candidate->type = ICE_CANDIDATE_TYPE_HOST;
  } else if (strncmp(type, "srflx", 5) == 0) {
    candidate->type = ICE_CANDIDATE_TYPE_SRFLX;
  } else if (strncmp(type, "relay", 5) == 0) {
    candidate->type = ICE_CANDIDATE_TYPE_RELAY;
  } else {
    LOGE("Unknown candidate type: %s", type);
    return -1;
  }

  addr_set_port(&candidate->addr, port);

  if (strstr(addrstring, "local") != NULL) {
    if (mdns_resolve_addr(addrstring, &candidate->addr) == 0) {
      LOGW("Failed to resolve mDNS address");
      return -1;
    }
  } else if (addr_from_string(addrstring, &candidate->addr) == 0) {
    return -1;
  }

  return 0;
}
