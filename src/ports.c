#include <errno.h>
#include <string.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "config.h"

#if CONFIG_USE_LWIP
#include "lwip/ip_addr.h"
#include "lwip/netdb.h"
#include "lwip/netif.h"
#include "lwip/sys.h"
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <sys/ioctl.h>
#endif

#include "ports.h"
#include "utils.h"

int ports_get_host_addr(Address* addr, const char* iface_prefix) {
  int ret = 0;

#if CONFIG_USE_LWIP
  struct netif* netif;
  int i;
  (void)i;
  for (netif = netif_list; netif != NULL; netif = netif->next) {
    switch (addr->family) {
#if CONFIG_IPV6
      case AF_INET6:
        for (i = 0; i < LWIP_IPV6_NUM_ADDRESSES; i++) {
          if (!ip6_addr_isany(netif_ip6_addr(netif, i))) {
            memcpy(&addr->sin6.sin6_addr, netif_ip6_addr(netif, i), 16);
            ret = 1;
            break;
          }
        }
        break;
#endif
      case AF_INET:
      default:
        if (!ip4_addr_isany(netif_ip4_addr(netif))) {
          memcpy(&addr->sin.sin_addr, netif_ip4_addr(netif), 4);
          ret = 1;
        }
        break;
    }

    if (ret) {
      break;
    }
  }
#else

  struct ifaddrs *ifaddr, *ifa;

  if (getifaddrs(&ifaddr) == -1) {
    LOGE("getifaddrs failed: %s", strerror(errno));
    return -1;
  }

  for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
    if (ifa->ifa_addr == NULL) {
      continue;
    }

    if (ifa->ifa_addr->sa_family != addr->family) {
      continue;
    }

    if (iface_prefix && strlen(iface_prefix) > 0) {
      if (strncmp(ifa->ifa_name, iface_prefix, strlen(iface_prefix)) != 0) {
        continue;
      }

    } else {
      if ((ifa->ifa_flags & IFF_UP) == 0) {
        continue;
      }

      if ((ifa->ifa_flags & IFF_RUNNING) == 0) {
        continue;
      }

      if ((ifa->ifa_flags & IFF_LOOPBACK) == IFF_LOOPBACK) {
        continue;
      }
    }

    switch (ifa->ifa_addr->sa_family) {
#if CONFIG_IPV6
      case AF_INET6:
        memcpy(&addr->sin6, ifa->ifa_addr, sizeof(struct sockaddr_in6));
        break;
#endif
      case AF_INET:
      default:
        memcpy(&addr->sin, ifa->ifa_addr, sizeof(struct sockaddr_in));
        break;
    }
    ret = 1;
    break;
  }
  freeifaddrs(ifaddr);
#endif
  return ret;
}

int ports_resolve_addr(const char* host, Address* addr) {
  int ret = -1;
  struct addrinfo hints, *res, *p;
  int status;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  if ((status = getaddrinfo(host, NULL, &hints, &res)) != 0) {
    LOGE("getaddrinfo error: %d\n", status);
    return ret;
  }

  // TODO: Support for IPv6
  addr_set_family(addr, AF_INET);
  for (p = res; p != NULL; p = p->ai_next) {
    if (p->ai_family == addr->family) {
      switch (addr->family) {
#if CONFIG_IPV6
        case AF_INET6:
          memcpy(&addr->sin6, p->ai_addr, sizeof(struct sockaddr_in6));
          break;
#endif
        case AF_INET:
        default:
          memcpy(&addr->sin, p->ai_addr, sizeof(struct sockaddr_in));
          break;
      }
      ret = 0;
    }
  }

#if !CONFIG_USE_LWIP
  char addr_string[ADDRSTRLEN];
  addr_to_string(addr, addr_string, sizeof(addr_string));
  LOGI("Resolved %s -> %s", host, addr_string);
#endif
  freeaddrinfo(res);
  return ret;
}

/* Despite the name, this is only ever used for short, relative timeouts
 * (see agent->binding_request_time / CONFIG_KEEPALIVE_TIMEOUT in
 * peer_connection.c) — never as an actual wall-clock/date value. The old
 * implementation returned real Unix-epoch milliseconds truncated into a
 * uint32_t, which can hold at most ~49.7 days of milliseconds; epoch
 * time is already decades past that, so the cast wrapped on every call.
 * Because the keepalive check subtracts as unsigned, any wrap between the
 * "seed" call and the "check" call underflows to a huge value, blowing
 * past the 10s threshold regardless of real elapsed time — this is what
 * closed the connection instantly (or after an arbitrary short delay) in
 * testing, every time. sys_now() is lwIP's own monotonic "ms since boot"
 * counter: no epoch-scale values to wrap, and it's what ports_sleep_ms()
 * already uses below for the same CONFIG_USE_LWIP build. */
uint32_t ports_get_epoch_time() {
#if CONFIG_USE_LWIP
  return sys_now();
#else
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (uint32_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
#endif
}

void ports_sleep_ms(int ms) {
#if CONFIG_USE_LWIP
  sys_msleep(ms);
#else
  usleep(ms * 1000);
#endif
}
