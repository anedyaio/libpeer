#include <stdlib.h>
#include <string.h>

#include "dtls_srtp.h"
#include "sctp.h"
#include "utils.h"

void sctp_usrsctp_init() {}

void sctp_usrsctp_deinit() {}

int sctp_create_association(Sctp* sctp, DtlsSrtp* dtls_srtp) {
  if (sctp) {
    sctp->dtls_srtp = dtls_srtp;
  }
  return -1;
}

void sctp_destroy_association(Sctp* sctp) {
  if (sctp) {
    sctp->connected = 0;
    sctp->sock = NULL;
  }
}

int sctp_is_connected(Sctp* sctp) {
  return sctp ? sctp->connected : 0;
}

void sctp_incoming_data(Sctp* sctp, char* buf, size_t len) {
  (void)sctp;
  (void)buf;
  (void)len;
}

int sctp_outgoing_data(Sctp* sctp, char* buf, size_t len, SctpDataPpid ppid, uint16_t sid) {
  (void)sctp;
  (void)buf;
  (void)len;
  (void)ppid;
  (void)sid;
  return -1;
}

void sctp_onmessage(Sctp* sctp, void (*onmessage)(char* msg, size_t len, void* userdata, uint16_t sid)) {
  if (sctp) {
    sctp->onmessage = onmessage;
  }
}

void sctp_onopen(Sctp* sctp, void (*onopen)(void* userdata)) {
  if (sctp) {
    sctp->onopen = onopen;
  }
}

void sctp_onclose(Sctp* sctp, void (*onclose)(void* userdata)) {
  if (sctp) {
    sctp->onclose = onclose;
  }
}
