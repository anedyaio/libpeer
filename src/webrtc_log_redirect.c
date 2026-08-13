/* libpeer's own internal LOGI/LOGW/LOGE/LOGD (agent.c, ice.c,
 * peer_connection.c, etc. — see src/utils.h) default to LOG_REDIRECT=0,
 * which routes through fprintf(stdout, ...). On this bare-metal FreeRTOS
 * target that reaches nothing: every internal libpeer log line, including
 * STUN/TURN gathering failures, was silently discarded. config.h now sets
 * LOG_REDIRECT=1, which routes here instead, onto the real UART console via
 * Beken's own BK_LOG* macros. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <components/log.h>

#define TAG "libpeer"

void peer_log(char* level_tag, const char* file_name, int line_number, const char* fmt, ...) {
  char buf[256];
  va_list args;

  va_start(args, fmt);
  vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);

  if (strcmp(level_tag, "ERROR") == 0) {
    BK_LOGE(TAG, "%s:%d %s\n", file_name, line_number, buf);
  } else if (strcmp(level_tag, "WARN") == 0) {
    BK_LOGW(TAG, "%s:%d %s\n", file_name, line_number, buf);
  } else if (strcmp(level_tag, "DEBUG") == 0) {
    BK_LOGD(TAG, "%s:%d %s\n", file_name, line_number, buf);
  } else {
    BK_LOGI(TAG, "%s:%d %s\n", file_name, line_number, buf);
  }
}
