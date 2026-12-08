// Debug logging. Linux: build with -DHS_DEBUG_LOG. ESP-IDF: CONFIG_HS_DEBUG_LOG.
// Or define HS_LOG(...) yourself.
#ifndef HS_LOG_H
#define HS_LOG_H
#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#if defined(CONFIG_HS_DEBUG_LOG) && CONFIG_HS_DEBUG_LOG
#define HS_DEBUG_LOG 1
#endif
#endif
#ifndef HS_LOG
#ifdef HS_DEBUG_LOG
#include <stdio.h>
#define HS_LOG(...) printf(__VA_ARGS__)
#else
#define HS_LOG(...) ((void) 0)
#endif
#endif
#endif
