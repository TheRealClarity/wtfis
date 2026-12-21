#ifndef TRIGON_LEGACY_H
#define TRIGON_LEGACY_H

#include <dlfcn.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <sys/sysctl.h>
#include <time.h>

#include "common.h"

#define SLEEP_TOKEN_MAGIC 0x52554E4E4D4F5358  // XSOMNNUR
#define TASK_SEATBELT_PORT 7

ret_t trigon_legacy(void);

#endif /* TRIGON_LEGACY_H */
