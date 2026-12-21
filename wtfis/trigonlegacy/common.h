#ifndef common_h
#define common_h

#include <ctype.h>
#include <mach/mach.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "../common.h"

typedef enum { RET_ERR = -1, RET_SUCCESS = 0 } ret_t;

#define SYSLOG(x, ...)                             \
    do {                                           \
        syslog(LOG_ERR, "" x "\n", ##__VA_ARGS__); \
    } while (0)

#endif /* common_h */
