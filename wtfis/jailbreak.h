#ifndef jailbreak_h
#define jailbreak_h

#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "exploit_utilities.h"
#include "kernel_memory.h"
#include "patchfinder64.h"
#include "sbops.h"

extern int haxx(void);
int jailbreak(void);

#endif /* jailbreak_h */
