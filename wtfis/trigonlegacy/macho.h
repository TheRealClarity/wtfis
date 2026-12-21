#ifndef macho_h
#define macho_h

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "memory.h"
#include "patchfinder.h"

bool isKernelHeader(mach_vm_address_t);
ret_t parse_kernel_header(struct device_info*, mach_vm_address_t);

#endif /* macho_h */
