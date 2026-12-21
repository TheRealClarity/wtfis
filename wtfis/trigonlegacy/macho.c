#include "macho.h"

#define IOS7_8_KERNEL_BASE 0xFFFFFF8002002000
#define IOS9_KERNEL_BASE 0xFFFFFF8004004000

static uint64_t static_kernel_base(struct device_info* dev_info) {
    return dev_info->major >= 9 ? IOS9_KERNEL_BASE : IOS7_8_KERNEL_BASE;
}

static uint64_t find_bootargs(uint64_t prelink_end) {
    uint64_t offset = prelink_end - gMappingBase;
    size_t map_size = dev_info->kernel_config.phys_align;
    while (1) {
        mach_vm_address_t mapping_addr = map_at_offset(offset, map_size);
        if (mapping_addr == -1) {
            return 0;
        }
        struct boot_args* ba = (struct boot_args*)mapping_addr;
        if (ba->version == dev_info->kernel_config.boot_args_ver && ba->revision == dev_info->kernel_config.boot_args_rev) {
            if (IS_PHYS_ADDR(ba->topOfKernelData) && IS_PHYS_ADDR(ba->physBase)) {
                mach_vm_deallocate(mach_task_self(), mapping_addr, map_size);
                return offset + gMappingBase;
            }
        }
        mach_vm_deallocate(mach_task_self(), mapping_addr, map_size);
        offset += map_size;
    }
    return 0;
}

ret_t parse_kernel_header(struct device_info* dev_info, mach_vm_address_t kHeader) {
    struct mach_header_64* mh = (struct mach_header_64*)kHeader;
    // chinese JBs trash the end of kernel mach header, so we'll use prelink text instead of prelink info
    // we also need to be careful to not access invalid data, in order to not panic
    if (mh->sizeofcmds > dev_info->kernel_config.pagesize - sizeof(struct mach_header_64)) {
        ERR("Error: sizeofcmds is too large, skipping this header");
        return RET_ERR;
    }
    uint64_t lc_offset = 0;
    for (int i = 0; i < mh->ncmds; i++) {
        if (lc_offset + sizeof(struct load_command) > mh->sizeofcmds) {
            ERR("Error: lc_offset out of bounds");
            return RET_ERR;
        }
        struct load_command* lc = (struct load_command*)(kHeader + sizeof(struct mach_header_64) + lc_offset);
        if (lc->cmdsize < sizeof(struct load_command) || lc_offset + lc->cmdsize > mh->sizeofcmds) {
            ERR("Error: invalid cmdsize %u", lc->cmdsize);
            return RET_ERR;
        }

        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)lc;
            if (!strcmp(seg->segname, "__PRELINK_TEXT")) {
                uint64_t prelink_sz = seg->vmsize;
                // we're assuming text is always before prelink info...
                // TODO: not true for 11 (sepfw in the middle), check 10; fix?: start mapping until boot args "magic" is found?
                uint64_t prelink_offset = seg->vmaddr - dev_info->kernel_state.kVirtBase;
                dev_info->kernel_state.kVirtEnd = seg->vmaddr + seg->vmsize;  // for trigon_kvtophys
                dev_info->kernel_state.kPhysBootArgs = find_bootargs(dev_info->kernel_state.kPhysBase + prelink_offset + prelink_sz);
                DEBUG("Bootargs phys is %#llx", dev_info->kernel_state.kPhysBootArgs);
                struct boot_args* ba = malloc(sizeof(struct boot_args));
                if (!ba) {
                    ERR("Failed to allocate boot_args");
                    return RET_ERR;
                }
                if (physreadbuf(dev_info->kernel_state.kPhysBootArgs, ba, sizeof(struct boot_args)) != RET_SUCCESS) {
                    free(ba);
                    return RET_ERR;
                }
                dev_info->kernel_state.bootargs = *ba;
                dev_info->kernel_state.cpu_ttep = ba->topOfKernelData + (5 * dev_info->kernel_config.pagesize);  // haxx? 5 iOS 9
                dev_info->kernel_state.dram_base = ba->physBase;
                dev_info->kernel_state.dram_end = ba->physBase + ba->memSize;
                DEBUG("cpu_ttep is %#llx", dev_info->kernel_state.cpu_ttep);
                free(ba);
            }
            if (!strcmp(seg->segname, "__TEXT")) {
                DEBUG("(Static) Virtual Kernel Base %#llx", seg->vmaddr);
                // LOG("seg size %#llx", seg->vmsize);
                dev_info->kernel_state.kVirtBase = seg->vmaddr;
                dev_info->kernel_state.kVirtSlide = seg->vmaddr - static_kernel_base(dev_info);
            }
        }
        lc_offset += lc->cmdsize;
    }
    return RET_SUCCESS;
}

bool isKernelHeader(mach_vm_address_t mapping_addr) {
    struct mach_header_64* mh = (struct mach_header_64*)mapping_addr;
    if (mh->magic == MH_MAGIC_64 && mh->filetype == MH_EXECUTE && mh->flags == (MH_PIE | MH_NOUNDEFS)) {
        return true;
    }
    return false;
}
