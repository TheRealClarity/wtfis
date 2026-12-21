#ifndef kernel_memory_h
#define kernel_memory_h

#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>

#include "common.h"

extern struct kstruct_offsets offsets;
extern struct pfind_addresses pfaddrs;
extern struct trigon_addresses ta;

typedef uint64_t addr_t;

kern_return_t mach_vm_allocate(vm_map_t target, mach_vm_address_t* address, mach_vm_size_t size, int flags);
kern_return_t mach_vm_read_overwrite(vm_map_t target_task, mach_vm_address_t address, mach_vm_size_t size, mach_vm_address_t data, mach_vm_size_t* outsize);
kern_return_t mach_vm_write(vm_map_t target_task, mach_vm_address_t address, vm_offset_t data, mach_msg_type_number_t dataCnt);
kern_return_t mach_vm_deallocate(vm_map_t target, mach_vm_address_t address, mach_vm_size_t size);
;
kern_return_t mach_vm_read(vm_map_t target_task, mach_vm_address_t address, mach_vm_size_t size, vm_offset_t* data, mach_msg_type_number_t* dataCnt);

void init_kernel_memory(mach_port_t tfp0);

size_t kread(uint64_t where, void* p, size_t size);
uint32_t rk32(uint64_t where);
uint64_t rk64(uint64_t where);
addr_t rkptr(addr_t where);

size_t kwrite(uint64_t where, const void* p, size_t size);
void wk32(uint64_t where, uint32_t what);
void wk64(uint64_t where, uint64_t what);
void wkptr(addr_t where, addr_t what);

void kfree(mach_vm_address_t address, vm_size_t size);
uint64_t kalloc(vm_size_t size);

uint64_t find_port(mach_port_name_t port, uint64_t task_self);

uint64_t kvtophys_static(uint64_t va);
uint64_t phystokv_static(uint64_t pa);
uint64_t vtophys_lvl(uint64_t ttep, uint64_t va, uint64_t lvl);

#define L1_INDEX(va) (((va) >> 30) & 0x1FFULL)
#define L2_INDEX(va) (((va) >> 21) & 0x1FFULL)
#define L3_INDEX(va) (((va) >> 12) & 0x1FFULL)

#define TTE_GET_TABLE_PA(tte) ((tte) & 0x0000FFFFFFFFF000ULL)

#define TTE_IS_VALID(tte) (((tte) & 0x1ULL) != 0x0ULL)
#define TTE_IS_TABLE(tte) (((tte) & 0x3ULL) == 0x3ULL)
#define TTE_IS_BLOCK(tte) (((tte) & 0x3ULL) == 0x1ULL)
#define TTE_IS_PAGE(tte) (((tte) & 0x3ULL) == 0x3ULL)

// table
#define TTE_PXNTABLE (1ULL << 59)
#define TTE_UXNTABLE (1ULL << 60)

// block/page
#define TTE_PXN (1ULL << 53)
#define TTE_UXN (1ULL << 54)
#define TTE_NG (1ULL << 11)
#define TTE_AF (1ULL << 10)

// shareability
#define TTE_SH_MASK (3ULL << 8)
#define TTE_SH_OUTER (2ULL << 8)
#define TTE_SH_INNER (3ULL << 8)

// access permissions
#define TTE_AP_USER (1ULL << 6)
#define TTE_AP_RO (1ULL << 7)

// attr indx
#define TTE_ATTRINDX_MASK (7ULL << 2)
#define TTE_ATTRINDX(x) (((uint64_t)(x) & 7ULL) << 2)

// descriptor
#define TTE_DESC_MASK (3ULL)
#define TTE_DESC_BLOCK (1ULL)
#define TTE_DESC_PAGE (3ULL)
#define TTE_DESC_TABLE (3ULL)

// patch tte
#define CLEAR_PXN_TABLE(tte) ((tte) &= ~(TTE_PXNTABLE | TTE_UXNTABLE))
#define CLEAR_PXN_BLOCK(tte) ((tte) &= ~TTE_PXN)
#define CLEAR_PXN_PAGE(tte) ((tte) &= ~TTE_PXN)
#define MAKE_WRITEABLE(tte) ((tte) &= ~(TTE_AP_RO | TTE_AP_USER))

#define MAKE_L1_TTE_RWX(tte)  \
    do {                      \
        CLEAR_PXN_TABLE(tte); \
        MAKE_WRITEABLE(tte);  \
    } while (0)

#define MAKE_L2_TTE_RWX(tte)               \
    do {                                   \
        if (((tte) & 0x3) == 0x3) {        \
            CLEAR_PXN_TABLE(tte);          \
        } else if (((tte) & 0x3) == 0x1) { \
            CLEAR_PXN_BLOCK(tte);          \
        }                                  \
        MAKE_WRITEABLE(tte);               \
    } while (0)

#define MAKE_L3_TTE_RWX(tte) \
    do {                     \
        CLEAR_PXN_PAGE(tte); \
        MAKE_WRITEABLE(tte); \
    } while (0)

#endif /* kernel_memory_h */
