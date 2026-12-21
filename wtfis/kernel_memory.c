#include "kernel_memory.h"

#include "common.h"

uint64_t kalloc(vm_size_t size) {
    mach_vm_address_t address = 0;
    mach_vm_allocate(ta.tfp0, (mach_vm_address_t*)&address, size, VM_FLAGS_ANYWHERE);
    return address;
}

void kfree(mach_vm_address_t address, vm_size_t size) {
    mach_vm_deallocate(ta.tfp0, address, size);
}

size_t kread(uint64_t where, void* p, size_t size) {
    int rv;
    size_t offset = 0;
    while (offset < size) {
        mach_vm_size_t sz, chunk = 2048;
        if (chunk > size - offset) {
            chunk = size - offset;
        }
        rv = mach_vm_read_overwrite(ta.tfp0, where + offset, chunk, (mach_vm_address_t)p + offset, &sz);
        if (rv || sz == 0) {
            printf("[-] error on kread(0x%016llx)\n", where);
            break;
        }
        offset += sz;
    }
    return offset;
}

uint32_t rk32(uint64_t where) {
    uint32_t out = 0;
    kread(where, &out, sizeof(uint32_t));
    return out;
}

uint64_t rk64(uint64_t where) {
    uint64_t out = 0;
    kread(where, &out, sizeof(uint64_t));
    return out;
}

addr_t rkptr(addr_t where) {
#ifdef __LP64__
    return rk64(where);
#else
    return rk32(where);
#endif
}

size_t kwrite(uint64_t where, const void* p, size_t size) {
    int rv;
    size_t offset = 0;
    while (offset < size) {
        size_t chunk = 2048;
        if (chunk > size - offset) {
            chunk = size - offset;
        }
        rv = mach_vm_write(ta.tfp0, where + offset, (mach_vm_offset_t)p + offset, (int)chunk);
        if (rv) {
            printf("[-] error on kwrite(0x%016llx)\n", where);
            break;
        }
        offset += chunk;
    }
    return offset;
}

void wk32(uint64_t where, uint32_t what) {
    uint32_t _what = what;
    kwrite(where, &_what, sizeof(uint32_t));
}

void wk64(uint64_t where, uint64_t what) {
    uint64_t _what = what;
    kwrite(where, &_what, sizeof(uint64_t));
}

void wkptr(addr_t where, addr_t what) {
#ifdef __LP64__
    return wk64(where, what);
#else
    return wk32(where, what);
#endif
}

uint64_t find_port(mach_port_name_t port, uint64_t task_self) {
    uint64_t itk_space = rk64(task_self + offsets.task_itk_space);
    uint64_t is_table = rk64(itk_space + offsets.ipc_space_is_table);

    uint32_t port_index = port >> 8;
    const int sizeof_ipc_entry_t = 0x18;

    uint64_t port_addr = rk64(is_table + (port_index * sizeof_ipc_entry_t));

    return port_addr;
}

uint64_t kvtophys_static(uint64_t va) {
    return va - ta.gVirtBase + ta.gPhysBase;
}

uint64_t phystokv_static(uint64_t pa) {
    return pa - ta.gPhysBase + ta.gVirtBase;
}

uint64_t vtophys_lvl(uint64_t ttep, uint64_t va, uint64_t lvl) {
    if (lvl == 1) {
        return ttep;
    }

    uint64_t l1_index = L1_INDEX(va);
    uint64_t l1_tte = rk64(phystokv_static(ttep) + (l1_index * sizeof(uint64_t)));
    if (!TTE_IS_TABLE(l1_tte)) {
        ERR("L1 TTE invalid for VA %#llx", va);
        return 0;
    }

    uint64_t l2_table = TTE_GET_TABLE_PA(l1_tte);

    if (lvl == 2) {
        return l2_table;
    }

    uint64_t l2_index = L2_INDEX(va);
    uint64_t l2_tte = rk64(phystokv_static(l2_table) + (l2_index * sizeof(uint64_t)));

    // invalid
    if (!TTE_IS_VALID(l2_tte)) {
        ERR("L2 TTE invalid for VA %#llx", va);
        return 0;
    }

    // block mapping
    if (TTE_IS_BLOCK(l2_tte)) {
        return (lvl == 0) ? ((l2_tte & 0x0000FFFFFFE00000ULL) | (va & 0x1fffffULL)) : 0;
    }

    // table
    uint64_t l3_table = TTE_GET_TABLE_PA(l2_tte);

    if (lvl == 3) {
        return l3_table;
    }

    uint64_t l3_index = L3_INDEX(va);
    uint64_t l3_tte = rk64(phystokv_static(l3_table) + (l3_index * sizeof(uint64_t)));

    if (!TTE_IS_PAGE(l3_tte)) {
        ERR("L3 TTE invalid for VA %#llx", va);
        return 0;
    }

    return TTE_GET_TABLE_PA(l3_tte) | (va & 0xfffULL);
}

uint64_t vtophys(uint64_t ttep, uint64_t va) {
    return vtophys_lvl(ttep, va, 0);
}
