#ifndef WTFIS_COMMON_H
#define WTFIS_COMMON_H

#include <mach/mach.h>
#include <syslog.h>

#ifndef UNTETHER
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>

typedef SInt32 (*wtfis_CFUserNotificationDisplayAlert_t)(CFTimeInterval timeout, CFOptionFlags flags, CFURLRef iconURL, CFURLRef soundURL, CFURLRef localizationURL, CFStringRef alertHeader,
                                                         CFStringRef alertMessage, CFStringRef defaultButtonTitle, CFStringRef alternateButtonTitle, CFStringRef otherButtonTitle,
                                                         CFOptionFlags* responseFlags);

static inline __attribute__((format(printf, 2, 3))) void wtfis_alert(CFStringRef title, const char* fmt, ...) {
    char* buf = NULL;
    va_list ap;
    va_start(ap, fmt);
    vasprintf(&buf, fmt, ap);
    va_end(ap);

    wtfis_CFUserNotificationDisplayAlert_t display_alert = (wtfis_CFUserNotificationDisplayAlert_t)dlsym(RTLD_DEFAULT, "CFUserNotificationDisplayAlert");
    if (display_alert) {
        CFStringRef msg = CFStringCreateWithCString(kCFAllocatorDefault, buf, kCFStringEncodingUTF8);
        CFOptionFlags resp = 0;
        display_alert(0, 0, NULL, NULL, NULL, title, msg, CFSTR("OK"), NULL, NULL, &resp);
        CFRelease(msg);
    }
    free(buf);
}
#endif

#ifdef UNTETHER  // /dev/console
#define LOG(fmt, ...) fprintf(stderr, "[i] " fmt, ##__VA_ARGS__)
#define ERR(fmt, ...) fprintf(stderr, "[err] " fmt, ##__VA_ARGS__)
#define DEBUG(str, args...) \
    do {                    \
    } while (0)
#elif JBME
#define LOG(fmt, ...) syslog(LOG_ERR, "[i] " fmt, ##__VA_ARGS__)
#define ERR(fmt, ...) wtfis_alert(CFSTR("Error"), fmt, ##__VA_ARGS__)
#define DEBUG(str, args...) \
    do {                    \
    } while (0)
#else  // app: LOG -> syslog, ERR -> SpringBoard alert
#define LOG(fmt, ...) syslog(LOG_ERR, "[i] " fmt, ##__VA_ARGS__)
#define ERR(fmt, ...) wtfis_alert(CFSTR("Error"), fmt, ##__VA_ARGS__)
#define DEBUG(str, args...) \
    do {                    \
    } while (0)
#endif

extern char** environ;

struct kstruct_offsets {
    /* struct task */
    uint32_t task_next;
    uint32_t task_prev;
    uint32_t task_itk_space;
    uint32_t task_bsd_info;

    /* struct ipc_port */
    uint32_t ipc_port_ip_receiver;
    uint32_t ipc_port_ip_kobject;
    uint32_t ipc_port_ip_srights;

    /* struct proc */
    uint32_t proc_pid;
    uint32_t proc_p_fd;
    uint32_t proc_p_ucred;

    /* struct filedesc */
    uint32_t filedesc_fd_ofiles;

    /* struct fileproc */
    uint32_t fileproc_f_fglob;

    /* struct fileglob */
    uint32_t fileglob_fg_data;

    /* struct pipe */
    uint32_t pipe_buffer;

    /* struct ipc_space */
    uint32_t ipc_space_is_table;
};

struct pfind_addresses {
    uint64_t invalidate_tlb;
    uint64_t flushcache;
    uint64_t add_x0_x0_0x40;
    uint64_t cs_enforcement_disable;
    uint64_t amfi_goomw;
    uint64_t mount_common;
    uint64_t vm_fault_enter;
    uint64_t cred_label_update_execve;
    uint64_t tfp0;
    uint64_t ichdb_1;
    uint64_t ichdb_2;
    uint64_t mapio;
    uint64_t sb_trace;
    uint64_t kernel_pmap;
    uint64_t phys_addr;
    uint64_t root_patch;
    uint64_t sbops;
    uint64_t kernproc;
    uint64_t rootvnode;
};

struct trigon_addresses {
    mach_port_t tfp0;
    uint64_t cpu_ttep;
    uint64_t kVirtbase;
    uint64_t kVirtEnd;
    uint64_t kPhysbase;
    uint64_t slide;
    uint64_t self_task;
    uint64_t kernproc;
    uint64_t selfproc;
    uint64_t gVirtBase;
    uint64_t gPhysBase;
};

extern struct trigon_addresses ta;

#endif /* WTFIS_COMMON_H */
