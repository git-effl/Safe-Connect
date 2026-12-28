/*
 * Clean-room silent taiHEN kernel plugin for Safe-Connect.
 * Intercepts module loading and file/stat opens strictly for the exact 6 target files:
 *   1. vs0:sys/external/libssl.suprx
 *   2. vs0:sys/external/libhttp.suprx
 *   3. vs0:data/external/cert/CA_LIST.cer
 *   4. vs0:sys/external/np_manager.suprx
 *   5. vs0:sys/external/np_commerce2.suprx
 *   6. vs0:data/external/webcore/ScePsp2Compat.suprx
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/io/fcntl.h>
#include <psp2kern/io/stat.h>
#include <taihen.h>
#include "redirect.h"

#define PLUGIN_NAME    "Safe-Connect Kernel Plugin"
#define PLUGIN_VERSION "1.4.4"

#define DIAG_DIR_UX0   "ux0:data"
#define DIAG_LOG_UX0   "ux0:data/safeconnect.log"
#define DIAG_DIR_UR0   "ur0:data"
#define DIAG_LOG_UR0   "ur0:data/safeconnect.log"
#define DIAG_RING_SIZE 16
#define SCE_KERNEL_ERROR_EXCLUSIVE_LOAD  ((int)0x8002D009U)
#define SCE_KERNEL_ERROR_ALREADY_STARTED ((int)0x8002D010U)

/* Verified VitaSDK kernel/user library & function NIDs (FW 3.60 / 3.63-3.74) */
#define NID_LIB_MODULEMGR_DRIVER      0xD4A60A52
#define NID_LIB_MODULEMGR_KERNEL_360  0xC445FA63
#define NID_LIB_MODULEMGR_KERNEL_363  0x92C9FFC2
#define NID_LIB_MODULEMGR_USER        0xEAED1616
#define NID_LIB_IOFILEMGR_DRIVER      0x40FD29C7
#define NID_LIB_IOFILEMGR_USER        0xF2FF276E

#define NID_LOAD_START_MOD_FOR_PID         0x9D953C22
#define NID_LOAD_START_SHARED_MOD_FOR_PID  0xE2ADEF8D
#define NID_LOAD_MOD_FOR_PID_360           0xFA21D8CB
#define NID_LOAD_MOD_FOR_PID_363           0x4E85022D
#define NID_USER_LOAD_MODULE               0xB4C5EF9E
#define NID_USER_LOAD_START_MODULE         0x60647592

#define NID_IO_OPEN                        0x75192972
#define NID_IO_OPEN_FOR_PID                0xC3D34965
#define NID_IO_GETSTAT                     0x75C96D25
#define NID_USER_IO_OPEN                   0xCC67B6FD
#define NID_USER_IO_GETSTAT                0x8E7E11F2

#define NID_AUTHMGR_CMP_SW_VER             0xABAB8466
#define NID_ACMGR_ALLOW_MS_MOUNT_DRV       0x0B6E6CD7
#define NID_ACMGR_ALLOW_MS_MOUNT_KRN       0xF5AD56E4
#define NID_ACMGR_IS_SYSTEM_DRV            0x8612B243
#define NID_ACMGR_IS_SYSTEM_KRN            0x930CD037

#define ACTIVE_THREAD_SLOTS 16

static volatile int s_active_mod_count = 0;
static volatile int s_active_io_count = 0;
static volatile SceUID s_active_mod_thids[ACTIVE_THREAD_SLOTS];
static volatile SceUID s_active_io_thids[ACTIVE_THREAD_SLOTS];

static SceUID s_hook_load_start_mod = -1;
static SceUID s_hook_load_start_shared_mod = -1;
static SceUID s_hook_load_mod = -1;
static SceUID s_hook_user_load_mod = -1;
static SceUID s_hook_user_load_start_mod = -1;
static SceUID s_hook_io_open = -1;
static SceUID s_hook_io_open_for_pid = -1;
static SceUID s_hook_io_getstat = -1;
static SceUID s_hook_user_io_open = -1;
static SceUID s_hook_user_io_getstat = -1;
static SceUID s_hook_cmp_sw_ver = -1;
static SceUID s_hook_io_ac_ms_drv = -1;
static SceUID s_hook_io_ac_ms_krn = -1;
static SceUID s_hook_io_ac_sys_drv = -1;
static SceUID s_hook_io_ac_sys_krn = -1;

static tai_hook_ref_t s_ref_load_start_mod;
static tai_hook_ref_t s_ref_load_start_shared_mod;
static tai_hook_ref_t s_ref_load_mod;
static tai_hook_ref_t s_ref_user_load_mod;
static tai_hook_ref_t s_ref_user_load_start_mod;
static tai_hook_ref_t s_ref_io_open;
static tai_hook_ref_t s_ref_io_open_for_pid;
static tai_hook_ref_t s_ref_io_getstat;
static tai_hook_ref_t s_ref_user_io_open;
static tai_hook_ref_t s_ref_user_io_getstat;
static tai_hook_ref_t s_ref_cmp_sw_ver;
static tai_hook_ref_t s_ref_io_ac_ms_drv;
static tai_hook_ref_t s_ref_io_ac_ms_krn;
static tai_hook_ref_t s_ref_io_ac_sys_drv;
static tai_hook_ref_t s_ref_io_ac_sys_krn;

static void slot_push(volatile SceUID *slots, volatile int *count, SceUID thid) {
    if (thid <= 0) return;
    for (int i = 0; i < ACTIVE_THREAD_SLOTS; i++) {
        if (__sync_bool_compare_and_swap(&slots[i], -1, thid)) {
            __sync_add_and_fetch(count, 1);
            return;
        }
    }
}

static void slot_pop(volatile SceUID *slots, volatile int *count, SceUID thid) {
    if (thid <= 0) return;
    for (int i = 0; i < ACTIVE_THREAD_SLOTS; i++) {
        if (__sync_bool_compare_and_swap(&slots[i], thid, -1)) {
            __sync_sub_and_fetch(count, 1);
            return;
        }
    }
}

static int slot_contains(const volatile SceUID *slots, volatile int *count, SceUID thid) {
    if (thid <= 0 || __atomic_load_n(count, __ATOMIC_ACQUIRE) <= 0) return 0;
    for (int i = 0; i < ACTIVE_THREAD_SLOTS; i++) {
        if (__atomic_load_n(&slots[i], __ATOMIC_ACQUIRE) == thid) {
            return 1;
        }
    }
    return 0;
}

typedef enum {
    DIAG_HOOK_NONE = 0,
    DIAG_HOOK_LSM,
    DIAG_HOOK_LSSM,
    DIAG_HOOK_LM,
    DIAG_HOOK_ULM,
    DIAG_HOOK_ULSM,
    DIAG_HOOK_IO,
    DIAG_HOOK_IOP,
    DIAG_HOOK_GS,
    DIAG_HOOK_UIO,
    DIAG_HOOK_UGS
} DiagHookId;

typedef struct {
    volatile uint32_t ok;
    volatile uint32_t fail;
    volatile uint32_t stock;
    volatile int32_t last_res;
    volatile uint8_t last_hook;
} DiagTargetStat;

typedef struct {
    uint32_t seq;
    int32_t res;
    int8_t idx;
    uint8_t hook;
    uint8_t kind; /* 0=ok, 1=fail, 2=stock */
    uint8_t pad;
} DiagEvent;

static DiagTargetStat s_diag_targets[TARGET_FILE_COUNT];
static DiagEvent s_diag_ring[DIAG_RING_SIZE];
static volatile uint32_t s_diag_seq = 0;
static volatile int s_diag_stop = 0;
static SceUID s_diag_thid = -1;
static char s_diag_buf[1536];
static RedirectStatus s_diag_status;

static const char *diag_hook_name(uint8_t hook) {
    switch (hook) {
        case DIAG_HOOK_LSM:  return "lsm";
        case DIAG_HOOK_LSSM: return "lssm";
        case DIAG_HOOK_LM:   return "lm";
        case DIAG_HOOK_ULM:  return "ulm";
        case DIAG_HOOK_ULSM: return "ulsm";
        case DIAG_HOOK_IO:   return "io";
        case DIAG_HOOK_IOP:  return "iop";
        case DIAG_HOOK_GS:   return "gs";
        case DIAG_HOOK_UIO:  return "uio";
        case DIAG_HOOK_UGS:  return "ugs";
        default:             return "none";
    }
}

static void diag_record(const char *orig_path, uint8_t hook, int32_t res, uint8_t kind) {
    int idx = redirect_find_index(orig_path);
    if (idx < 0 || idx >= TARGET_FILE_COUNT) {
        return;
    }

    if (kind == 0U) {
        __sync_add_and_fetch(&s_diag_targets[idx].ok, 1U);
    } else if (kind == 1U) {
        __sync_add_and_fetch(&s_diag_targets[idx].fail, 1U);
    } else {
        __sync_add_and_fetch(&s_diag_targets[idx].stock, 1U);
    }
    __atomic_store_n(&s_diag_targets[idx].last_res, res, __ATOMIC_RELEASE);
    __atomic_store_n(&s_diag_targets[idx].last_hook, hook, __ATOMIC_RELEASE);

    uint32_t seq = __sync_add_and_fetch(&s_diag_seq, 1U);
    uint32_t slot = (seq - 1U) & (DIAG_RING_SIZE - 1U);
    s_diag_ring[slot].seq = seq;
    s_diag_ring[slot].res = res;
    s_diag_ring[slot].idx = (int8_t)idx;
    s_diag_ring[slot].hook = hook;
    s_diag_ring[slot].kind = kind;
    s_diag_ring[slot].pad = 0;
}

static int should_mark_failed(int res) {
    return (res < 0 &&
            res != SCE_KERNEL_ERROR_EXCLUSIVE_LOAD &&
            res != SCE_KERNEL_ERROR_ALREADY_STARTED);
}

static int diag_write_file(const char *dir, const char *path, size_t len) {
    (void)ksceIoMkdir(dir, 0777);
    SceUID fd = ksceIoOpen(path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    if (fd < 0) {
        return 0;
    }
    SceSSize wr = ksceIoWrite(fd, s_diag_buf, (SceSize)len);
    ksceIoClose(fd);
    return (wr > 0) ? 1 : 0;
}

static int diag_write_snapshot(void) {
    redirect_get_status(&s_diag_status);

    size_t pos = 0;
    size_t cap = sizeof(s_diag_buf);
    int n = snprintf(
        s_diag_buf + pos, cap - pos,
        "Safe-Connect %s\n"
        "hooks: lsm=%d lssm=%d lm=%d ulm=%d ulsm=%d cmp=%d io=%d iop=%d gs=%d uio=%d ugs=%d\n"
        "ac: ms_d=%d ms_k=%d sys_d=%d sys_k=%d\n",
        PLUGIN_VERSION,
        (int)s_hook_load_start_mod, (int)s_hook_load_start_shared_mod,
        (int)s_hook_load_mod, (int)s_hook_user_load_mod,
        (int)s_hook_user_load_start_mod, (int)s_hook_cmp_sw_ver,
        (int)s_hook_io_open, (int)s_hook_io_open_for_pid,
        (int)s_hook_io_getstat, (int)s_hook_user_io_open,
        (int)s_hook_user_io_getstat,
        (int)s_hook_io_ac_ms_drv, (int)s_hook_io_ac_ms_krn,
        (int)s_hook_io_ac_sys_drv, (int)s_hook_io_ac_sys_krn
    );
    if (n > 0 && (size_t)n < cap - pos) {
        pos += (size_t)n;
    }

    for (int i = 0; i < TARGET_FILE_COUNT && pos < cap; i++) {
        const RedirectItem *it = &s_diag_status.items[i];
        n = snprintf(
            s_diag_buf + pos, cap - pos,
            "%d %s src=%c%c%c f=%d ok=%u fail=%u stk=%u last=0x%08X h=%s\n",
            i,
            it->card_filename,
            it->uma0_available ? 'M' : '-',
            it->ux0_available ? 'X' : '-',
            it->ur0_available ? 'R' : '-',
            it->failed ? 1 : 0,
            (unsigned int)__atomic_load_n(&s_diag_targets[i].ok, __ATOMIC_ACQUIRE),
            (unsigned int)__atomic_load_n(&s_diag_targets[i].fail, __ATOMIC_ACQUIRE),
            (unsigned int)__atomic_load_n(&s_diag_targets[i].stock, __ATOMIC_ACQUIRE),
            (unsigned int)__atomic_load_n(&s_diag_targets[i].last_res, __ATOMIC_ACQUIRE),
            diag_hook_name(__atomic_load_n(&s_diag_targets[i].last_hook, __ATOMIC_ACQUIRE))
        );
        if (n > 0 && (size_t)n < cap - pos) {
            pos += (size_t)n;
        }
    }

    uint32_t cur_seq = __atomic_load_n(&s_diag_seq, __ATOMIC_ACQUIRE);
    uint32_t start = (cur_seq > DIAG_RING_SIZE) ? (cur_seq - DIAG_RING_SIZE) : 0U;
    if (pos < cap) {
        n = snprintf(s_diag_buf + pos, cap - pos, "events(%u):\n", (unsigned int)cur_seq);
        if (n > 0 && (size_t)n < cap - pos) {
            pos += (size_t)n;
        }
    }
    for (uint32_t s = start; s < cur_seq && pos < cap; s++) {
        DiagEvent ev = s_diag_ring[s & (DIAG_RING_SIZE - 1U)];
        if (ev.seq != s + 1U) {
            continue;
        }
        const char *kstr = (ev.kind == 0U) ? "OK" : ((ev.kind == 1U) ? "FL" : "ST");
        n = snprintf(
            s_diag_buf + pos, cap - pos,
            " %u %s [%d] %s 0x%08X\n",
            (unsigned int)ev.seq, kstr, (int)ev.idx,
            diag_hook_name(ev.hook), (unsigned int)ev.res
        );
        if (n > 0 && (size_t)n < cap - pos) {
            pos += (size_t)n;
        }
    }

    int ux0_ok = diag_write_file(DIAG_DIR_UX0, DIAG_LOG_UX0, pos);
    if (!ux0_ok) {
        (void)diag_write_file(DIAG_DIR_UR0, DIAG_LOG_UR0, pos);
    }
    return ux0_ok;
}

static int diag_writer_thread(SceSize args, void *argp) {
    (void)args;
    (void)argp;

    /* Wait 3 seconds so ux0:/ur0:/uma0: finish mounting at boot */
    for (int i = 0; i < 6 && !__atomic_load_n(&s_diag_stop, __ATOMIC_ACQUIRE); i++) {
        ksceKernelDelayThread(500000U);
    }

    uint32_t written_seq = 0;
    int wrote_ux0 = 0;
    int cooldown = 0;

    while (!__atomic_load_n(&s_diag_stop, __ATOMIC_ACQUIRE)) {
        uint32_t cur_seq = __atomic_load_n(&s_diag_seq, __ATOMIC_ACQUIRE);
        if ((!wrote_ux0 || cur_seq != written_seq) && cooldown <= 0) {
            if (diag_write_snapshot()) {
                wrote_ux0 = 1;
                written_seq = cur_seq;
            }
            cooldown = 4; /* ~2 seconds between writes/retries */
        } else if (cooldown > 0) {
            cooldown--;
        }
        ksceKernelDelayThread(500000U);
    }

    if (!wrote_ux0 || written_seq != __atomic_load_n(&s_diag_seq, __ATOMIC_ACQUIRE)) {
        (void)diag_write_snapshot();
    }
    return 0;
}

static int ksceSblAuthMgrCompareSwVersion_patched(int version) {
    int res = TAI_CONTINUE(int, s_ref_cmp_sw_ver, version);
    if (__atomic_load_n(&s_active_mod_count, __ATOMIC_ACQUIRE) > 0 &&
        slot_contains(s_active_mod_thids, &s_active_mod_count, ksceKernelGetThreadId())) {
        return 0;
    }
    return res;
}

#define DEFINE_IO_AC_HOOK(func_name, ref_name) \
    static int func_name(SceUID pid) { \
        int res = TAI_CONTINUE(int, ref_name, pid); \
        if (__atomic_load_n(&s_active_io_count, __ATOMIC_ACQUIRE) > 0 && \
            slot_contains(s_active_io_thids, &s_active_io_count, ksceKernelGetThreadId())) { \
            return 1; \
        } \
        return res; \
    }

DEFINE_IO_AC_HOOK(io_ac_ms_drv_patched, s_ref_io_ac_ms_drv)
DEFINE_IO_AC_HOOK(io_ac_ms_krn_patched, s_ref_io_ac_ms_krn)
DEFINE_IO_AC_HOOK(io_ac_sys_drv_patched, s_ref_io_ac_sys_drv)
DEFINE_IO_AC_HOOK(io_ac_sys_krn_patched, s_ref_io_ac_sys_krn)

#define HOOK_PATH_BUF_LEN 64

static int is_vs0_prefix(const char *path) {
    return (path != NULL &&
            path[0] == 'v' &&
            path[1] == 's' &&
            path[2] == '0' &&
            path[3] == ':');
}

static int is_user_ptr(const void *ptr) {
    /* On PS Vita (TTBCR.N = 2), kernel space is 0x00000000-0x3FFFFFFF and
     * user TTBR1 mappings reside at >= 0x40000000 (0x80000000-0xFFFFFFFF).
     * Reject NULL and kernel addresses before calling user safe-copy helpers. */
    uintptr_t addr = (uintptr_t)ptr;
    return (addr >= 0x40000000U);
}

static int copy_user_path(char *dst, size_t dst_size, const char *user_src) {
    if (!dst || dst_size < 5U || !is_user_ptr(user_src)) {
        return 0;
    }
    int copied = ksceKernelStrncpyFromUser(dst, user_src, (SceSize)dst_size);
    if (copied < 4 || copied >= (int)dst_size) {
        return 0;
    }
    dst[copied] = '\0';
    return is_vs0_prefix(dst);
}

static int is_readonly_open(int flags) {
    return ((flags & (SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC)) == 0);
}

static SceUID ksceKernelLoadStartModuleForPid_patched(
    SceUID pid, const char *path, SceSize args, void *argp,
    int flags, SceKernelLMOption *option, int *status
) {
    if (is_vs0_prefix(path)) {
        char redirected_path[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(path, redirected_path, sizeof(redirected_path))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_load_start_mod,
                                      pid, redirected_path, args, argp, flags, option, status);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                diag_record(path, DIAG_HOOK_LSM, (int32_t)res, 0U);
                return res;
            }
            diag_record(path, DIAG_HOOK_LSM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                /* Redirected load failed (e.g. 0x800F0516 / C1-6703-6): fall back to stock vs0: */
                redirect_mark_failed(path);
            }
        } else {
            diag_record(path, DIAG_HOOK_LSM, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_load_start_mod,
                        pid, path, args, argp, flags, option, status);
}

static SceUID ksceKernelLoadStartSharedModuleForPid_patched(
    SceUID pid, const char *path, SceSize args, void *argp,
    int flags, SceKernelLMOption *option, int *status
) {
    if (is_vs0_prefix(path)) {
        char redirected_path[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(path, redirected_path, sizeof(redirected_path))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_load_start_shared_mod,
                                      pid, redirected_path, args, argp, flags, option, status);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                diag_record(path, DIAG_HOOK_LSSM, (int32_t)res, 0U);
                return res;
            }
            diag_record(path, DIAG_HOOK_LSSM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(path);
            }
        } else {
            diag_record(path, DIAG_HOOK_LSSM, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_load_start_shared_mod,
                        pid, path, args, argp, flags, option, status);
}

static SceUID ksceKernelLoadModuleForPid_patched(
    SceUID pid, const char *path, int flags, SceKernelLMOption *option
) {
    if (is_vs0_prefix(path)) {
        char redirected_path[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(path, redirected_path, sizeof(redirected_path))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_load_mod,
                                      pid, redirected_path, flags, option);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                diag_record(path, DIAG_HOOK_LM, (int32_t)res, 0U);
                return res;
            }
            diag_record(path, DIAG_HOOK_LM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(path);
            }
        } else {
            diag_record(path, DIAG_HOOK_LM, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_load_mod, pid, path, flags, option);
}

static SceUID _sceKernelLoadModule_patched(
    const char *user_path, SceUInt32 flags, const void *option
) {
    char kpath[HOOK_PATH_BUF_LEN];
    char redirected_path[HOOK_PATH_BUF_LEN];

    if (copy_user_path(kpath, sizeof(kpath), user_path)) {
        if (redirect_resolve_path(kpath, redirected_path, sizeof(redirected_path))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_user_load_mod, user_path, flags, option);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                diag_record(kpath, DIAG_HOOK_ULM, (int32_t)res, 0U);
                return res;
            }
            diag_record(kpath, DIAG_HOOK_ULM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(kpath);
            }
        } else {
            diag_record(kpath, DIAG_HOOK_ULM, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_user_load_mod, user_path, flags, option);
}

static SceUID _sceKernelLoadStartModule_patched(
    const char *user_path, SceSize args, const void *argp, const void *pParam
) {
    char kpath[HOOK_PATH_BUF_LEN];
    char redirected_path[HOOK_PATH_BUF_LEN];

    if (copy_user_path(kpath, sizeof(kpath), user_path)) {
        if (redirect_resolve_path(kpath, redirected_path, sizeof(redirected_path))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_user_load_start_mod,
                                      user_path, args, argp, pParam);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                diag_record(kpath, DIAG_HOOK_ULSM, (int32_t)res, 0U);
                return res;
            }
            diag_record(kpath, DIAG_HOOK_ULSM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(kpath);
            }
        } else {
            diag_record(kpath, DIAG_HOOK_ULSM, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_user_load_start_mod, user_path, args, argp, pParam);
}

static SceUID ksceIoOpen_patched(const char *file, int flags, SceMode mode) {
    if (is_readonly_open(flags) && is_vs0_prefix(file)) {
        char redirected_file[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(file, redirected_file, sizeof(redirected_file))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_io_open, redirected_file, flags, mode);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            if (res >= 0) {
                diag_record(file, DIAG_HOOK_IO, (int32_t)res, 0U);
                return res;
            }
            diag_record(file, DIAG_HOOK_IO, (int32_t)res, 1U);
        } else {
            diag_record(file, DIAG_HOOK_IO, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_io_open, file, flags, mode);
}

static SceUID ksceIoOpenForPid_patched(SceUID pid, const char *file, int flags, SceMode mode) {
    if (is_readonly_open(flags) && is_vs0_prefix(file)) {
        char redirected_file[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(file, redirected_file, sizeof(redirected_file))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_io_open_for_pid, pid, redirected_file, flags, mode);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            if (res >= 0) {
                diag_record(file, DIAG_HOOK_IOP, (int32_t)res, 0U);
                return res;
            }
            diag_record(file, DIAG_HOOK_IOP, (int32_t)res, 1U);
        } else {
            diag_record(file, DIAG_HOOK_IOP, 0, 2U);
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_io_open_for_pid, pid, file, flags, mode);
}

static int ksceIoGetstat_patched(const char *file, SceIoStat *stat) {
    if (is_vs0_prefix(file)) {
        char redirected_file[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(file, redirected_file, sizeof(redirected_file))) {
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            int res = TAI_CONTINUE(int, s_ref_io_getstat, redirected_file, stat);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            if (res >= 0) {
                diag_record(file, DIAG_HOOK_GS, (int32_t)res, 0U);
                return res;
            }
            diag_record(file, DIAG_HOOK_GS, (int32_t)res, 1U);
        } else {
            diag_record(file, DIAG_HOOK_GS, 0, 2U);
        }
    }

    return TAI_CONTINUE(int, s_ref_io_getstat, file, stat);
}

static SceUID _sceIoOpen_patched(
    const char *user_file, int flags, SceMode mode, const void *opt
) {
    if (is_readonly_open(flags)) {
        char kfile[HOOK_PATH_BUF_LEN];
        char redirected_file[HOOK_PATH_BUF_LEN];

        if (copy_user_path(kfile, sizeof(kfile), user_file)) {
            if (redirect_resolve_path(kfile, redirected_file, sizeof(redirected_file))) {
                SceUID pid = ksceKernelGetProcessId();
                SceUID thid = ksceKernelGetThreadId();
                SceUID kfd = -1;

                slot_push(s_active_io_thids, &s_active_io_count, thid);
                if (s_hook_io_open_for_pid >= 0) {
                    kfd = TAI_CONTINUE(SceUID, s_ref_io_open_for_pid,
                                       pid, redirected_file, flags, mode);
                }
                if (kfd < 0) {
                    if (s_hook_io_open >= 0) {
                        kfd = TAI_CONTINUE(SceUID, s_ref_io_open, redirected_file, flags, mode);
                    } else {
                        kfd = ksceIoOpen(redirected_file, flags, mode);
                    }
                }
                slot_pop(s_active_io_thids, &s_active_io_count, thid);

                if (kfd >= 0) {
                    SceUID ufd = ksceKernelCreateUserUid(pid, kfd);
                    if (ufd >= 0) {
                        diag_record(kfile, DIAG_HOOK_UIO, (int32_t)ufd, 0U);
                        return ufd;
                    }
                    diag_record(kfile, DIAG_HOOK_UIO, (int32_t)ufd, 1U);
                    ksceIoClose(kfd);
                } else {
                    diag_record(kfile, DIAG_HOOK_UIO, (int32_t)kfd, 1U);
                }
            } else {
                diag_record(kfile, DIAG_HOOK_UIO, 0, 2U);
            }
        }
    }

    return TAI_CONTINUE(SceUID, s_ref_user_io_open, user_file, flags, mode, opt);
}

static int _sceIoGetstat_patched(
    const char *user_file, SceIoStat *user_stat, const void *opt
) {
    if (is_user_ptr(user_stat)) {
        char kfile[HOOK_PATH_BUF_LEN];
        char redirected_file[HOOK_PATH_BUF_LEN];

        if (copy_user_path(kfile, sizeof(kfile), user_file)) {
            if (redirect_resolve_path(kfile, redirected_file, sizeof(redirected_file))) {
                SceIoStat kstat;
                memset(&kstat, 0, sizeof(kstat));
                SceUID thid = ksceKernelGetThreadId();
                slot_push(s_active_io_thids, &s_active_io_count, thid);
                int res = (s_hook_io_getstat >= 0)
                    ? TAI_CONTINUE(int, s_ref_io_getstat, redirected_file, &kstat)
                    : ksceIoGetstat(redirected_file, &kstat);
                slot_pop(s_active_io_thids, &s_active_io_count, thid);
                if (res >= 0) {
                    diag_record(kfile, DIAG_HOOK_UGS, (int32_t)res, 0U);
                    int cp = ksceKernelCopyToUser(user_stat, &kstat, sizeof(kstat));
                    return (cp < 0) ? cp : res;
                }
                diag_record(kfile, DIAG_HOOK_UGS, (int32_t)res, 1U);
            } else {
                diag_record(kfile, DIAG_HOOK_UGS, 0, 2U);
            }
        }
    }

    return TAI_CONTINUE(int, s_ref_user_io_getstat, user_file, user_stat, opt);
}

void _start() __attribute__((weak, alias("module_start")));

int module_start(SceSize args, void *argp) {
    (void)args;
    (void)argp;

    s_active_mod_count = 0;
    s_active_io_count = 0;
    for (int i = 0; i < ACTIVE_THREAD_SLOTS; i++) {
        s_active_mod_thids[i] = -1;
        s_active_io_thids[i] = -1;
    }

    memset(s_diag_targets, 0, sizeof(s_diag_targets));
    memset(s_diag_ring, 0, sizeof(s_diag_ring));
    s_diag_seq = 0;
    s_diag_stop = 0;
    s_diag_thid = -1;

    redirect_init();

    /* Hook SceKernelModulemgr -> SceModulemgrForDriver exports */
    s_hook_load_start_mod = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_load_start_mod,
        "SceKernelModulemgr",
        NID_LIB_MODULEMGR_DRIVER,
        NID_LOAD_START_MOD_FOR_PID,
        ksceKernelLoadStartModuleForPid_patched
    );

    s_hook_load_start_shared_mod = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_load_start_shared_mod,
        "SceKernelModulemgr",
        NID_LIB_MODULEMGR_DRIVER,
        NID_LOAD_START_SHARED_MOD_FOR_PID,
        ksceKernelLoadStartSharedModuleForPid_patched
    );

    /* Hook SceKernelModulemgr -> SceModulemgrForKernel (FW 3.60, fallback to FW 3.63-3.74) */
    s_hook_load_mod = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_load_mod,
        "SceKernelModulemgr",
        NID_LIB_MODULEMGR_KERNEL_360,
        NID_LOAD_MOD_FOR_PID_360,
        ksceKernelLoadModuleForPid_patched
    );
    if (s_hook_load_mod < 0) {
        s_hook_load_mod = taiHookFunctionExportForKernel(
            KERNEL_PID,
            &s_ref_load_mod,
            "SceKernelModulemgr",
            NID_LIB_MODULEMGR_KERNEL_363,
            NID_LOAD_MOD_FOR_PID_363,
            ksceKernelLoadModuleForPid_patched
        );
    }

    /* Hook SceKernelModulemgr -> SceModulemgr user exports (constant NIDs across FW 3.60-3.74) */
    s_hook_user_load_mod = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_user_load_mod,
        "SceKernelModulemgr",
        NID_LIB_MODULEMGR_USER,
        NID_USER_LOAD_MODULE,
        _sceKernelLoadModule_patched
    );

    s_hook_user_load_start_mod = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_user_load_start_mod,
        "SceKernelModulemgr",
        NID_LIB_MODULEMGR_USER,
        NID_USER_LOAD_START_MODULE,
        _sceKernelLoadStartModule_patched
    );

    /* Optional sw-version check hook scoped exclusively to our 6 redirected files */
    s_hook_cmp_sw_ver = taiHookFunctionImportForKernel(
        KERNEL_PID,
        &s_ref_cmp_sw_ver,
        "SceKernelModulemgr",
        TAI_ANY_LIBRARY,
        NID_AUTHMGR_CMP_SW_VER,
        ksceSblAuthMgrCompareSwVersion_patched
    );

    /* Hook SceIofilemgr kernel + userland entry points for strict 6-file redirection */
    s_hook_io_open = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_io_open,
        "SceIofilemgr",
        NID_LIB_IOFILEMGR_DRIVER,
        NID_IO_OPEN,
        ksceIoOpen_patched
    );

    s_hook_io_open_for_pid = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_io_open_for_pid,
        "SceIofilemgr",
        NID_LIB_IOFILEMGR_DRIVER,
        NID_IO_OPEN_FOR_PID,
        ksceIoOpenForPid_patched
    );

    s_hook_io_getstat = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_io_getstat,
        "SceIofilemgr",
        NID_LIB_IOFILEMGR_DRIVER,
        NID_IO_GETSTAT,
        ksceIoGetstat_patched
    );

    s_hook_user_io_open = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_user_io_open,
        "SceIofilemgr",
        NID_LIB_IOFILEMGR_USER,
        NID_USER_IO_OPEN,
        _sceIoOpen_patched
    );

    s_hook_user_io_getstat = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_user_io_getstat,
        "SceIofilemgr",
        NID_LIB_IOFILEMGR_USER,
        NID_USER_IO_GETSTAT,
        _sceIoGetstat_patched
    );

    /* Optional sandbox ACL hooks scoped strictly while opening a matched Safe-Connect file */
    s_hook_io_ac_ms_drv = taiHookFunctionImportForKernel(
        KERNEL_PID, &s_ref_io_ac_ms_drv, "SceIofilemgr", TAI_ANY_LIBRARY,
        NID_ACMGR_ALLOW_MS_MOUNT_DRV, io_ac_ms_drv_patched);
    s_hook_io_ac_ms_krn = taiHookFunctionImportForKernel(
        KERNEL_PID, &s_ref_io_ac_ms_krn, "SceIofilemgr", TAI_ANY_LIBRARY,
        NID_ACMGR_ALLOW_MS_MOUNT_KRN, io_ac_ms_krn_patched);
    s_hook_io_ac_sys_drv = taiHookFunctionImportForKernel(
        KERNEL_PID, &s_ref_io_ac_sys_drv, "SceIofilemgr", TAI_ANY_LIBRARY,
        NID_ACMGR_IS_SYSTEM_DRV, io_ac_sys_drv_patched);
    s_hook_io_ac_sys_krn = taiHookFunctionImportForKernel(
        KERNEL_PID, &s_ref_io_ac_sys_krn, "SceIofilemgr", TAI_ANY_LIBRARY,
        NID_ACMGR_IS_SYSTEM_KRN, io_ac_sys_krn_patched);

    s_diag_thid = ksceKernelCreateThread(
        "scnt_diag",
        diag_writer_thread,
        0x10000100,
        0x2000,
        0,
        0,
        NULL
    );
    if (s_diag_thid >= 0) {
        if (ksceKernelStartThread(s_diag_thid, 0, NULL) < 0) {
            ksceKernelDeleteThread(s_diag_thid);
            s_diag_thid = -1;
        }
    }

    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, void *argp) {
    (void)args;
    (void)argp;

    __atomic_store_n(&s_diag_stop, 1, __ATOMIC_RELEASE);
    if (s_diag_thid >= 0) {
        int wait_stat = 0;
        SceUInt timeout = 2000000U;
        (void)ksceKernelWaitThreadEnd(s_diag_thid, &wait_stat, &timeout);
        (void)ksceKernelDeleteThread(s_diag_thid);
        s_diag_thid = -1;
    }

    if (s_hook_io_ac_sys_krn >= 0) taiHookReleaseForKernel(s_hook_io_ac_sys_krn, s_ref_io_ac_sys_krn);
    if (s_hook_io_ac_sys_drv >= 0) taiHookReleaseForKernel(s_hook_io_ac_sys_drv, s_ref_io_ac_sys_drv);
    if (s_hook_io_ac_ms_krn >= 0)  taiHookReleaseForKernel(s_hook_io_ac_ms_krn,  s_ref_io_ac_ms_krn);
    if (s_hook_io_ac_ms_drv >= 0)  taiHookReleaseForKernel(s_hook_io_ac_ms_drv,  s_ref_io_ac_ms_drv);
    if (s_hook_user_io_getstat >= 0) taiHookReleaseForKernel(s_hook_user_io_getstat, s_ref_user_io_getstat);
    if (s_hook_user_io_open >= 0)    taiHookReleaseForKernel(s_hook_user_io_open,    s_ref_user_io_open);
    if (s_hook_io_getstat >= 0)      taiHookReleaseForKernel(s_hook_io_getstat,      s_ref_io_getstat);
    if (s_hook_io_open_for_pid >= 0) taiHookReleaseForKernel(s_hook_io_open_for_pid, s_ref_io_open_for_pid);
    if (s_hook_io_open >= 0)         taiHookReleaseForKernel(s_hook_io_open,         s_ref_io_open);
    if (s_hook_cmp_sw_ver >= 0)      taiHookReleaseForKernel(s_hook_cmp_sw_ver,      s_ref_cmp_sw_ver);
    if (s_hook_user_load_start_mod >= 0) taiHookReleaseForKernel(s_hook_user_load_start_mod, s_ref_user_load_start_mod);
    if (s_hook_user_load_mod >= 0)   taiHookReleaseForKernel(s_hook_user_load_mod,   s_ref_user_load_mod);
    if (s_hook_load_mod >= 0)        taiHookReleaseForKernel(s_hook_load_mod,        s_ref_load_mod);
    if (s_hook_load_start_shared_mod >= 0) taiHookReleaseForKernel(s_hook_load_start_shared_mod, s_ref_load_start_shared_mod);
    if (s_hook_load_start_mod >= 0)  taiHookReleaseForKernel(s_hook_load_start_mod,  s_ref_load_start_mod);

    redirect_term();

    return SCE_KERNEL_STOP_SUCCESS;
}
