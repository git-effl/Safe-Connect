/*
 * Clean-room silent taiHEN kernel plugin for Safe-Connect.
 * 1) Redirects module loading & file/stat opens strictly for the exact 5 target files:
 *      1. vs0:sys/external/libssl.suprx
 *      2. vs0:sys/external/libhttp.suprx
 *      3. vs0:data/external/cert/CA_LIST.cer
 *      4. vs0:sys/external/np_commerce2.suprx
 *      5. vs0:data/external/webcore/ScePsp2Compat.suprx
 * 2) Redirects PSN host native.np.ac.playstation.net -> native-vita.np.ac.playstation.net:
 *      - Deploys SafeConnectNet user PRX to private modules (< 0xE0000000)
 *      - Patches shared-memory SceHttp/SceNet import stubs (>= 0xE0000000) via
 *        a kernel-allocated SCE_KERNEL_MEMBLOCK_TYPE_SHARED_RX trampoline.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/cpu/cache.h>
#include <psp2kern/io/fcntl.h>
#include <psp2kern/io/stat.h>
#include <taihen.h>
#include "redirect.h"
#include "shared_http_layout.h"
#include "shared_http_blob.h"
#include "user_suprx_blob.h"

#define PLUGIN_NAME    "Safe-Connect Kernel Plugin"
#define PLUGIN_VERSION "1.5.5"

#define DIAG_DIR_UX0    "ux0:data"
#define DIAG_LOG_UX0    "ux0:data/safeconnect.log"
#define DIAG_DIR_UR0    "ur0:data"
#define DIAG_LOG_UR0    "ur0:data/safeconnect.log"
#define USER_SUPRX_NAME "safeconnect_net.suprx"
#define USER_SUPRX_PATH_CAP 96
#define DIAG_RING_SIZE 16
#define DIAG_FIRST_FAILS 8

#define SCE_KERNEL_ERROR_EXCLUSIVE_LOAD  ((int)0x8002D009U)
#define SCE_KERNEL_ERROR_ALREADY_STARTED ((int)0x8002D010U)
#define SHARED_MEM_START                 ((uintptr_t)0xE0000000U)

/* Verified VitaSDK kernel/user library & function NIDs (FW 3.60 / 3.63-3.74) */
#define NID_LIB_MODULEMGR_DRIVER      0xD4A60A52U
#define NID_LIB_MODULEMGR_KERNEL_360  0xC445FA63U
#define NID_LIB_MODULEMGR_KERNEL_363  0x92C9FFC2U
#define NID_LIB_MODULEMGR_USER        0xEAED1616U
#define NID_LIB_IOFILEMGR_DRIVER      0x40FD29C7U
#define NID_LIB_IOFILEMGR_USER        0xF2FF276EU

#define NID_LOAD_START_MOD_FOR_PID         0x9D953C22U
#define NID_LOAD_START_SHARED_MOD_FOR_PID  0xE2ADEF8DU
#define NID_LOAD_MOD_FOR_PID_360           0xFA21D8CBU
#define NID_LOAD_MOD_FOR_PID_363           0x4E85022DU
#define NID_START_PRELOADING_360           0x432DCC7AU
#define NID_START_PRELOADING_363           0x998C7AE9U
#define NID_USER_LOAD_MODULE               0xB4C5EF9EU
#define NID_USER_LOAD_START_MODULE         0x60647592U

#define NID_IO_OPEN                        0x75192972U
#define NID_IO_OPEN_FOR_PID                0xC3D34965U
#define NID_IO_GETSTAT                     0x75C96D25U
#define NID_USER_IO_OPEN                   0xCC67B6FDU
#define NID_USER_IO_GETSTAT                0x8E7E11F2U

#define NID_AUTHMGR_CMP_SW_VER             0xABAB8466U
#define NID_ACMGR_ALLOW_MS_MOUNT_DRV       0x0B6E6CD7U
#define NID_ACMGR_ALLOW_MS_MOUNT_KRN       0xF5AD56E4U
#define NID_ACMGR_IS_SYSTEM_DRV            0x8612B243U
#define NID_ACMGR_IS_SYSTEM_KRN            0x930CD037U

/* SceHttp / SceNet userland NIDs for shared-memory import stub patching */
#define NID_LIB_HTTP            0xE8F15CDEU
#define NID_HTTP_CREATE_CONN    0xAEB3307EU
#define NID_HTTP_CREATE_CONN_U  0xC616C200U
#define NID_HTTP_CREATE_REQ_U   0xBD5DA1D0U
#define NID_HTTP_CREATE_REQ_U2  0x1B6B7983U
#define NID_LIB_NET             0x6BF8B2A2U
#define NID_NET_RESOLVE_NTOA    0x1EB11857U

#define ACTIVE_THREAD_SLOTS 16
#define MAX_NET_PIDS        16
#define MAX_SHARED_PATCHES  64

static volatile int s_active_mod_count = 0;
static volatile int s_active_io_count = 0;
static volatile int s_fallback_count = 0;
static volatile SceUID s_active_mod_thids[ACTIVE_THREAD_SLOTS];
static volatile SceUID s_active_io_thids[ACTIVE_THREAD_SLOTS];
static volatile SceUID s_fallback_thids[ACTIVE_THREAD_SLOTS];

static SceUID s_hook_load_start_mod = -1;
static SceUID s_hook_load_start_shared_mod = -1;
static SceUID s_hook_load_mod = -1;
static SceUID s_hook_preload = -1;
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
static tai_hook_ref_t s_ref_preload;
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

/* =========================================================================
 * Kernel Diagnostics & Crash-Free Ring Buffer
 * ========================================================================= */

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
    volatile int32_t fail_res;
    volatile uint8_t last_hook;
    volatile uint8_t fail_hook;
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
static DiagEvent s_diag_first_fails[DIAG_FIRST_FAILS];
static volatile uint32_t s_diag_seq = 0;
static volatile uint32_t s_diag_first_fail_count = 0;
static volatile int s_diag_stop = 0;
static SceUID s_diag_thid = -1;
static char s_diag_buf[2048];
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
        __atomic_store_n(&s_diag_targets[idx].fail_res, res, __ATOMIC_RELEASE);
        __atomic_store_n(&s_diag_targets[idx].fail_hook, hook, __ATOMIC_RELEASE);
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

    if (kind == 1U) {
        uint32_t fslot = __sync_fetch_and_add(&s_diag_first_fail_count, 1U);
        if (fslot < DIAG_FIRST_FAILS) {
            s_diag_first_fails[fslot].seq = seq;
            s_diag_first_fails[fslot].res = res;
            s_diag_first_fails[fslot].idx = (int8_t)idx;
            s_diag_first_fails[fslot].hook = hook;
            s_diag_first_fails[fslot].kind = kind;
            s_diag_first_fails[fslot].pad = 0;
        }
    }
}

static int should_mark_failed(int res) {
    uint32_t u = (uint32_t)res;
    if (res >= 0 ||
        res == SCE_KERNEL_ERROR_EXCLUSIVE_LOAD ||
        res == SCE_KERNEL_ERROR_ALREADY_STARTED) {
        return 0;
    }
    /* Mark permanently failed for this boot on SBL auth / invalid SELF / fatal module errors */
    if ((u & 0xFFFF0000U) == 0x800F0000U || (u & 0xFFFFFF00U) == 0x8002D000U) {
        return 1;
    }
    return 0;
}

typedef struct {
    int probed;
    uint32_t size;
    uint8_t hdr[8];
} DiagFileProbe;

static DiagFileProbe s_diag_probes[TARGET_FILE_COUNT];

static int diag_probe_failed_files(void) {
    RedirectStatus st;
    redirect_get_status(&st);
    if (st.base_dir[0] == '\0') {
        return 0;
    }
    int updated = 0;
    char path[96];
    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        if (s_diag_probes[i].probed || !st.items[i].available) {
            continue;
        }
        if (__atomic_load_n(&s_diag_targets[i].fail, __ATOMIC_ACQUIRE) == 0U) {
            continue;
        }
        const char *dir = st.items[i].uma0_available ? SD2VITA_SCNT_DIR
                        : st.items[i].ux0_available  ? MEMCARD_SCNT_DIR
                        : INTERNAL_SCNT_DIR;
        snprintf(path, sizeof(path), "%s/%s", dir, st.items[i].card_filename);
        SceIoStat fs;
        memset(&fs, 0, sizeof(fs));
        if (ksceIoGetstat(path, &fs) >= 0) {
            s_diag_probes[i].size = (uint32_t)fs.st_size;
            SceUID fd = ksceIoOpen(path, SCE_O_RDONLY, 0);
            if (fd >= 0) {
                memset(s_diag_probes[i].hdr, 0, sizeof(s_diag_probes[i].hdr));
                (void)ksceIoRead(fd, s_diag_probes[i].hdr, sizeof(s_diag_probes[i].hdr));
                ksceIoClose(fd);
            }
            s_diag_probes[i].probed = 1;
            updated = 1;
        }
    }
    return updated;
}

/* =========================================================================
 * PSN Host Redirection (User PRX Auto-Deploy + SHARED_RX Stub Patcher)
 * ========================================================================= */

typedef struct {
    SceUID uid;
    uintptr_t stub_addr;
} SharedStubPatch;

typedef struct {
    uint16_t size;
    uint16_t version;
    uint16_t flags;
    uint16_t num_functions;
    uint16_t num_vars;
    uint16_t num_tls_vars;
    uint32_t reserved1;
    uint32_t lib_nid;
    uint32_t lib_name_ptr;
    uint32_t reserved2;
    uint32_t func_nid_table;
    uint32_t func_entry_table;
    uint32_t var_nid_table;
    uint32_t var_entry_table;
    uint32_t tls_nid_table;
    uint32_t tls_entry_table;
} ScntModImports1;

typedef struct {
    uint16_t size;
    uint16_t version;
    uint16_t flags;
    uint16_t num_functions;
    uint32_t reserved1;
    uint32_t lib_nid;
    uint32_t lib_name_ptr;
    uint32_t func_nid_table;
    uint32_t func_entry_table;
    uint32_t unk1;
    uint32_t unk2;
} ScntModImports2;

typedef union {
    uint16_t size;
    ScntModImports1 t1;
    ScntModImports2 t2;
} ScntModImports;

typedef struct {
    uint16_t size;
    uint8_t lib_version[2];
    uint16_t attribute;
    uint16_t num_functions;
    uint16_t num_vars;
    uint16_t unk;
    uint32_t num_tls_vars;
    uint32_t lib_nid;
    uint32_t lib_name_ptr;
    uint32_t nid_table;
    uint32_t entry_table;
} ScntModExports;

static const char *const k_shared_http_importers[] = {
    "SceNpCommon",
    "SceNpManager",
    "SceNpWebApi",
    "SceNpBasic",
    "SceNpCommerce2",
    "SceNpMatching2",
    "SceNpScoreRanking",
    "SceNpSnsFacebook",
    "SceNpTrophy",
    "SceNpTus",
    "ScePsp2Compat",
    "SceWebkit",
    "SceDownload",
    "SceShell"
};

static SceUID s_net_mtx = -1;
static SceUID s_shrx_blk = -1;
static SceUID s_shrw_blk = -1;
static uintptr_t s_shrx_base = 0;
static void *s_shrw_base = NULL;
static SceSize s_shrx_align_sz = 0;

static SharedStubPatch s_shared_patches[MAX_SHARED_PATCHES];
static int s_shared_patch_count = 0;
static SceUID s_net_pids[MAX_NET_PIDS];
static uint32_t s_net_pid_cursor = 0;
static volatile int s_net_dirty = 0;

static volatile int s_user_suprx_ok = 0;
static volatile int s_net_inject_enabled = 0;
static char s_user_suprx_path[USER_SUPRX_PATH_CAP];
static char s_net_last_mod[32];
static volatile uint32_t s_net_load_ok = 0;
static volatile uint32_t s_net_load_fail = 0;
static volatile uint32_t s_net_load_skip = 0;
static volatile int32_t s_net_last_res = 0;
static volatile int32_t s_shared_alloc_res = 0;
static volatile int s_shared_alloc_step = 0;
static volatile uint32_t s_shared_exports_mask = 0;

static int resolve_and_write_user_suprx(char *out_path, size_t out_cap) {
    RedirectStatus st_dir;
    redirect_get_status(&st_dir);
    if (st_dir.base_dir[0] == '\0') {
        redirect_refresh_storage();
        redirect_get_status(&st_dir);
    }
    if (st_dir.base_dir[0] == '\0') {
        s_user_suprx_ok = 0;
        return 0;
    }

    char target_path[USER_SUPRX_PATH_CAP];
    int plen = snprintf(target_path, sizeof(target_path), "%s/%s",
                        st_dir.base_dir, USER_SUPRX_NAME);
    if (plen <= 0 || (size_t)plen >= sizeof(target_path)) {
        s_user_suprx_ok = -1;
        return 0;
    }

    /* Fast path if already verified at the exact same active directory */
    int already_ok = 0;
    if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
    if (s_user_suprx_ok > 0 && strcmp(s_user_suprx_path, target_path) == 0) {
        already_ok = 1;
    }
    if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);

    if (already_ok) {
        if (out_path && out_cap > 0U) {
            snprintf(out_path, out_cap, "%s", target_path);
        }
        return 1;
    }

    SceIoStat st;
    memset(&st, 0, sizeof(st));
    if (ksceIoGetstat(target_path, &st) >= 0 &&
        st.st_size == (SceOff)g_safeconnect_user_suprx_len) {
        if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
        snprintf(s_user_suprx_path, sizeof(s_user_suprx_path), "%s", target_path);
        s_user_suprx_ok = 1;
        if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);
        if (out_path && out_cap > 0U) {
            snprintf(out_path, out_cap, "%s", target_path);
        }
        return 1;
    }

    (void)ksceIoMkdir(st_dir.base_dir, 0777);
    SceUID fd = ksceIoOpen(target_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    if (fd < 0) {
        s_user_suprx_ok = (int)fd;
        return 0;
    }

    SceSize written = 0;
    int err = 0;
    while (written < g_safeconnect_user_suprx_len) {
        SceSSize wr = ksceIoWrite(fd, g_safeconnect_user_suprx + written,
                                  (SceSize)(g_safeconnect_user_suprx_len - written));
        if (wr <= 0) {
            err = (wr < 0) ? (int)wr : -1;
            break;
        }
        written += (SceSize)wr;
    }
    ksceIoClose(fd);

    if (written == g_safeconnect_user_suprx_len) {
        if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
        snprintf(s_user_suprx_path, sizeof(s_user_suprx_path), "%s", target_path);
        s_user_suprx_ok = 1;
        if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);
        if (out_path && out_cap > 0U) {
            snprintf(out_path, out_cap, "%s", target_path);
        }
        return 1;
    }
    s_user_suprx_ok = (err < 0) ? err : -1;
    return 0;
}

static int ensure_user_suprx_written(void) {
    return resolve_and_write_user_suprx(NULL, 0U);
}

static int get_user_suprx_path_if_ready(char *out_path, size_t out_cap) {
    if (!out_path || out_cap == 0U || s_user_suprx_ok <= 0) {
        return 0;
    }
    int ok = 0;
    if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
    if (s_user_suprx_ok > 0 && s_user_suprx_path[0] != '\0') {
        snprintf(out_path, out_cap, "%s", s_user_suprx_path);
        ok = 1;
    }
    if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);
    return ok;
}

static int is_boot_system_module_name(const char *name) {
    if (!name || name[0] == '\0') {
        return 1;
    }
    /* Allowlist user-facing Sony PSN/web apps while skipping Sce* boot/lock-screen daemons */
    if (strcmp(name, "SceStore") == 0 ||
        strcmp(name, "ScePsStore") == 0 ||
        strcmp(name, "SceWebBrowser") == 0 ||
        strcmp(name, "SceSettings") == 0) {
        return 0;
    }
    if (name[0] == 'S' && name[1] == 'c' && name[2] == 'e') {
        return 1;
    }
    return 0;
}

static void shared_http_flush_caches(void) {
    if (s_shrw_base && s_shrx_align_sz > 0U) {
        ksceKernelDcacheCleanInvalidateRange(s_shrw_base, s_shrx_align_sz);
    }
    uint32_t zero = 0U;
    __asm__ volatile (
        "dsb sy\n"
        "mcr p15, 0, %0, c7, c1, 0\n" /* ICIALLUIS: invalidate all L1 I-cache on all cores */
        "mcr p15, 0, %0, c7, c1, 6\n" /* BPIALLIS: invalidate branch predictors on all cores */
        "dsb sy\n"
        "isb sy\n"
        :
        : "r"(zero)
        : "memory"
    );
}

static void shared_http_alloc_trampoline(void) {
    if (s_shrx_base != 0U && s_shrw_base != NULL) {
        return;
    }

    static const struct {
        SceKernelMemBlockType type;
        SceUInt32 attr;
        int use_opt;
    } k_rx_attempts[] = {
        { SCE_KERNEL_MEMBLOCK_TYPE_USER_SHARED_SHARED_RX,  0U,       0 },
        { SCE_KERNEL_MEMBLOCK_TYPE_USER_SHARED_MAIN_RX,    0U,       0 },
        { SCE_KERNEL_MEMBLOCK_TYPE_USER_SHARED_SHARED_RX,  0x400000U, 1 },
        { SCE_KERNEL_MEMBLOCK_TYPE_USER_SHARED_MAIN_RX,    0x400000U, 1 },
        { SCE_KERNEL_MEMBLOCK_TYPE_USER_SHARED_CDIALOG_RX, 0U,       0 }
    };

    SceSize alloc_sz = (g_shared_http_raw_len + 0xFFFU) & ~0xFFFU;
    if (alloc_sz < 0x1000U) {
        alloc_sz = 0x1000U;
    }
    if (g_shared_http_raw_len > alloc_sz ||
        g_shared_http_raw_len < SHARED_HTTP_DATA_OFFSET + sizeof(SharedHttpData)) {
        s_shared_alloc_step = 13;
        s_shared_alloc_res = -4;
        return;
    }

    SceKernelAllocMemBlockKernelOpt opt;
    SceUID rx_blk = -1;
    uintptr_t rx_va = 0;
    int last_err = -1;
    int num_attempts = (int)(sizeof(k_rx_attempts) / sizeof(k_rx_attempts[0]));

    for (int i = 0; i < num_attempts; i++) {
        SceKernelAllocMemBlockKernelOpt *optp = NULL;
        if (k_rx_attempts[i].use_opt) {
            memset(&opt, 0, sizeof(opt));
            opt.size = sizeof(opt);
            opt.attr = k_rx_attempts[i].attr;
            optp = &opt;
        }
        s_shared_alloc_step = i + 1;
        SceUID blk = ksceKernelAllocMemBlock("scnt_shrx",
                                             k_rx_attempts[i].type,
                                             alloc_sz, optp);
        if (blk < 0) {
            last_err = (int)blk;
            continue;
        }

        uintptr_t va = 0;
        int res = ksceKernelGetMemBlockBase(blk, (void **)&va);
        if (res < 0 || va < SHARED_MEM_START) {
            last_err = (res < 0) ? res : -2;
            s_shared_alloc_step = 10;
            ksceKernelFreeMemBlock(blk);
            continue;
        }

        res = ksceKernelMapBlockUserVisible(blk);
        if (res < 0) {
            last_err = res;
            s_shared_alloc_step = 11;
            ksceKernelFreeMemBlock(blk);
            continue;
        }

        rx_blk = blk;
        rx_va = va;
        break;
    }

    if (rx_blk < 0) {
        s_shared_alloc_res = last_err;
        return;
    }

    s_shrx_blk = rx_blk;

    /* Allocate writable kernel mirror backed by the same physical pages */
    memset(&opt, 0, sizeof(opt));
    opt.size = sizeof(opt);
    opt.attr = 0x1000040U;
    opt.mirror_blockid = (SceUInt32)s_shrx_blk;

    s_shared_alloc_step = 12;
    s_shrw_blk = ksceKernelAllocMemBlock("scnt_shrw",
                                         SCE_KERNEL_MEMBLOCK_TYPE_RW_UNK0,
                                         0, &opt);
    if (s_shrw_blk < 0) {
        memset(&opt, 0, sizeof(opt));
        opt.size = sizeof(opt);
        opt.attr = 0x40U; /* HAS_MIRROR_BLOCKID */
        opt.mirror_blockid = (SceUInt32)s_shrx_blk;
        s_shrw_blk = ksceKernelAllocMemBlock("scnt_shrw",
                                             SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_ROOT_RW,
                                             alloc_sz, &opt);
    }
    if (s_shrw_blk < 0) {
        s_shared_alloc_res = s_shrw_blk;
        ksceKernelFreeMemBlock(s_shrx_blk);
        s_shrx_blk = -1;
        return;
    }

    void *rw_va = NULL;
    int res = ksceKernelGetMemBlockBase(s_shrw_blk, &rw_va);
    if (res < 0 || !rw_va) {
        s_shared_alloc_step = 14;
        s_shared_alloc_res = (res < 0) ? res : -3;
        ksceKernelFreeMemBlock(s_shrw_blk);
        ksceKernelFreeMemBlock(s_shrx_blk);
        s_shrw_blk = -1;
        s_shrx_blk = -1;
        return;
    }

    memcpy(rw_va, g_shared_http_raw, g_shared_http_raw_len);

    volatile SharedHttpData *d =
        (volatile SharedHttpData *)((uint8_t *)rw_va + SHARED_HTTP_DATA_OFFSET);
    if (d->magic != SHARED_HTTP_MAGIC) {
        s_shared_alloc_step = 15;
        s_shared_alloc_res = -5;
        ksceKernelFreeMemBlock(s_shrw_blk);
        ksceKernelFreeMemBlock(s_shrx_blk);
        s_shrw_blk = -1;
        s_shrx_blk = -1;
        return;
    }

    s_shrx_base = rx_va;
    s_shrw_base = rw_va;
    s_shrx_align_sz = (g_shared_http_raw_len + 0x3FU) & ~0x3FU;
    shared_http_flush_caches();
    s_shared_alloc_res = 1;
}

static void net_track_pid(SceUID pid) {
    if (pid <= 0 || pid == KERNEL_PID) {
        return;
    }
    for (int i = 0; i < MAX_NET_PIDS; i++) {
        if (s_net_pids[i] == pid) {
            __atomic_store_n(&s_net_dirty, 1, __ATOMIC_RELEASE);
            return;
        }
    }
    for (int i = 0; i < MAX_NET_PIDS; i++) {
        if (s_net_pids[i] <= 0) {
            s_net_pids[i] = pid;
            __atomic_store_n(&s_net_dirty, 1, __ATOMIC_RELEASE);
            return;
        }
    }
    uint32_t idx = __sync_fetch_and_add(&s_net_pid_cursor, 1U) % MAX_NET_PIDS;
    s_net_pids[idx] = pid;
    __atomic_store_n(&s_net_dirty, 1, __ATOMIC_RELEASE);
}

static void resolve_shared_lib_exports(
    SceUID pid, const char *modname, uint32_t lib_nid, volatile SharedHttpData *d
) {
    tai_module_info_t info;
    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    if (taiGetModuleInfoForKernel(pid, modname, &info) < 0) {
        return;
    }
    if (info.exports_start < SHARED_MEM_START || info.exports_end <= info.exports_start) {
        return;
    }

    uintptr_t cur = info.exports_start;
    while (cur < info.exports_end) {
        ScntModExports ex;
        memset(&ex, 0, sizeof(ex));
        if (ksceKernelCopyFromUserProc(pid, &ex, (const void *)cur, sizeof(ex)) < 0) {
            break;
        }
        if (ex.size < sizeof(ex)) {
            break;
        }

        if (ex.lib_nid == lib_nid && ex.num_functions > 0 &&
            ex.nid_table != 0U && ex.entry_table != 0U) {
            uint32_t total = ex.num_functions;
            for (uint32_t off = 0; off < total; off += 16U) {
                uint32_t chunk = total - off;
                if (chunk > 16U) chunk = 16U;

                uint32_t nids[16];
                uint32_t entries[16];
                if (ksceKernelCopyFromUserProc(pid, nids,
                                               (const void *)(ex.nid_table + off * 4U),
                                               chunk * 4U) < 0 ||
                    ksceKernelCopyFromUserProc(pid, entries,
                                               (const void *)(ex.entry_table + off * 4U),
                                               chunk * 4U) < 0) {
                    break;
                }

                for (uint32_t k = 0; k < chunk; k++) {
                    uintptr_t fn = (uintptr_t)entries[k];
                    if (fn < SHARED_MEM_START) {
                        continue;
                    }
                    if (lib_nid == NID_LIB_HTTP) {
                        if (nids[k] == NID_HTTP_CREATE_CONN) {
                            d->orig_conn = fn;
                            s_shared_exports_mask |= 1U;
                        } else if (nids[k] == NID_HTTP_CREATE_CONN_U) {
                            d->orig_conn_url = fn;
                            s_shared_exports_mask |= 2U;
                        } else if (nids[k] == NID_HTTP_CREATE_REQ_U) {
                            d->orig_req_url = fn;
                            s_shared_exports_mask |= 4U;
                        } else if (nids[k] == NID_HTTP_CREATE_REQ_U2) {
                            d->orig_req_url2 = fn;
                            s_shared_exports_mask |= 8U;
                        }
                    } else if (lib_nid == NID_LIB_NET) {
                        if (nids[k] == NID_NET_RESOLVE_NTOA) {
                            d->orig_net_resolve = fn;
                            s_shared_exports_mask |= 16U;
                        }
                    }
                }
            }
        }
        cur += ex.size;
    }
}

static int shared_stub_already_tracked(uintptr_t stub_addr) {
    for (int i = 0; i < s_shared_patch_count; i++) {
        if (s_shared_patches[i].uid >= 0 && s_shared_patches[i].stub_addr == stub_addr) {
            return 1;
        }
    }
    return 0;
}

static void patch_shared_stub(
    SceUID pid, uintptr_t stub_addr, uint32_t shrx_offset, uintptr_t orig_fn
) {
    if (orig_fn < SHARED_MEM_START ||
        stub_addr < SHARED_MEM_START ||
        (stub_addr & 3U) != 0U ||
        s_shrx_base == 0U ||
        s_shared_patch_count >= MAX_SHARED_PATCHES ||
        shared_stub_already_tracked(stub_addr)) {
        return;
    }

    uint32_t cur_words[2] = { 0U, 0U };
    if (ksceKernelCopyFromUserProc(pid, cur_words, (const void *)stub_addr, sizeof(cur_words)) < 0) {
        return;
    }
    if (cur_words[0] == 0xE51FF004U) {
        return;
    }

    uint32_t patch_words[2];
    patch_words[0] = 0xE51FF004U; /* ldr pc, [pc, #-4] */
    patch_words[1] = (uint32_t)(s_shrx_base + shrx_offset);

    SceUID uid = taiInjectAbsForKernel(pid, (void *)stub_addr, patch_words, sizeof(patch_words));
    if (uid >= 0) {
        s_shared_patches[s_shared_patch_count].uid = uid;
        s_shared_patches[s_shared_patch_count].stub_addr = stub_addr;
        s_shared_patch_count++;
    }
}

static void patch_shared_module_imports(
    SceUID pid, const char *modname, const volatile SharedHttpData *d
) {
    tai_module_info_t info;
    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    if (taiGetModuleInfoForKernel(pid, modname, &info) < 0) {
        return;
    }
    if (info.imports_start < SHARED_MEM_START || info.imports_end <= info.imports_start) {
        return;
    }

    uintptr_t cur = info.imports_start;
    while (cur < info.imports_end) {
        ScntModImports imp;
        memset(&imp, 0, sizeof(imp));
        if (ksceKernelCopyFromUserProc(pid, &imp.size, (const void *)cur, sizeof(imp.size)) < 0) {
            break;
        }
        if (imp.size < 4U) {
            break;
        }
        if (imp.size <= sizeof(imp)) {
            if (ksceKernelCopyFromUserProc(pid, &imp, (const void *)cur, imp.size) < 0) {
                break;
            }
        }

        uint32_t lib_nid = 0U;
        uint32_t num_funcs = 0U;
        uint32_t nid_tbl = 0U;
        uint32_t entry_tbl = 0U;
        if (imp.size == sizeof(ScntModImports1)) {
            lib_nid = imp.t1.lib_nid;
            num_funcs = imp.t1.num_functions;
            nid_tbl = imp.t1.func_nid_table;
            entry_tbl = imp.t1.func_entry_table;
        } else if (imp.size == sizeof(ScntModImports2)) {
            lib_nid = imp.t2.lib_nid;
            num_funcs = imp.t2.num_functions;
            nid_tbl = imp.t2.func_nid_table;
            entry_tbl = imp.t2.func_entry_table;
        }

        if ((lib_nid == NID_LIB_HTTP || lib_nid == NID_LIB_NET) &&
            num_funcs > 0U && nid_tbl != 0U && entry_tbl != 0U) {
            for (uint32_t off = 0; off < num_funcs; off += 16U) {
                uint32_t chunk = num_funcs - off;
                if (chunk > 16U) chunk = 16U;

                uint32_t nids[16];
                uint32_t stubs[16];
                if (ksceKernelCopyFromUserProc(pid, nids,
                                               (const void *)(nid_tbl + off * 4U),
                                               chunk * 4U) < 0 ||
                    ksceKernelCopyFromUserProc(pid, stubs,
                                               (const void *)(entry_tbl + off * 4U),
                                               chunk * 4U) < 0) {
                    break;
                }

                for (uint32_t k = 0; k < chunk; k++) {
                    uintptr_t stub = (uintptr_t)stubs[k];
                    if (lib_nid == NID_LIB_HTTP) {
                        if (nids[k] == NID_HTTP_CREATE_CONN) {
                            patch_shared_stub(pid, stub, SHARED_HTTP_OFF_CONN, d->orig_conn);
                        } else if (nids[k] == NID_HTTP_CREATE_CONN_U) {
                            patch_shared_stub(pid, stub, SHARED_HTTP_OFF_CONN_URL, d->orig_conn_url);
                        } else if (nids[k] == NID_HTTP_CREATE_REQ_U) {
                            patch_shared_stub(pid, stub, SHARED_HTTP_OFF_REQ_URL, d->orig_req_url);
                        } else if (nids[k] == NID_HTTP_CREATE_REQ_U2) {
                            patch_shared_stub(pid, stub, SHARED_HTTP_OFF_REQ_URL2, d->orig_req_url2);
                        }
                    } else if (lib_nid == NID_LIB_NET) {
                        if (nids[k] == NID_NET_RESOLVE_NTOA) {
                            patch_shared_stub(pid, stub, SHARED_HTTP_OFF_NET_RESOLVE, d->orig_net_resolve);
                        }
                    }
                }
            }
        }
        cur += imp.size;
    }
}

static void shared_http_scan_pid(SceUID pid) {
    if (pid <= 0 || pid == KERNEL_PID || !s_shrw_base || s_shrx_base == 0U) {
        return;
    }
    if (s_net_mtx >= 0) {
        ksceKernelLockMutex(s_net_mtx, 1, NULL);
    }

    volatile SharedHttpData *d =
        (volatile SharedHttpData *)((uint8_t *)s_shrw_base + SHARED_HTTP_DATA_OFFSET);
    uint32_t prev_mask = s_shared_exports_mask;

    if ((s_shared_exports_mask & 0x0FU) != 0x0FU) {
        resolve_shared_lib_exports(pid, "SceLibHttp", NID_LIB_HTTP, d);
    }
    if ((s_shared_exports_mask & 0x10U) == 0U) {
        resolve_shared_lib_exports(pid, "SceLibNet", NID_LIB_NET, d);
    }
    if (s_shared_exports_mask != prev_mask) {
        shared_http_flush_caches();
    }

    if (s_shared_exports_mask != 0U) {
        int count = (int)(sizeof(k_shared_http_importers) / sizeof(k_shared_http_importers[0]));
        for (int i = 0; i < count; i++) {
            patch_shared_module_imports(pid, k_shared_http_importers[i], d);
        }
    }

    if (s_net_mtx >= 0) {
        ksceKernelUnlockMutex(s_net_mtx, 1);
    }
}

static void shared_http_scan_all_pids(void) {
    if (!s_shrw_base || s_shrx_base == 0U) {
        return;
    }
    for (int i = 0; i < MAX_NET_PIDS; i++) {
        SceUID pid = s_net_pids[i];
        if (pid > 0 && pid != KERNEL_PID) {
            shared_http_scan_pid(pid);
        }
    }
}

/* =========================================================================
 * Diagnostic Log Snapshot & Writer Thread
 * ========================================================================= */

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
    char uprx_path_copy[USER_SUPRX_PATH_CAP];
    char last_mod_copy[32];
    if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
    snprintf(uprx_path_copy, sizeof(uprx_path_copy), "%s",
             s_user_suprx_path[0] ? s_user_suprx_path : "none");
    snprintf(last_mod_copy, sizeof(last_mod_copy), "%s",
             s_net_last_mod[0] ? s_net_last_mod : "none");
    if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);

    int n = snprintf(
        s_diag_buf + pos, cap - pos,
        "Safe-Connect %s\n"
        "hooks: lsm=%d lssm=%d lm=%d pre=%d ulm=%d ulsm=%d cmp=%d io=%d iop=%d gs=%d uio=%d ugs=%d\n"
        "ac: io(%d,%d,%d,%d)\n"
        "net: uprx=%d(%s) load=%u/%u skip=%u last=0x%08X(%s) shrx=0x%08X alloc=0x%08X(s%d) exp=0x%X stubs=%d\n",
        PLUGIN_VERSION,
        (int)s_hook_load_start_mod, (int)s_hook_load_start_shared_mod,
        (int)s_hook_load_mod, (int)s_hook_preload,
        (int)s_hook_user_load_mod, (int)s_hook_user_load_start_mod,
        (int)s_hook_cmp_sw_ver,
        (int)s_hook_io_open, (int)s_hook_io_open_for_pid,
        (int)s_hook_io_getstat, (int)s_hook_user_io_open,
        (int)s_hook_user_io_getstat,
        (int)s_hook_io_ac_ms_drv, (int)s_hook_io_ac_ms_krn,
        (int)s_hook_io_ac_sys_drv, (int)s_hook_io_ac_sys_krn,
        s_user_suprx_ok,
        uprx_path_copy,
        (unsigned int)__atomic_load_n(&s_net_load_ok, __ATOMIC_ACQUIRE),
        (unsigned int)__atomic_load_n(&s_net_load_fail, __ATOMIC_ACQUIRE),
        (unsigned int)__atomic_load_n(&s_net_load_skip, __ATOMIC_ACQUIRE),
        (unsigned int)__atomic_load_n(&s_net_last_res, __ATOMIC_ACQUIRE),
        last_mod_copy,
        (unsigned int)s_shrx_base,
        (unsigned int)s_shared_alloc_res,
        (int)s_shared_alloc_step,
        (unsigned int)s_shared_exports_mask,
        s_shared_patch_count
    );
    if (n > 0 && (size_t)n < cap - pos) {
        pos += (size_t)n;
    }

    for (int i = 0; i < TARGET_FILE_COUNT && pos < cap; i++) {
        const RedirectItem *it = &s_diag_status.items[i];
        if (s_diag_probes[i].probed) {
            n = snprintf(
                s_diag_buf + pos, cap - pos,
                "%d %s src=%c%c%c f=%d sz=%u m=%02X%02X%02X%02X v=%02X%02X%02X%02X ok=%u fail=%u stk=%u last=0x%08X(%s) ferr=0x%08X(%s)\n",
                i,
                it->card_filename,
                it->uma0_available ? 'M' : '-',
                it->ux0_available ? 'X' : '-',
                it->ur0_available ? 'R' : '-',
                it->failed ? 1 : 0,
                (unsigned int)s_diag_probes[i].size,
                s_diag_probes[i].hdr[0], s_diag_probes[i].hdr[1],
                s_diag_probes[i].hdr[2], s_diag_probes[i].hdr[3],
                s_diag_probes[i].hdr[4], s_diag_probes[i].hdr[5],
                s_diag_probes[i].hdr[6], s_diag_probes[i].hdr[7],
                (unsigned int)__atomic_load_n(&s_diag_targets[i].ok, __ATOMIC_ACQUIRE),
                (unsigned int)__atomic_load_n(&s_diag_targets[i].fail, __ATOMIC_ACQUIRE),
                (unsigned int)__atomic_load_n(&s_diag_targets[i].stock, __ATOMIC_ACQUIRE),
                (unsigned int)__atomic_load_n(&s_diag_targets[i].last_res, __ATOMIC_ACQUIRE),
                diag_hook_name(__atomic_load_n(&s_diag_targets[i].last_hook, __ATOMIC_ACQUIRE)),
                (unsigned int)__atomic_load_n(&s_diag_targets[i].fail_res, __ATOMIC_ACQUIRE),
                diag_hook_name(__atomic_load_n(&s_diag_targets[i].fail_hook, __ATOMIC_ACQUIRE))
            );
        } else {
            n = snprintf(
                s_diag_buf + pos, cap - pos,
                "%d %s src=%c%c%c f=%d ok=%u fail=%u stk=%u last=0x%08X(%s) ferr=0x%08X(%s)\n",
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
                diag_hook_name(__atomic_load_n(&s_diag_targets[i].last_hook, __ATOMIC_ACQUIRE)),
                (unsigned int)__atomic_load_n(&s_diag_targets[i].fail_res, __ATOMIC_ACQUIRE),
                diag_hook_name(__atomic_load_n(&s_diag_targets[i].fail_hook, __ATOMIC_ACQUIRE))
            );
        }
        if (n > 0 && (size_t)n < cap - pos) {
            pos += (size_t)n;
        }
    }

    uint32_t ff_cnt = __atomic_load_n(&s_diag_first_fail_count, __ATOMIC_ACQUIRE);
    if (ff_cnt > DIAG_FIRST_FAILS) ff_cnt = DIAG_FIRST_FAILS;
    if (ff_cnt > 0U && pos < cap) {
        n = snprintf(s_diag_buf + pos, cap - pos, "fails(%u):\n", (unsigned int)ff_cnt);
        if (n > 0 && (size_t)n < cap - pos) {
            pos += (size_t)n;
        }
        for (uint32_t f = 0; f < ff_cnt && pos < cap; f++) {
            DiagEvent ev = s_diag_first_fails[f];
            n = snprintf(
                s_diag_buf + pos, cap - pos,
                " %u FL [%d] %s 0x%08X\n",
                (unsigned int)ev.seq, (int)ev.idx,
                diag_hook_name(ev.hook), (unsigned int)ev.res
            );
            if (n > 0 && (size_t)n < cap - pos) {
                pos += (size_t)n;
            }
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

    if (pos < cap) {
        n = snprintf(
            s_diag_buf + pos, cap - pos,
            "v=%s net=%u/%u/%u(%s)\n",
            PLUGIN_VERSION,
            (unsigned int)__atomic_load_n(&s_net_load_ok, __ATOMIC_ACQUIRE),
            (unsigned int)__atomic_load_n(&s_net_load_fail, __ATOMIC_ACQUIRE),
            (unsigned int)__atomic_load_n(&s_net_load_skip, __ATOMIC_ACQUIRE),
            last_mod_copy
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

    redirect_refresh_storage();
    (void)ensure_user_suprx_written();
    shared_http_alloc_trampoline();

    uint32_t written_seq = 0;
    int written_stubs = -1;
    uint32_t written_net_ok = 0;
    uint32_t written_net_skip = 0;
    int wrote_ux0 = 0;
    int cooldown = 0;
    int uprx_retry = 0;

    int boot_ticks = 0;

    while (!__atomic_load_n(&s_diag_stop, __ATOMIC_ACQUIRE)) {
        if (!__atomic_load_n(&s_net_inject_enabled, __ATOMIC_ACQUIRE)) {
            if (++boot_ticks >= 14) { /* 3s initial + ~7s settle = ~10s past lock screen */
                __atomic_store_n(&s_net_inject_enabled, 1, __ATOMIC_RELEASE);
            }
        }
        if (s_user_suprx_ok <= 0) {
            if (uprx_retry <= 0) {
                redirect_refresh_storage();
                (void)ensure_user_suprx_written();
                uprx_retry = 4;
            } else {
                uprx_retry--;
            }
        }
        if (__atomic_exchange_n(&s_net_dirty, 0, __ATOMIC_ACQ_REL) != 0) {
            shared_http_scan_all_pids();
        }

        int probe_updated = 0;
        if (wrote_ux0) {
            probe_updated = diag_probe_failed_files();
        }

        uint32_t cur_seq = __atomic_load_n(&s_diag_seq, __ATOMIC_ACQUIRE);
        uint32_t cur_net_ok = __atomic_load_n(&s_net_load_ok, __ATOMIC_ACQUIRE);
        uint32_t cur_net_skip = __atomic_load_n(&s_net_load_skip, __ATOMIC_ACQUIRE);
        if ((!wrote_ux0 || probe_updated || cur_seq != written_seq ||
             s_shared_patch_count != written_stubs ||
             cur_net_ok != written_net_ok ||
             cur_net_skip != written_net_skip) &&
            cooldown <= 0) {
            if (diag_write_snapshot()) {
                wrote_ux0 = 1;
                written_seq = cur_seq;
                written_stubs = s_shared_patch_count;
                written_net_ok = cur_net_ok;
                written_net_skip = cur_net_skip;
            }
            cooldown = 4; /* ~2 seconds between writes/retries */
        } else if (cooldown > 0) {
            cooldown--;
        }
        ksceKernelDelayThread(500000U);
    }

    if (!wrote_ux0 || written_seq != __atomic_load_n(&s_diag_seq, __ATOMIC_ACQUIRE) ||
        s_shared_patch_count != written_stubs) {
        (void)diag_write_snapshot();
    }
    return 0;
}

/* =========================================================================
 * Scoped SW-Version & Sandbox ACL Hooks
 * ========================================================================= */

static int ksceSblAuthMgrCompareSwVersion_patched(int version) {
    int res = TAI_CONTINUE(int, s_ref_cmp_sw_ver, version);
    if (__atomic_load_n(&s_active_mod_count, __ATOMIC_ACQUIRE) > 0 &&
        slot_contains(s_active_mod_thids, &s_active_mod_count, ksceKernelGetThreadId())) {
        return 0;
    }
    return res;
}

#define DEFINE_SCOPED_AC_HOOK(func_name, ref_name, slots_arr, count_var) \
    static int func_name(SceUID pid) { \
        int res = TAI_CONTINUE(int, ref_name, pid); \
        if (__atomic_load_n(&(count_var), __ATOMIC_ACQUIRE) > 0 && \
            slot_contains((slots_arr), &(count_var), ksceKernelGetThreadId())) { \
            return 1; \
        } \
        return res; \
    }

DEFINE_SCOPED_AC_HOOK(io_ac_ms_drv_patched,  s_ref_io_ac_ms_drv,  s_active_io_thids,  s_active_io_count)
DEFINE_SCOPED_AC_HOOK(io_ac_ms_krn_patched,  s_ref_io_ac_ms_krn,  s_active_io_thids,  s_active_io_count)
DEFINE_SCOPED_AC_HOOK(io_ac_sys_drv_patched, s_ref_io_ac_sys_drv, s_active_io_thids,  s_active_io_count)
DEFINE_SCOPED_AC_HOOK(io_ac_sys_krn_patched, s_ref_io_ac_sys_krn, s_active_io_thids,  s_active_io_count)

/* =========================================================================
 * Preload & File/Module Redirection Hooks
 * ========================================================================= */

static int ksceKernelStartPreloadingModules_patched(SceUID pid) {
    int res = TAI_CONTINUE(int, s_ref_preload, pid);
    if (res < 0 || pid <= 0 || pid == KERNEL_PID) {
        return res;
    }

    char uprx_path[USER_SUPRX_PATH_CAP];
    if (!__atomic_load_n(&s_net_inject_enabled, __ATOMIC_ACQUIRE) ||
        !get_user_suprx_path_if_ready(uprx_path, sizeof(uprx_path))) {
        __sync_add_and_fetch(&s_net_load_skip, 1U);
        net_track_pid(pid);
        return res;
    }

    /* Never inject SafeConnectNet into SceShell or boot-critical system daemons */
    tai_module_info_t info;
    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    if (taiGetModuleInfoForKernel(pid, "SceShell", &info) >= 0) {
        __sync_add_and_fetch(&s_net_load_skip, 1U);
        if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
        snprintf(s_net_last_mod, sizeof(s_net_last_mod), "skip:SceShell");
        if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);
        net_track_pid(pid);
        return res;
    }

    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    if (taiGetModuleInfoForKernel(pid, TAI_MAIN_MODULE, &info) < 0 ||
        is_boot_system_module_name(info.name)) {
        __sync_add_and_fetch(&s_net_load_skip, 1U);
        if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
        snprintf(s_net_last_mod, sizeof(s_net_last_mod), "skip:%s",
                 info.name[0] ? info.name : "unknown");
        if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);
        net_track_pid(pid);
        return res;
    }

    int status = 0;
    SceUID mod_res = ksceKernelLoadStartModuleForPid(
        pid, uprx_path, 0, NULL, 0, NULL, &status
    );
    __atomic_store_n(&s_net_last_res, (int32_t)mod_res, __ATOMIC_RELEASE);
    if (s_net_mtx >= 0) ksceKernelLockMutex(s_net_mtx, 1, NULL);
    snprintf(s_net_last_mod, sizeof(s_net_last_mod), "%s", info.name);
    if (s_net_mtx >= 0) ksceKernelUnlockMutex(s_net_mtx, 1);
    if (mod_res >= 0) {
        __sync_add_and_fetch(&s_net_load_ok, 1U);
    } else {
        __sync_add_and_fetch(&s_net_load_fail, 1U);
    }

    net_track_pid(pid);
    return res;
}

#define HOOK_PATH_BUF_LEN 64

static int is_vs0_prefix(const char *path) {
    return (path != NULL &&
            path[0] == 'v' &&
            path[1] == 's' &&
            path[2] == '0' &&
            path[3] == ':');
}

static int is_user_ptr(const void *ptr) {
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
    net_track_pid(pid);
    if (is_vs0_prefix(path)) {
        char redirected_path[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(path, redirected_path, sizeof(redirected_path))) {
            int try_status_local = 0;
            int *try_status = status ? &try_status_local : NULL;
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_load_start_mod,
                                      pid, redirected_path, args, argp, flags, option, try_status);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                if (status) *status = try_status_local;
                diag_record(path, DIAG_HOOK_LSM, (int32_t)res, 0U);
                return res;
            }
            diag_record(path, DIAG_HOOK_LSM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(path);
            }
            /* Prevent ksceIoOpen_patched from re-redirecting this stock vs0: fallback */
            slot_push(s_fallback_thids, &s_fallback_count, thid);
            SceUID fb = TAI_CONTINUE(SceUID, s_ref_load_start_mod,
                                     pid, path, args, argp, flags, option, status);
            slot_pop(s_fallback_thids, &s_fallback_count, thid);
            return fb;
        }
        diag_record(path, DIAG_HOOK_LSM, 0, 2U);
    }

    return TAI_CONTINUE(SceUID, s_ref_load_start_mod,
                        pid, path, args, argp, flags, option, status);
}

static SceUID ksceKernelLoadStartSharedModuleForPid_patched(
    SceUID pid, const char *path, SceSize args, void *argp,
    int flags, SceKernelLMOption *option, int *status
) {
    net_track_pid(pid);
    if (is_vs0_prefix(path)) {
        char redirected_path[HOOK_PATH_BUF_LEN];
        if (redirect_resolve_path(path, redirected_path, sizeof(redirected_path))) {
            int try_status_local = 0;
            int *try_status = status ? &try_status_local : NULL;
            SceUID thid = ksceKernelGetThreadId();
            slot_push(s_active_mod_thids, &s_active_mod_count, thid);
            slot_push(s_active_io_thids, &s_active_io_count, thid);
            SceUID res = TAI_CONTINUE(SceUID, s_ref_load_start_shared_mod,
                                      pid, redirected_path, args, argp, flags, option, try_status);
            slot_pop(s_active_io_thids, &s_active_io_count, thid);
            slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
            if (res >= 0) {
                if (status) *status = try_status_local;
                diag_record(path, DIAG_HOOK_LSSM, (int32_t)res, 0U);
                return res;
            }
            diag_record(path, DIAG_HOOK_LSSM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(path);
            }
            slot_push(s_fallback_thids, &s_fallback_count, thid);
            SceUID fb = TAI_CONTINUE(SceUID, s_ref_load_start_shared_mod,
                                     pid, path, args, argp, flags, option, status);
            slot_pop(s_fallback_thids, &s_fallback_count, thid);
            return fb;
        }
        diag_record(path, DIAG_HOOK_LSSM, 0, 2U);
    }

    return TAI_CONTINUE(SceUID, s_ref_load_start_shared_mod,
                        pid, path, args, argp, flags, option, status);
}

static SceUID ksceKernelLoadModuleForPid_patched(
    SceUID pid, const char *path, int flags, SceKernelLMOption *option
) {
    net_track_pid(pid);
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
            slot_push(s_fallback_thids, &s_fallback_count, thid);
            SceUID fb = TAI_CONTINUE(SceUID, s_ref_load_mod, pid, path, flags, option);
            slot_pop(s_fallback_thids, &s_fallback_count, thid);
            return fb;
        }
        diag_record(path, DIAG_HOOK_LM, 0, 2U);
    }

    return TAI_CONTINUE(SceUID, s_ref_load_mod, pid, path, flags, option);
}

static SceUID _sceKernelLoadModule_patched(
    const char *user_path, SceUInt32 flags, const void *option
) {
    char kpath[HOOK_PATH_BUF_LEN];
    net_track_pid(ksceKernelGetProcessId());

    if (copy_user_path(kpath, sizeof(kpath), user_path) &&
        redirect_find_index(kpath) >= 0) {
        SceUID thid = ksceKernelGetThreadId();
        slot_push(s_active_mod_thids, &s_active_mod_count, thid);
        slot_push(s_active_io_thids, &s_active_io_count, thid);
        SceUID res = TAI_CONTINUE(SceUID, s_ref_user_load_mod, user_path, flags, option);
        slot_pop(s_active_io_thids, &s_active_io_count, thid);
        slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
        if (res < 0) {
            diag_record(kpath, DIAG_HOOK_ULM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(kpath);
            }
        }
        return res;
    }

    return TAI_CONTINUE(SceUID, s_ref_user_load_mod, user_path, flags, option);
}

static SceUID _sceKernelLoadStartModule_patched(
    const char *user_path, SceSize args, const void *argp, const void *pParam
) {
    char kpath[HOOK_PATH_BUF_LEN];
    net_track_pid(ksceKernelGetProcessId());

    if (copy_user_path(kpath, sizeof(kpath), user_path) &&
        redirect_find_index(kpath) >= 0) {
        SceUID thid = ksceKernelGetThreadId();
        slot_push(s_active_mod_thids, &s_active_mod_count, thid);
        slot_push(s_active_io_thids, &s_active_io_count, thid);
        SceUID res = TAI_CONTINUE(SceUID, s_ref_user_load_start_mod,
                                  user_path, args, argp, pParam);
        slot_pop(s_active_io_thids, &s_active_io_count, thid);
        slot_pop(s_active_mod_thids, &s_active_mod_count, thid);
        if (res < 0) {
            diag_record(kpath, DIAG_HOOK_ULSM, (int32_t)res, 1U);
            if (should_mark_failed(res)) {
                redirect_mark_failed(kpath);
            }
        }
        return res;
    }

    return TAI_CONTINUE(SceUID, s_ref_user_load_start_mod, user_path, args, argp, pParam);
}

static SceUID ksceIoOpen_patched(const char *file, int flags, SceMode mode) {
    if (is_readonly_open(flags) && is_vs0_prefix(file)) {
        if (__atomic_load_n(&s_fallback_count, __ATOMIC_ACQUIRE) > 0 &&
            slot_contains(s_fallback_thids, &s_fallback_count, ksceKernelGetThreadId())) {
            diag_record(file, DIAG_HOOK_IO, 0, 2U);
            return TAI_CONTINUE(SceUID, s_ref_io_open, file, flags, mode);
        }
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
    net_track_pid(pid);
    if (is_readonly_open(flags) && is_vs0_prefix(file)) {
        if (__atomic_load_n(&s_fallback_count, __ATOMIC_ACQUIRE) > 0 &&
            slot_contains(s_fallback_thids, &s_fallback_count, ksceKernelGetThreadId())) {
            diag_record(file, DIAG_HOOK_IOP, 0, 2U);
            return TAI_CONTINUE(SceUID, s_ref_io_open_for_pid, pid, file, flags, mode);
        }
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
        if (__atomic_load_n(&s_fallback_count, __ATOMIC_ACQUIRE) > 0 &&
            slot_contains(s_fallback_thids, &s_fallback_count, ksceKernelGetThreadId())) {
            diag_record(file, DIAG_HOOK_GS, 0, 2U);
            return TAI_CONTINUE(int, s_ref_io_getstat, file, stat);
        }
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
    net_track_pid(ksceKernelGetProcessId());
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
    net_track_pid(ksceKernelGetProcessId());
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
    s_fallback_count = 0;
    for (int i = 0; i < ACTIVE_THREAD_SLOTS; i++) {
        s_active_mod_thids[i] = -1;
        s_active_io_thids[i] = -1;
        s_fallback_thids[i] = -1;
    }
    memset(s_diag_probes, 0, sizeof(s_diag_probes));
    for (int i = 0; i < MAX_NET_PIDS; i++) {
        s_net_pids[i] = -1;
    }
    for (int i = 0; i < MAX_SHARED_PATCHES; i++) {
        s_shared_patches[i].uid = -1;
        s_shared_patches[i].stub_addr = 0U;
    }
    s_shared_patch_count = 0;
    s_net_pid_cursor = 0U;
    s_net_dirty = 0;
    s_user_suprx_ok = 0;
    s_net_inject_enabled = 0;
    s_user_suprx_path[0] = '\0';
    s_net_last_mod[0] = '\0';
    s_net_load_ok = 0U;
    s_net_load_fail = 0U;
    s_net_load_skip = 0U;
    s_net_last_res = 0;
    s_shared_alloc_res = 0;
    s_shared_alloc_step = 0;
    s_shared_exports_mask = 0U;

    memset(s_diag_targets, 0, sizeof(s_diag_targets));
    memset(s_diag_ring, 0, sizeof(s_diag_ring));
    memset(s_diag_first_fails, 0, sizeof(s_diag_first_fails));
    s_diag_seq = 0;
    s_diag_first_fail_count = 0;
    s_diag_stop = 0;
    s_diag_thid = -1;

    s_net_mtx = ksceKernelCreateMutex("scnt_net_mtx", SCE_KERNEL_MUTEX_ATTR_RECURSIVE, 0, NULL);

    redirect_init();
    /* Defer safeconnect_net.suprx deployment and shared_http allocation to diag_writer_thread
       after storage mounts finish so boot-time SceShell stays completely untouched. */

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

    s_hook_preload = taiHookFunctionExportForKernel(
        KERNEL_PID,
        &s_ref_preload,
        "SceKernelModulemgr",
        NID_LIB_MODULEMGR_KERNEL_360,
        NID_START_PRELOADING_360,
        ksceKernelStartPreloadingModules_patched
    );
    if (s_hook_preload < 0) {
        s_hook_preload = taiHookFunctionExportForKernel(
            KERNEL_PID,
            &s_ref_preload,
            "SceKernelModulemgr",
            NID_LIB_MODULEMGR_KERNEL_363,
            NID_START_PRELOADING_363,
            ksceKernelStartPreloadingModules_patched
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

    /* Optional sw-version check hook scoped exclusively to our 5 redirected files */
    s_hook_cmp_sw_ver = taiHookFunctionImportForKernel(
        KERNEL_PID,
        &s_ref_cmp_sw_ver,
        "SceKernelModulemgr",
        TAI_ANY_LIBRARY,
        NID_AUTHMGR_CMP_SW_VER,
        ksceSblAuthMgrCompareSwVersion_patched
    );

    /* Hook SceIofilemgr kernel + userland entry points for strict 5-file redirection */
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

    /* Optional sandbox ACL hooks scoped strictly while loading/opening a matched Safe-Connect file */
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
    if (s_hook_preload >= 0)         taiHookReleaseForKernel(s_hook_preload,         s_ref_preload);
    if (s_hook_load_mod >= 0)        taiHookReleaseForKernel(s_hook_load_mod,        s_ref_load_mod);
    if (s_hook_load_start_shared_mod >= 0) taiHookReleaseForKernel(s_hook_load_start_shared_mod, s_ref_load_start_shared_mod);
    if (s_hook_load_start_mod >= 0)  taiHookReleaseForKernel(s_hook_load_start_mod,  s_ref_load_start_mod);

    for (int i = 0; i < s_shared_patch_count; i++) {
        if (s_shared_patches[i].uid >= 0) {
            (void)taiInjectReleaseForKernel(s_shared_patches[i].uid);
            s_shared_patches[i].uid = -1;
        }
    }
    s_shared_patch_count = 0;

    if (s_shrw_blk >= 0) {
        (void)ksceKernelFreeMemBlock(s_shrw_blk);
        s_shrw_blk = -1;
        s_shrw_base = NULL;
    }
    if (s_shrx_blk >= 0) {
        (void)ksceKernelFreeMemBlock(s_shrx_blk);
        s_shrx_blk = -1;
        s_shrx_base = 0U;
    }
    if (s_net_mtx >= 0) {
        (void)ksceKernelDeleteMutex(s_net_mtx);
        s_net_mtx = -1;
    }

    redirect_term();

    return SCE_KERNEL_STOP_SUCCESS;
}
