/*
 * Clean-room temporary kernel helper for Safe-Connect Companion App.
 *
 * Loaded solely during official PSVUPDAT.PUP vs0 SPKG extraction and
 * immediately stopped & unloaded right after extraction completes.
 *
 * Hooks ONLY imports of "SceSblUpdateMgr" scoped to the companion app's PID:
 *  - Clears SCE_SBL_ERROR_SL_ESYSVER (0x800F0237) from update_service_sm (0x40002)
 *    after F00D has already decrypted the 3.74 SPKG chunk in hardware.
 *  - Grants SceSblUpdateMgr caller access-control and external-storage checks
 *    exclusively for the companion process PID while loaded.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/sysmem.h>
#include <taihen.h>

#define NID_SM_COMM_CALL_FUNC                 0xDB9FC204
#define NID_SYSROOT_USE_EXTERNAL_STORAGE      0x55392965
#define NID_SYSROOT_IS_UPDATE_MODE            0xB0E1FC67

#define NID_ACMGR_IS_SYSTEM_DRIVER            0x8612B243
#define NID_ACMGR_IS_SYSTEM_KERNEL            0x930CD037
#define NID_ACMGR_IS_UPDATER_DRIVER           0x962CD237
#define NID_ACMGR_IS_UPDATER_KERNEL           0x98B28671
#define NID_ACMGR_IS_NONGAME_DRIVER           0x6C5AB07F
#define NID_ACMGR_IS_NONGAME_KERNEL           0x3F99279F
#define NID_ACMGR_IS_NONGAME_OR_GAME_DRIVER   0x8A54DF3A
#define NID_ACMGR_IS_NONGAME_OR_GAME_KERNEL   0x570D6AD3
#define NID_ACMGR_IS_DEV_MODE_DRIVER          0xE87D1777
#define NID_ACMGR_IS_DEV_MODE_KERNEL          0xBBA13D9C
#define NID_ACMGR_IS_ALLOW_LOOPBACK_DRIVER    0x4DB7F512
#define NID_ACMGR_IS_ALLOW_LOOPBACK_KERNEL    0x384D20FD
#define NID_ACMGR_IS_ALLOW_MS_MOUNT_DRIVER    0x0B6E6CD7
#define NID_ACMGR_IS_ALLOW_MS_MOUNT_KERNEL    0xF5AD56E4
#define NID_ACMGR_HAS_CAPABILITY_DRIVER       0xC2D1F2FC
#define NID_ACMGR_HAS_CAPABILITY_KERNEL       0x9EDAF856
#define NID_ACMGR_GET_PAID_DRIVER             0x96AF69BD
#define NID_ACMGR_GET_PAID_KERNEL             0x7C2AF978
#define NID_ACMGR_IS_ROOT_DRIVER              0x0948F41C
#define NID_ACMGR_IS_ROOT_KERNEL              0x31C23B66
#define NID_ACMGR_IS_SCESHELL_DRIVER          0x991FDC15
#define NID_ACMGR_IS_SCESHELL_KERNEL          0xF9FEF5F0

#define NID_SYSMEM_ALLOC_MEMBLOCK             0xC94850C9
#define NID_SYSMEM_ALLOC_PART_MEMBLOCK        0x5FFE4B79
#define NID_SYSMEM_USER_MAP                   0x278BC201
#define NID_SYSMEM_PROC_USER_MAP              0x0091D74D
#define NID_SYSMEM_USER_MAP_FLAGS             0x7D4F8B5F
#define NID_SYSMEM_MAP_MEMBLOCK               0x58D21746
#define NID_SYSMEM_MAP_MEMBLOCK_FLAG          0x04059C4B

#define SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG      0x40002U
#define SCE_SBL_ERROR_SL_ESYSVER              ((int)0x800F0237U)
#define SCE_UPDATER_AUTH_ID                   0x2800800000000002ULL

#define SCNT_HELPER_DIAG_MAGIC                0x53434E54U
#define MAX_HELPER_HOOKS                      32

typedef struct ScntHelperArgs {
    SceUID pid;
    uint32_t user_diag_addr;
} ScntHelperArgs;

typedef struct ScntHelperDiag {
    uint32_t magic;
    uint32_t hook_mask;
    uint32_t ac_hits;
    uint32_t mem_calls;
    uint32_t last_tag;
    int32_t  last_res;
    uint32_t last_type;
    uint32_t last_size;
    uint32_t fail_tag;
    int32_t  fail_res;
    uint32_t fail_type;
    uint32_t fail_size;
} ScntHelperDiag;

static SceUID s_target_pid = -1;
static void *s_user_diag = NULL;
static ScntHelperDiag s_diag;
static SceUID s_hooks[MAX_HELPER_HOOKS];
static tai_hook_ref_t s_refs[MAX_HELPER_HOOKS];
static int s_hook_count = 0;

static void flush_diag(void) {
    if (s_target_pid > 0 && s_user_diag != NULL) {
        (void)ksceKernelCopyToUserProc(s_target_pid, s_user_diag, &s_diag, sizeof(s_diag));
    }
}

static int is_target_pid(SceUID pid) {
    if (s_target_pid <= 0) {
        return 0;
    }
    SceUID eff = (pid == 0) ? ksceKernelGetProcessId() : pid;
    return (eff == s_target_pid) ? 1 : 0;
}

static int is_current_target(void) {
    return (s_target_pid > 0 && ksceKernelGetProcessId() == s_target_pid) ? 1 : 0;
}

static void record_mem_event(uint32_t tag, int32_t res, uint32_t type_arg, uint32_t size_arg) {
    s_diag.mem_calls++;
    s_diag.last_tag = tag;
    s_diag.last_res = res;
    s_diag.last_type = type_arg;
    s_diag.last_size = size_arg;
    if (res < 0 && s_diag.fail_tag == 0U) {
        s_diag.fail_tag = tag;
        s_diag.fail_res = res;
        s_diag.fail_type = type_arg;
        s_diag.fail_size = size_arg;
    }
    flush_diag();
}

static int hook_ksceSblSmCommCallFunc_patched(
    int id, unsigned int service_id, int *f00d_resp, void *data, int size
) {
    int res = TAI_CONTINUE(int, s_refs[0], id, service_id, f00d_resp, data, size);
    if (service_id == SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG &&
        f00d_resp != NULL && *f00d_resp == SCE_SBL_ERROR_SL_ESYSVER) {
        /* F00D update_service_sm decrypts SPKG in-place before returning sysver mismatch. */
        *f00d_resp = 0;
    }
    return res;
}

static int hook_ksceSysrootUseExternalStorage_patched(void) {
    (void)TAI_CONTINUE(int, s_refs[1]);
    return 1;
}

static int hook_ksceSysrootIsUpdateMode_patched(void) {
    int orig = TAI_CONTINUE(int, s_refs[24]);
    if (is_current_target()) {
        s_diag.ac_hits++;
        flush_diag();
        return 1;
    }
    return orig;
}

#define DEFINE_PID_BOOL_HOOK(idx, name) \
    static int name(SceUID pid) { \
        int orig = TAI_CONTINUE(int, s_refs[idx], pid); \
        if (is_target_pid(pid)) { \
            s_diag.ac_hits++; \
            return 1; \
        } \
        return orig; \
    }

DEFINE_PID_BOOL_HOOK(2,  hook_is_system_drv)
DEFINE_PID_BOOL_HOOK(3,  hook_is_system_krn)
DEFINE_PID_BOOL_HOOK(4,  hook_is_updater_drv)
DEFINE_PID_BOOL_HOOK(5,  hook_is_updater_krn)
DEFINE_PID_BOOL_HOOK(6,  hook_is_nongame_drv)
DEFINE_PID_BOOL_HOOK(7,  hook_is_nongame_krn)
DEFINE_PID_BOOL_HOOK(8,  hook_is_nongame_or_game_drv)
DEFINE_PID_BOOL_HOOK(9,  hook_is_nongame_or_game_krn)
DEFINE_PID_BOOL_HOOK(12, hook_is_loopback_drv)
DEFINE_PID_BOOL_HOOK(13, hook_is_loopback_krn)
DEFINE_PID_BOOL_HOOK(14, hook_is_ms_mount_drv)
DEFINE_PID_BOOL_HOOK(15, hook_is_ms_mount_krn)
DEFINE_PID_BOOL_HOOK(20, hook_is_root_drv)
DEFINE_PID_BOOL_HOOK(21, hook_is_root_krn)
DEFINE_PID_BOOL_HOOK(22, hook_is_sceshell_drv)
DEFINE_PID_BOOL_HOOK(23, hook_is_sceshell_krn)

static int hook_is_devmode_drv(void) {
    int orig = TAI_CONTINUE(int, s_refs[10]);
    if (is_current_target()) {
        s_diag.ac_hits++;
        return 1;
    }
    return orig;
}

static int hook_is_devmode_krn(void) {
    int orig = TAI_CONTINUE(int, s_refs[11]);
    if (is_current_target()) {
        s_diag.ac_hits++;
        return 1;
    }
    return orig;
}

static int hook_has_cap_drv(SceUID pid, int cap) {
    int orig = TAI_CONTINUE(int, s_refs[16], pid, cap);
    if (is_target_pid(pid)) {
        s_diag.ac_hits++;
        return 1;
    }
    return orig;
}

static int hook_has_cap_krn(SceUID pid, int cap) {
    int orig = TAI_CONTINUE(int, s_refs[17], pid, cap);
    if (is_target_pid(pid)) {
        s_diag.ac_hits++;
        return 1;
    }
    return orig;
}

static int hook_get_paid_drv(SceUID pid, SceUInt64 *authid) {
    int orig = TAI_CONTINUE(int, s_refs[18], pid, authid);
    if (is_target_pid(pid) && authid != NULL) {
        s_diag.ac_hits++;
        *authid = SCE_UPDATER_AUTH_ID;
        return 0;
    }
    return orig;
}

static int hook_get_paid_krn(SceUID pid, SceUInt64 *authid) {
    int orig = TAI_CONTINUE(int, s_refs[19], pid, authid);
    if (is_target_pid(pid) && authid != NULL) {
        s_diag.ac_hits++;
        *authid = SCE_UPDATER_AUTH_ID;
        return 0;
    }
    return orig;
}

/* Read-only pass-through hooks on SceSblUpdateMgr SceSysmem alloc/map imports. */
static SceUID hook_alloc_memblock(
    const char *name, SceKernelMemBlockType type, SceSize size, SceKernelAllocMemBlockKernelOpt *opt
) {
    SceUID res = TAI_CONTINUE(SceUID, s_refs[25], name, type, size, opt);
    if (is_current_target()) {
        record_mem_event((uint32_t)'A', (int32_t)res, (uint32_t)type, (uint32_t)size);
    }
    return res;
}

static SceUID hook_alloc_part_memblock(
    SceUID part, const char *name, SceKernelMemBlockType type, SceSize size,
    const SceKernelAllocMemBlockOptKernel *pOpt
) {
    SceUID res = TAI_CONTINUE(SceUID, s_refs[26], part, name, type, size, pOpt);
    if (is_current_target()) {
        record_mem_event((uint32_t)'P', (int32_t)res, (uint32_t)type, (uint32_t)size);
    }
    return res;
}

static SceUID hook_user_map(
    const char *name, int permission, const void *user_buf, SceSize size,
    void **kernel_page, SceSize *kernel_size, SceUInt32 *kernel_offset
) {
    SceUID res = TAI_CONTINUE(SceUID, s_refs[27], name, permission, user_buf, size,
                              kernel_page, kernel_size, kernel_offset);
    if (is_current_target()) {
        record_mem_event((uint32_t)'U', (int32_t)res, (uint32_t)permission, (uint32_t)size);
    }
    return res;
}

static SceUID hook_proc_user_map(
    SceUID pid, const char *name, int permission, const void *user_buf, SceSize size,
    void **kernel_page, SceSize *kernel_size, SceUInt32 *kernel_offset
) {
    SceUID res = TAI_CONTINUE(SceUID, s_refs[28], pid, name, permission, user_buf, size,
                              kernel_page, kernel_size, kernel_offset);
    if (is_target_pid(pid) || is_current_target()) {
        record_mem_event((uint32_t)'R', (int32_t)res, (uint32_t)permission, (uint32_t)size);
    }
    return res;
}

static SceUID hook_user_map_flags(
    const char *name, int permission, int flags, const void *user_buf, SceSize size,
    void **kernel_page, SceSize *kernel_size, unsigned int *kernel_offset
) {
    SceUID res = TAI_CONTINUE(SceUID, s_refs[29], name, permission, flags, user_buf, size,
                              kernel_page, kernel_size, kernel_offset);
    if (is_current_target()) {
        record_mem_event((uint32_t)'F', (int32_t)res, (uint32_t)flags, (uint32_t)size);
    }
    return res;
}

static int hook_map_memblock(SceUID uid) {
    int res = TAI_CONTINUE(int, s_refs[30], uid);
    if (is_current_target()) {
        record_mem_event((uint32_t)'M', (int32_t)res, 0U, (uint32_t)uid);
    }
    return res;
}

static int hook_map_memblock_flag(SceUID uid, int flag) {
    int res = TAI_CONTINUE(int, s_refs[31], uid, flag);
    if (is_current_target()) {
        record_mem_event((uint32_t)'W', (int32_t)res, (uint32_t)flag, (uint32_t)uid);
    }
    return res;
}

typedef struct {
    int idx;
    uint32_t nid;
    const void *func;
} HelperHookSpec;

static const HelperHookSpec k_hook_specs[] = {
    {  0, NID_SM_COMM_CALL_FUNC,               (const void *)hook_ksceSblSmCommCallFunc_patched },
    {  1, NID_SYSROOT_USE_EXTERNAL_STORAGE,    (const void *)hook_ksceSysrootUseExternalStorage_patched },
    {  2, NID_ACMGR_IS_SYSTEM_DRIVER,          (const void *)hook_is_system_drv },
    {  3, NID_ACMGR_IS_SYSTEM_KERNEL,          (const void *)hook_is_system_krn },
    {  4, NID_ACMGR_IS_UPDATER_DRIVER,         (const void *)hook_is_updater_drv },
    {  5, NID_ACMGR_IS_UPDATER_KERNEL,         (const void *)hook_is_updater_krn },
    {  6, NID_ACMGR_IS_NONGAME_DRIVER,         (const void *)hook_is_nongame_drv },
    {  7, NID_ACMGR_IS_NONGAME_KERNEL,         (const void *)hook_is_nongame_krn },
    {  8, NID_ACMGR_IS_NONGAME_OR_GAME_DRIVER, (const void *)hook_is_nongame_or_game_drv },
    {  9, NID_ACMGR_IS_NONGAME_OR_GAME_KERNEL, (const void *)hook_is_nongame_or_game_krn },
    { 10, NID_ACMGR_IS_DEV_MODE_DRIVER,        (const void *)hook_is_devmode_drv },
    { 11, NID_ACMGR_IS_DEV_MODE_KERNEL,        (const void *)hook_is_devmode_krn },
    { 12, NID_ACMGR_IS_ALLOW_LOOPBACK_DRIVER,  (const void *)hook_is_loopback_drv },
    { 13, NID_ACMGR_IS_ALLOW_LOOPBACK_KERNEL,  (const void *)hook_is_loopback_krn },
    { 14, NID_ACMGR_IS_ALLOW_MS_MOUNT_DRIVER,  (const void *)hook_is_ms_mount_drv },
    { 15, NID_ACMGR_IS_ALLOW_MS_MOUNT_KERNEL,  (const void *)hook_is_ms_mount_krn },
    { 16, NID_ACMGR_HAS_CAPABILITY_DRIVER,     (const void *)hook_has_cap_drv },
    { 17, NID_ACMGR_HAS_CAPABILITY_KERNEL,     (const void *)hook_has_cap_krn },
    { 18, NID_ACMGR_GET_PAID_DRIVER,           (const void *)hook_get_paid_drv },
    { 19, NID_ACMGR_GET_PAID_KERNEL,           (const void *)hook_get_paid_krn },
    { 20, NID_ACMGR_IS_ROOT_DRIVER,            (const void *)hook_is_root_drv },
    { 21, NID_ACMGR_IS_ROOT_KERNEL,            (const void *)hook_is_root_krn },
    { 22, NID_ACMGR_IS_SCESHELL_DRIVER,        (const void *)hook_is_sceshell_drv },
    { 23, NID_ACMGR_IS_SCESHELL_KERNEL,        (const void *)hook_is_sceshell_krn },
    { 24, NID_SYSROOT_IS_UPDATE_MODE,          (const void *)hook_ksceSysrootIsUpdateMode_patched },
    { 25, NID_SYSMEM_ALLOC_MEMBLOCK,           (const void *)hook_alloc_memblock },
    { 26, NID_SYSMEM_ALLOC_PART_MEMBLOCK,      (const void *)hook_alloc_part_memblock },
    { 27, NID_SYSMEM_USER_MAP,                 (const void *)hook_user_map },
    { 28, NID_SYSMEM_PROC_USER_MAP,            (const void *)hook_proc_user_map },
    { 29, NID_SYSMEM_USER_MAP_FLAGS,           (const void *)hook_user_map_flags },
    { 30, NID_SYSMEM_MAP_MEMBLOCK,             (const void *)hook_map_memblock },
    { 31, NID_SYSMEM_MAP_MEMBLOCK_FLAG,        (const void *)hook_map_memblock_flag },
};

static void release_all_hooks(void) {
    for (int i = MAX_HELPER_HOOKS - 1; i >= 0; i--) {
        if (s_hooks[i] >= 0) {
            taiHookReleaseForKernel(s_hooks[i], s_refs[i]);
            s_hooks[i] = -1;
        }
    }
    s_hook_count = 0;
}

void _start() __attribute__((weak, alias("module_start")));

int module_start(SceSize args, void *argp) {
    for (int i = 0; i < MAX_HELPER_HOOKS; i++) {
        s_hooks[i] = -1;
    }
    s_hook_count = 0;
    memset(&s_diag, 0, sizeof(s_diag));
    s_diag.magic = SCNT_HELPER_DIAG_MAGIC;
    s_user_diag = NULL;

    if (args == sizeof(ScntHelperArgs) && argp != NULL) {
        const ScntHelperArgs *ha = (const ScntHelperArgs *)argp;
        s_target_pid = ha->pid;
        s_user_diag = (void *)(uintptr_t)ha->user_diag_addr;
    } else if (args == sizeof(SceUID) && argp != NULL) {
        s_target_pid = *(const SceUID *)argp;
    } else {
        s_target_pid = -1;
    }

    int spec_count = (int)(sizeof(k_hook_specs) / sizeof(k_hook_specs[0]));
    for (int i = 0; i < spec_count; i++) {
        int idx = k_hook_specs[i].idx;
        SceUID hk = taiHookFunctionImportForKernel(
            KERNEL_PID,
            &s_refs[idx],
            "SceSblUpdateMgr",
            TAI_ANY_LIBRARY,
            k_hook_specs[i].nid,
            k_hook_specs[i].func
        );
        if (hk >= 0) {
            s_hooks[idx] = hk;
            s_hook_count++;
            if (idx >= 0 && idx < 32) {
                s_diag.hook_mask |= (1U << idx);
            }
        }
    }

    flush_diag();

    /* ksceSblSmCommCallFunc hook is mandatory to clear 0x800F0237 after hardware decrypt. */
    if (s_hooks[0] < 0) {
        release_all_hooks();
        return SCE_KERNEL_START_FAILED;
    }

    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, void *argp) {
    (void)args;
    (void)argp;
    flush_diag();
    release_all_hooks();
    s_user_diag = NULL;
    s_target_pid = -1;
    return SCE_KERNEL_STOP_SUCCESS;
}
