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
#include <taihen.h>

#define NID_SM_COMM_CALL_FUNC                 0xDB9FC204
#define NID_SYSROOT_USE_EXTERNAL_STORAGE      0x55392965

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

#define SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG      0x40002U
#define SCE_SBL_ERROR_SL_ESYSVER              ((int)0x800F0237U)
#define SCE_UPDATER_AUTH_ID                   0x2800800000000002ULL

#define MAX_HELPER_HOOKS 24

static SceUID s_target_pid = -1;
static SceUID s_hooks[MAX_HELPER_HOOKS];
static tai_hook_ref_t s_refs[MAX_HELPER_HOOKS];
static int s_hook_count = 0;

static int is_target_pid(SceUID pid) {
    if (s_target_pid <= 0) {
        return 0;
    }
    SceUID eff = (pid == 0) ? ksceKernelGetProcessId() : pid;
    return (eff == s_target_pid) ? 1 : 0;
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

#define DEFINE_PID_BOOL_HOOK(idx, name) \
    static int name(SceUID pid) { \
        int orig = TAI_CONTINUE(int, s_refs[idx], pid); \
        return is_target_pid(pid) ? 1 : orig; \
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
    return (s_target_pid > 0 && ksceKernelGetProcessId() == s_target_pid) ? 1 : orig;
}

static int hook_is_devmode_krn(void) {
    int orig = TAI_CONTINUE(int, s_refs[11]);
    return (s_target_pid > 0 && ksceKernelGetProcessId() == s_target_pid) ? 1 : orig;
}

static int hook_has_cap_drv(SceUID pid, int cap) {
    int orig = TAI_CONTINUE(int, s_refs[16], pid, cap);
    return is_target_pid(pid) ? 1 : orig;
}

static int hook_has_cap_krn(SceUID pid, int cap) {
    int orig = TAI_CONTINUE(int, s_refs[17], pid, cap);
    return is_target_pid(pid) ? 1 : orig;
}

static int hook_get_paid_drv(SceUID pid, SceUInt64 *authid) {
    int orig = TAI_CONTINUE(int, s_refs[18], pid, authid);
    if (is_target_pid(pid) && authid != NULL) {
        *authid = SCE_UPDATER_AUTH_ID;
        return 0;
    }
    return orig;
}

static int hook_get_paid_krn(SceUID pid, SceUInt64 *authid) {
    int orig = TAI_CONTINUE(int, s_refs[19], pid, authid);
    if (is_target_pid(pid) && authid != NULL) {
        *authid = SCE_UPDATER_AUTH_ID;
        return 0;
    }
    return orig;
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

    if (args == sizeof(SceUID) && argp != NULL) {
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
        }
    }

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
    release_all_hooks();
    s_target_pid = -1;
    return SCE_KERNEL_STOP_SUCCESS;
}
