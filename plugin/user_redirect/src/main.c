/*
 * Clean-room user-space HTTP/Net server redirector for Safe-Connect.
 * Loaded automatically into user processes by safeconnect.skprx.
 * Hooks SceHttp and SceNet import stubs in per-process modules (< 0xE0000000)
 * to rewrite native.np.ac.playstation.net -> native-vita.np.ac.playstation.net.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/clib.h>
#include <psp2/sysmodule.h>
#include <taihen.h>
#include <stddef.h>
#include <stdint.h>
#include "../../src/host_redirect.h"

#define MOD_NAME "SafeConnectNet"
#define SHARED_MEM_START ((uintptr_t)0xE0000000U)

#define NID_LIB_HTTP            0xE8F15CDEU
#define NID_HTTP_CREATE_CONN    0xAEB3307EU
#define NID_HTTP_CREATE_CONN_U  0xC616C200U
#define NID_HTTP_CREATE_REQ_U   0xBD5DA1D0U
#define NID_HTTP_CREATE_REQ_U2  0x1B6B7983U

#define NID_LIB_NET             0x6BF8B2A2U
#define NID_NET_RESOLVE_NTOA    0x1EB11857U

#define NID_LIB_SYSMODULE       0x03FCF19DU
#define NID_SYSMOD_LOAD         0x79A0160AU
#define NID_SYSMOD_LOAD_INT     0x2399BF45U
#define NID_SYSMOD_LOAD_INT_ARG 0xC3C26339U

/* Public SceLibKernel module lifecycle NIDs (exact 3-arg / 6-arg ABIs) */
#define NID_LIB_LIBKERNEL       0xCAE9ACE6U
#define NID_LK_LOAD_MOD         0xBBE82155U
#define NID_LK_UNLOAD_MOD       0x1987920EU
#define NID_LK_LOAD_START_MOD   0x2DCC4AFAU
#define NID_LK_STOP_UNLOAD_MOD  0x2415F8A4U

#define MAX_IMPORT_HOOKS 64
#define MAX_SCAN_MODS    64

typedef struct {
    SceUID modid;
    SceUID uid;
    tai_hook_ref_t ref;
    uint32_t func_nid;
} ImportHookSlot;

static ImportHookSlot s_import_hooks[MAX_IMPORT_HOOKS];
static SceKernelLwMutexWork s_hook_mtx __attribute__((aligned(8)));
static int s_hook_mtx_ready = 0;

static SceUID s_hook_sys_load = -1;
static SceUID s_hook_sys_load_int = -1;
static SceUID s_hook_sys_load_iarg = -1;
static SceUID s_hook_lk_load = -1;
static SceUID s_hook_lk_unload = -1;
static SceUID s_hook_lk_load_start = -1;
static SceUID s_hook_lk_stop_unload = -1;

static tai_hook_ref_t s_ref_sys_load;
static tai_hook_ref_t s_ref_sys_load_int;
static tai_hook_ref_t s_ref_sys_load_iarg;
static tai_hook_ref_t s_ref_lk_load;
static tai_hook_ref_t s_ref_lk_unload;
static tai_hook_ref_t s_ref_lk_load_start;
static tai_hook_ref_t s_ref_lk_stop_unload;

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *memset(void *dst, int ch, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    unsigned char v = (unsigned char)ch;
    for (size_t i = 0; i < n; i++) {
        d[i] = v;
    }
    return dst;
}

static void lock_hooks(void) {
    if (s_hook_mtx_ready) {
        (void)sceKernelLockLwMutex(&s_hook_mtx, 1, NULL);
    }
}

static void unlock_hooks(void) {
    if (s_hook_mtx_ready) {
        (void)sceKernelUnlockLwMutex(&s_hook_mtx, 1);
    }
}

static int str_eq(const char *a, const char *b) {
    if (!a || !b) {
        return 0;
    }
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static tai_hook_ref_t get_ref_by_nid(uint32_t func_nid) {
    tai_hook_ref_t ref = 0;
    lock_hooks();
    for (int i = 0; i < MAX_IMPORT_HOOKS; i++) {
        if (s_import_hooks[i].uid >= 0 &&
            s_import_hooks[i].ref != 0 &&
            s_import_hooks[i].func_nid == func_nid) {
            ref = s_import_hooks[i].ref;
            break;
        }
    }
    unlock_hooks();
    return ref;
}

static int has_hook_for(SceUID modid, uint32_t func_nid) {
    for (int i = 0; i < MAX_IMPORT_HOOKS; i++) {
        if (s_import_hooks[i].uid >= 0 &&
            s_import_hooks[i].modid == modid &&
            s_import_hooks[i].func_nid == func_nid) {
            return 1;
        }
    }
    return 0;
}

static int find_free_slot(void) {
    for (int i = 0; i < MAX_IMPORT_HOOKS; i++) {
        if (s_import_hooks[i].uid < 0) {
            return i;
        }
    }
    return -1;
}

static int hook_http_create_conn(
    int tmpl_id, const char *server_name, const char *scheme,
    unsigned short port, int enable_keepalive
) {
    tai_hook_ref_t ref = get_ref_by_nid(NID_HTTP_CREATE_CONN);
    if (!ref) {
        return -1;
    }
    const char *redir = scnt_redirect_hostname(
        server_name, SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    return TAI_CONTINUE(int, ref, tmpl_id, redir, scheme, port, enable_keepalive);
}

static int hook_http_create_conn_url(int tmpl_id, const char *url, int enable_keepalive) {
    tai_hook_ref_t ref = get_ref_by_nid(NID_HTTP_CREATE_CONN_U);
    if (!ref) {
        return -1;
    }
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    return TAI_CONTINUE(int, ref, tmpl_id, redir, enable_keepalive);
}

static int hook_http_create_req_url(
    int conn_id, int method, const char *url, unsigned long long int content_len
) {
    tai_hook_ref_t ref = get_ref_by_nid(NID_HTTP_CREATE_REQ_U);
    if (!ref) {
        return -1;
    }
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    return TAI_CONTINUE(int, ref, conn_id, method, redir, content_len);
}

static int hook_http_create_req_url2(
    int conn_id, const char *method, const char *url, unsigned long long int content_len
) {
    tai_hook_ref_t ref = get_ref_by_nid(NID_HTTP_CREATE_REQ_U2);
    if (!ref) {
        return -1;
    }
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    return TAI_CONTINUE(int, ref, conn_id, method, redir, content_len);
}

static int hook_net_resolver_ntoa(
    int rid, const char *hostname, void *addr, int timeout, int retry, int flags
) {
    tai_hook_ref_t ref = get_ref_by_nid(NID_NET_RESOLVE_NTOA);
    if (!ref) {
        return -1;
    }
    const char *redir = scnt_redirect_hostname(
        hostname, SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    return TAI_CONTINUE(int, ref, rid, redir, addr, timeout, retry, flags);
}

static void try_hook_import(
    SceUID modid, const char *mod_name,
    uint32_t lib_nid, uint32_t func_nid, const void *hook_fn
) {
    if (has_hook_for(modid, func_nid)) {
        return;
    }
    int idx = find_free_slot();
    if (idx < 0) {
        return;
    }
    tai_hook_ref_t ref = 0;
    SceUID uid = taiHookFunctionImport(&ref, mod_name, lib_nid, func_nid, hook_fn);
    if (uid >= 0) {
        s_import_hooks[idx].modid = modid;
        s_import_hooks[idx].func_nid = func_nid;
        s_import_hooks[idx].ref = ref;
        s_import_hooks[idx].uid = uid;
    }
}

static void scan_and_hook_modules(void) {
    SceUID modids[MAX_SCAN_MODS];
    SceSize count = MAX_SCAN_MODS;
    if (sceKernelGetModuleList(0xFF, modids, &count) < 0) {
        return;
    }
    if (count > MAX_SCAN_MODS) {
        count = MAX_SCAN_MODS;
    }

    lock_hooks();
    for (SceSize i = 0; i < count; i++) {
        SceKernelModuleInfo info;
        sceClibMemset(&info, 0, sizeof(info));
        info.size = sizeof(info);
        if (sceKernelGetModuleInfo(modids[i], &info) < 0) {
            continue;
        }
        /* Skip shared system memory modules (handled safely via USER_SHARED in kernel) */
        uintptr_t seg0 = (uintptr_t)info.segments[0].vaddr;
        if (seg0 == 0U || seg0 >= SHARED_MEM_START) {
            continue;
        }
        if (str_eq(info.module_name, MOD_NAME) ||
            str_eq(info.module_name, "SceLibHttp") ||
            str_eq(info.module_name, "SceLibNet") ||
            str_eq(info.module_name, "henkaku") ||
            str_eq(info.module_name, "taihen")) {
            continue;
        }

        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_CONN, hook_http_create_conn);
        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_CONN_U, hook_http_create_conn_url);
        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_REQ_U, hook_http_create_req_url);
        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_REQ_U2, hook_http_create_req_url2);
        try_hook_import(modids[i], info.module_name, NID_LIB_NET, NID_NET_RESOLVE_NTOA, hook_net_resolver_ntoa);
    }
    unlock_hooks();
}

static void release_hooks_for_mod(SceUID modid) {
    if (modid < 0) {
        return;
    }
    lock_hooks();
    for (int i = 0; i < MAX_IMPORT_HOOKS; i++) {
        if (s_import_hooks[i].uid >= 0 && s_import_hooks[i].modid == modid) {
            SceUID uid = s_import_hooks[i].uid;
            tai_hook_ref_t ref = s_import_hooks[i].ref;
            s_import_hooks[i].uid = -1;
            s_import_hooks[i].ref = 0;
            s_import_hooks[i].modid = -1;
            s_import_hooks[i].func_nid = 0;
            taiHookRelease(uid, ref);
        }
    }
    unlock_hooks();
}

static void release_all_import_hooks(void) {
    lock_hooks();
    for (int i = 0; i < MAX_IMPORT_HOOKS; i++) {
        if (s_import_hooks[i].uid >= 0) {
            SceUID uid = s_import_hooks[i].uid;
            tai_hook_ref_t ref = s_import_hooks[i].ref;
            s_import_hooks[i].uid = -1;
            s_import_hooks[i].ref = 0;
            s_import_hooks[i].modid = -1;
            s_import_hooks[i].func_nid = 0;
            taiHookRelease(uid, ref);
        }
    }
    unlock_hooks();
}

static int hook_sys_load(SceSysmoduleModuleId id) {
    int res = TAI_CONTINUE(int, s_ref_sys_load, id);
    if (res >= 0) {
        scan_and_hook_modules();
    }
    return res;
}

static int hook_sys_load_int(SceSysmoduleInternalModuleId id) {
    int res = TAI_CONTINUE(int, s_ref_sys_load_int, id);
    if (res >= 0) {
        scan_and_hook_modules();
    }
    return res;
}

static int hook_sys_load_iarg(
    SceSysmoduleInternalModuleId id, SceSize args, void *argp, const SceSysmoduleOpt *opt
) {
    int res = TAI_CONTINUE(int, s_ref_sys_load_iarg, id, args, argp, opt);
    if (res >= 0) {
        scan_and_hook_modules();
    }
    return res;
}

static SceUID hook_lk_load(const char *path, int flags, SceKernelLMOption *opt) {
    SceUID res = TAI_CONTINUE(SceUID, s_ref_lk_load, path, flags, opt);
    if (res >= 0) {
        scan_and_hook_modules();
    }
    return res;
}

static int hook_lk_unload(SceUID modid, int flags, SceKernelULMOption *opt) {
    release_hooks_for_mod(modid);
    return TAI_CONTINUE(int, s_ref_lk_unload, modid, flags, opt);
}

static SceUID hook_lk_load_start(
    const char *path, SceSize args, void *argp, int flags, SceKernelLMOption *opt, int *status
) {
    SceUID res = TAI_CONTINUE(SceUID, s_ref_lk_load_start, path, args, argp, flags, opt, status);
    if (res >= 0) {
        scan_and_hook_modules();
    }
    return res;
}

static int hook_lk_stop_unload(
    SceUID modid, SceSize args, void *argp, int flags, SceKernelULMOption *opt, int *status
) {
    release_hooks_for_mod(modid);
    return TAI_CONTINUE(int, s_ref_lk_stop_unload, modid, args, argp, flags, opt, status);
}

void _start() __attribute__((weak, alias("module_start")));

int module_start(SceSize args, const void *argp) {
    (void)args;
    (void)argp;

    for (int i = 0; i < MAX_IMPORT_HOOKS; i++) {
        s_import_hooks[i].modid = -1;
        s_import_hooks[i].uid = -1;
        s_import_hooks[i].ref = 0;
        s_import_hooks[i].func_nid = 0;
    }

    {
        tai_module_info_t main_info;
        sceClibMemset(&main_info, 0, sizeof(main_info));
        main_info.size = sizeof(main_info);
        if (taiGetModuleInfo(TAI_MAIN_MODULE, &main_info) >= 0 &&
            str_eq(main_info.name, "SceShell")) {
            return SCE_KERNEL_START_NO_RESIDENT;
        }
    }

    sceClibMemset(&s_hook_mtx, 0, sizeof(s_hook_mtx));
    if (sceKernelCreateLwMutex(&s_hook_mtx, "scnt_uhook",
                               SCE_KERNEL_MUTEX_ATTR_RECURSIVE, 0, NULL) >= 0) {
        s_hook_mtx_ready = 1;
    }

    scan_and_hook_modules();

    s_hook_sys_load = taiHookFunctionImport(
        &s_ref_sys_load, TAI_MAIN_MODULE, NID_LIB_SYSMODULE, NID_SYSMOD_LOAD, hook_sys_load
    );
    s_hook_sys_load_int = taiHookFunctionImport(
        &s_ref_sys_load_int, TAI_MAIN_MODULE, NID_LIB_SYSMODULE, NID_SYSMOD_LOAD_INT, hook_sys_load_int
    );
    s_hook_sys_load_iarg = taiHookFunctionImport(
        &s_ref_sys_load_iarg, TAI_MAIN_MODULE, NID_LIB_SYSMODULE, NID_SYSMOD_LOAD_INT_ARG, hook_sys_load_iarg
    );

    s_hook_lk_load = taiHookFunctionImport(
        &s_ref_lk_load, TAI_MAIN_MODULE, NID_LIB_LIBKERNEL, NID_LK_LOAD_MOD, hook_lk_load
    );
    s_hook_lk_unload = taiHookFunctionImport(
        &s_ref_lk_unload, TAI_MAIN_MODULE, NID_LIB_LIBKERNEL, NID_LK_UNLOAD_MOD, hook_lk_unload
    );
    s_hook_lk_load_start = taiHookFunctionImport(
        &s_ref_lk_load_start, TAI_MAIN_MODULE, NID_LIB_LIBKERNEL, NID_LK_LOAD_START_MOD, hook_lk_load_start
    );
    s_hook_lk_stop_unload = taiHookFunctionImport(
        &s_ref_lk_stop_unload, TAI_MAIN_MODULE, NID_LIB_LIBKERNEL, NID_LK_STOP_UNLOAD_MOD, hook_lk_stop_unload
    );

    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, const void *argp) {
    (void)args;
    (void)argp;

    if (s_hook_lk_stop_unload >= 0) taiHookRelease(s_hook_lk_stop_unload, s_ref_lk_stop_unload);
    if (s_hook_lk_load_start >= 0)  taiHookRelease(s_hook_lk_load_start, s_ref_lk_load_start);
    if (s_hook_lk_unload >= 0)      taiHookRelease(s_hook_lk_unload, s_ref_lk_unload);
    if (s_hook_lk_load >= 0)        taiHookRelease(s_hook_lk_load, s_ref_lk_load);
    if (s_hook_sys_load_iarg >= 0)  taiHookRelease(s_hook_sys_load_iarg, s_ref_sys_load_iarg);
    if (s_hook_sys_load_int >= 0)   taiHookRelease(s_hook_sys_load_int, s_ref_sys_load_int);
    if (s_hook_sys_load >= 0)       taiHookRelease(s_hook_sys_load, s_ref_sys_load);

    release_all_import_hooks();

    if (s_hook_mtx_ready) {
        (void)sceKernelDeleteLwMutex(&s_hook_mtx);
        s_hook_mtx_ready = 0;
    }
    return SCE_KERNEL_STOP_SUCCESS;
}
