/*
 * Clean-room user-space HTTP/Net server redirector for Safe-Connect.
 * Loaded automatically into user processes by safeconnect.skprx.
 * Hooks SceHttp and SceNet import stubs in per-process modules (< 0xE0000000)
 * to rewrite native.np.ac.playstation.net -> native-vita.np.ac.playstation.net.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <psp2/kernel/modulemgr.h>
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
#define NID_SYSMOD_UNLOAD       0x31D87805U
#define NID_SYSMOD_UNLOAD_INT   0xFF206B19U
#define NID_SYSMOD_UNLOAD_IARG  0xA2F40C4CU

#define NID_LIB_MODULEMGR       0xEAED1616U
#define NID_MOD_LOAD_START      0x60647592U
#define NID_MOD_STOP_UNLOAD     0x86EAEA0AU

#define MAX_IMPORT_HOOKS 64
#define MAX_SCAN_MODS    64

typedef struct {
    SceUID modid;
    SceUID uid;
    tai_hook_ref_t ref;
    uint32_t func_nid;
} ImportHookSlot;

static ImportHookSlot s_import_hooks[MAX_IMPORT_HOOKS];
static int s_import_hook_count = 0;

static SceUID s_hook_sys_load = -1;
static SceUID s_hook_sys_load_int = -1;
static SceUID s_hook_sys_load_iarg = -1;
static SceUID s_hook_sys_unload = -1;
static SceUID s_hook_sys_unload_int = -1;
static SceUID s_hook_sys_unload_iarg = -1;
static SceUID s_hook_mod_load_start = -1;
static SceUID s_hook_mod_stop_unload = -1;

static tai_hook_ref_t s_ref_sys_load;
static tai_hook_ref_t s_ref_sys_load_int;
static tai_hook_ref_t s_ref_sys_load_iarg;
static tai_hook_ref_t s_ref_sys_unload;
static tai_hook_ref_t s_ref_sys_unload_int;
static tai_hook_ref_t s_ref_sys_unload_iarg;
static tai_hook_ref_t s_ref_mod_load_start;
static tai_hook_ref_t s_ref_mod_stop_unload;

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

static tai_hook_ref_t *find_ref_by_nid(uint32_t func_nid, const char *label) {
    /* First prefer matching module name via caller context isn't needed since stub_addr is unique,
     * wait: all slots for the same func_nid use the same hook wrapper! */
    (void)label;
    for (int i = 0; i < s_import_hook_count; i++) {
        if (s_import_hooks[i].uid >= 0 && s_import_hooks[i].func_nid == func_nid) {
            return &s_import_hooks[i].ref;
        }
    }
    return NULL;
}

static int has_hook_for(SceUID modid, uint32_t func_nid) {
    for (int i = 0; i < s_import_hook_count; i++) {
        if (s_import_hooks[i].uid >= 0 &&
            s_import_hooks[i].modid == modid &&
            s_import_hooks[i].func_nid == func_nid) {
            return 1;
        }
    }
    return 0;
}

static int hook_http_create_conn(
    int tmpl_id, const char *server_name, const char *scheme,
    unsigned short port, int enable_keepalive
) {
    const char *redir = scnt_redirect_hostname(
        server_name, SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    tai_hook_ref_t *ref = find_ref_by_nid(NID_HTTP_CREATE_CONN, "conn");
    if (!ref) {
        return -1;
    }
    return TAI_CONTINUE(int, *ref, tmpl_id, redir, scheme, port, enable_keepalive);
}

static int hook_http_create_conn_url(int tmpl_id, const char *url, int enable_keepalive) {
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    tai_hook_ref_t *ref = find_ref_by_nid(NID_HTTP_CREATE_CONN_U, "conn_url");
    if (!ref) {
        return -1;
    }
    return TAI_CONTINUE(int, *ref, tmpl_id, redir, enable_keepalive);
}

static int hook_http_create_req_url(
    int conn_id, int method, const char *url, unsigned long long int content_len
) {
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    tai_hook_ref_t *ref = find_ref_by_nid(NID_HTTP_CREATE_REQ_U, "req_url");
    if (!ref) {
        return -1;
    }
    return TAI_CONTINUE(int, *ref, conn_id, method, redir, content_len);
}

static int hook_http_create_req_url2(
    int conn_id, const char *method, const char *url, unsigned long long int content_len
) {
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    tai_hook_ref_t *ref = find_ref_by_nid(NID_HTTP_CREATE_REQ_U2, "req_url2");
    if (!ref) {
        return -1;
    }
    return TAI_CONTINUE(int, *ref, conn_id, method, redir, content_len);
}

static int hook_net_resolver_ntoa(
    int rid, const char *hostname, void *addr, int timeout, int retry, int flags
) {
    const char *redir = scnt_redirect_hostname(
        hostname, SCNT_PSN_SRC_HOST, SCNT_PSN_DST_HOST
    );
    tai_hook_ref_t *ref = find_ref_by_nid(NID_NET_RESOLVE_NTOA, "ntoa");
    if (!ref) {
        return -1;
    }
    return TAI_CONTINUE(int, *ref, rid, redir, addr, timeout, retry, flags);
}

static void try_hook_import(
    SceUID modid, const char *mod_name,
    uint32_t lib_nid, uint32_t func_nid, const void *hook_fn
) {
    if (s_import_hook_count >= MAX_IMPORT_HOOKS || has_hook_for(modid, func_nid)) {
        return;
    }
    ImportHookSlot *slot = &s_import_hooks[s_import_hook_count];
    slot->modid = modid;
    slot->func_nid = func_nid;
    slot->ref = 0;
    slot->uid = taiHookFunctionImport(&slot->ref, mod_name, lib_nid, func_nid, hook_fn);
    if (slot->uid >= 0) {
        s_import_hook_count++;
    }
}

static void scan_and_hook_modules(void) {
    SceUID modids[MAX_SCAN_MODS];
    SceSize count = MAX_SCAN_MODS;
    if (sceKernelGetModuleList(0xFF, modids, &count) < 0) {
        return;
    }

    for (SceSize i = 0; i < count && i < MAX_SCAN_MODS; i++) {
        SceKernelModuleInfo info;
        sceClibMemset(&info, 0, sizeof(info));
        info.size = sizeof(info);
        if (sceKernelGetModuleInfo(modids[i], &info) < 0) {
            continue;
        }
        /* Skip shared system memory modules (handled safely via SHARED_RX in kernel) */
        uintptr_t seg0 = (uintptr_t)info.segments[0].vaddr;
        if (seg0 == 0U || seg0 >= SHARED_MEM_START) {
            continue;
        }
        if (str_eq(info.module_name, MOD_NAME) ||
            str_eq(info.module_name, "SceLibHttp") ||
            str_eq(info.module_name, "SceLibNet")) {
            continue;
        }

        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_CONN, hook_http_create_conn);
        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_CONN_U, hook_http_create_conn_url);
        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_REQ_U, hook_http_create_req_url);
        try_hook_import(modids[i], info.module_name, NID_LIB_HTTP, NID_HTTP_CREATE_REQ_U2, hook_http_create_req_url2);
        try_hook_import(modids[i], info.module_name, NID_LIB_NET, NID_NET_RESOLVE_NTOA, hook_net_resolver_ntoa);
    }
}

static void release_hooks_for_mod(SceUID modid) {
    for (int i = 0; i < s_import_hook_count; i++) {
        if (s_import_hooks[i].uid >= 0 && s_import_hooks[i].modid == modid) {
            taiHookRelease(s_import_hooks[i].uid, s_import_hooks[i].ref);
            s_import_hooks[i].uid = -1;
        }
    }
}

static void release_all_import_hooks(void) {
    for (int i = 0; i < s_import_hook_count; i++) {
        if (s_import_hooks[i].uid >= 0) {
            taiHookRelease(s_import_hooks[i].uid, s_import_hooks[i].ref);
            s_import_hooks[i].uid = -1;
        }
    }
    s_import_hook_count = 0;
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

static int hook_sys_unload(SceSysmoduleModuleId id) {
    release_all_import_hooks();
    int res = TAI_CONTINUE(int, s_ref_sys_unload, id);
    scan_and_hook_modules();
    return res;
}

static int hook_sys_unload_int(SceSysmoduleInternalModuleId id) {
    release_all_import_hooks();
    int res = TAI_CONTINUE(int, s_ref_sys_unload_int, id);
    scan_and_hook_modules();
    return res;
}

static int hook_sys_unload_iarg(SceSysmoduleInternalModuleId id, const void *opt) {
    release_all_import_hooks();
    int res = TAI_CONTINUE(int, s_ref_sys_unload_iarg, id, opt);
    scan_and_hook_modules();
    return res;
}

static SceUID hook_mod_load_start(
    const char *path, SceSize args, const void *argp, const void *param
) {
    SceUID res = TAI_CONTINUE(SceUID, s_ref_mod_load_start, path, args, argp, param);
    if (res >= 0) {
        scan_and_hook_modules();
    }
    return res;
}

static int hook_mod_stop_unload(
    SceUID modid, SceSize args, void *argp, int flags, void *opt, int *status
) {
    release_hooks_for_mod(modid);
    return TAI_CONTINUE(int, s_ref_mod_stop_unload, modid, args, argp, flags, opt, status);
}

void _start() __attribute__((weak, alias("module_start")));

int module_start(SceSize args, const void *argp) {
    (void)args;
    (void)argp;

    sceClibMemset(s_import_hooks, 0, sizeof(s_import_hooks));
    s_import_hook_count = 0;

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
    s_hook_sys_unload = taiHookFunctionImport(
        &s_ref_sys_unload, TAI_MAIN_MODULE, NID_LIB_SYSMODULE, NID_SYSMOD_UNLOAD, hook_sys_unload
    );
    s_hook_sys_unload_int = taiHookFunctionImport(
        &s_ref_sys_unload_int, TAI_MAIN_MODULE, NID_LIB_SYSMODULE, NID_SYSMOD_UNLOAD_INT, hook_sys_unload_int
    );
    s_hook_sys_unload_iarg = taiHookFunctionImport(
        &s_ref_sys_unload_iarg, TAI_MAIN_MODULE, NID_LIB_SYSMODULE, NID_SYSMOD_UNLOAD_IARG, hook_sys_unload_iarg
    );
    s_hook_mod_load_start = taiHookFunctionImport(
        &s_ref_mod_load_start, TAI_MAIN_MODULE, NID_LIB_MODULEMGR, NID_MOD_LOAD_START, hook_mod_load_start
    );
    s_hook_mod_stop_unload = taiHookFunctionImport(
        &s_ref_mod_stop_unload, TAI_MAIN_MODULE, NID_LIB_MODULEMGR, NID_MOD_STOP_UNLOAD, hook_mod_stop_unload
    );

    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, const void *argp) {
    (void)args;
    (void)argp;

    if (s_hook_mod_stop_unload >= 0) taiHookRelease(s_hook_mod_stop_unload, s_ref_mod_stop_unload);
    if (s_hook_mod_load_start >= 0)  taiHookRelease(s_hook_mod_load_start, s_ref_mod_load_start);
    if (s_hook_sys_unload_iarg >= 0) taiHookRelease(s_hook_sys_unload_iarg, s_ref_sys_unload_iarg);
    if (s_hook_sys_unload_int >= 0)  taiHookRelease(s_hook_sys_unload_int, s_ref_sys_unload_int);
    if (s_hook_sys_unload >= 0)      taiHookRelease(s_hook_sys_unload, s_ref_sys_unload);
    if (s_hook_sys_load_iarg >= 0)   taiHookRelease(s_hook_sys_load_iarg, s_ref_sys_load_iarg);
    if (s_hook_sys_load_int >= 0)    taiHookRelease(s_hook_sys_load_int, s_ref_sys_load_int);
    if (s_hook_sys_load >= 0)        taiHookRelease(s_hook_sys_load, s_ref_sys_load);

    release_all_import_hooks();
    return SCE_KERNEL_STOP_SUCCESS;
}
