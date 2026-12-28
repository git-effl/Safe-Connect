/*
 * Clean-room temporary kernel helper for Safe-Connect Companion App.
 *
 * Loaded solely during official PSVUPDAT.PUP vs0 SPKG extraction and
 * immediately stopped & unloaded right after extraction completes.
 *
 * Runs a dedicated kernel worker thread that invokes Sony's hardware F00D
 * secure module ("os0:sm/update_service_sm.self", cmd 0x40002 /
 * SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG) directly via SceSblSmCommForKernel.
 * Zero software AES keys or F00D keys are used.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/sysmem/address_space.h>
#include <psp2kern/kernel/sysmem/data_transfers.h>
#include <psp2kern/kernel/sysmem/memtype.h>
#include <psp2kern/kernel/cpu/cache.h>
#include <psp2kern/kernel/sm_comm.h>
#include <psp2kern/kernel/acmgr.h>
#include <taihen.h>

#ifndef KERNEL_PID
#define KERNEL_PID 0x10005
#endif

#define UPDATE_SERVICE_SM_PATH          "os0:sm/update_service_sm.self"
#define SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG 0x40002U
#define SCE_SBL_ERROR_SL_EINVAL         0x800F0216U
#define SCE_SBL_ERROR_SL_EDATA          0x800F0226U
#define SCE_SBL_ERROR_SL_ESYSVER        0x800F0237U
#define SCNT_MEDIA_TYPE_OS              2U
#define NID_LIB_SYSROOT_FOR_KERNEL      0x3691DA45U
#define NID_FUNC_SYSROOT_GET_SELF_AUTH  0x4F0A4066U

#define SCNT_HELPER_IPC_MAGIC           0x53434E55U /* "SCNU" */
#define SCNT_IPC_OP_IDLE                0U
#define SCNT_IPC_OP_DECRYPT_SPKG        1U
#define SCNT_IPC_OP_DONE                2U

#define SCNT_STAGE_NONE                 0U
#define SCNT_STAGE_BAD_ARGS             1U
#define SCNT_STAGE_START_SM             2U
#define SCNT_STAGE_ALLOC_KMEM           3U
#define SCNT_STAGE_COPY_FROM_USER       4U
#define SCNT_STAGE_PA_VEC               5U
#define SCNT_STAGE_SM_CALL              6U
#define SCNT_STAGE_F00D_RESP            7U
#define SCNT_STAGE_COPY_TO_USER         8U

#define SCNT_MAX_PA_RANGES              0x1F1U /* (0xFC0 - 0x38) / 8 */
#define SCNT_MAX_SPKG_BYTES             (32U * 1024U * 1024U)
#define SCNT_COPY_CHUNK_BYTES           (256U * 1024U)
#define ALIGN_4K(x)                     (((x) + 0xFFFU) & ~0xFFFU)
#define ALIGN_1M(x)                     (((x) + 0xFFFFFU) & ~0xFFFFFU)

typedef struct ScntHelperArgs {
    SceUID pid;
    uint32_t reserved;
    uint64_t user_ipc_addr;
} ScntHelperArgs;

typedef struct ScntHelperIpc {
    uint32_t magic;
    uint32_t seq_req;
    uint32_t seq_ack;
    uint32_t op;
    uint32_t pkg_type;
    uint32_t alloc_size;
    uint32_t spkg_size;
    int32_t  result;
    int32_t  f00d_resp;
    uint32_t stage;
    uint32_t pa_count;
    uint32_t mem_type_used;
    uint32_t variant_used;
    uint32_t reserved;
    uint64_t user_buf_addr;
} ScntHelperIpc;

typedef struct __attribute__((packed)) ScntSmAuthSpkgCmd {
    uint64_t unk0;
    uint64_t mode;
    SceKernelPAVector outer_vec;
    SceKernelPAVector pkg_vec;
    SceKernelPARange entries[SCNT_MAX_PA_RANGES];
} ScntSmAuthSpkgCmd;

typedef char scnt_assert_cmd_size[
    (sizeof(void *) != 4U || sizeof(ScntSmAuthSpkgCmd) == 0xFC0U) ? 1 : -1
];

static SceUID s_target_pid = -1;
static void *s_user_ipc = NULL;
static SceUID s_worker_thid = -1;
static volatile int s_stop_requested = 0;
static SceSblSmCommId s_sm_id = -1;
static uint32_t s_auth_source = 0U;

/* Keep 4 KiB command buffer & PA range arrays out of thread stack. */
static ScntSmAuthSpkgCmd s_cmd;
static SceKernelPARange s_pkg_ranges[SCNT_MAX_PA_RANGES];
static SceKernelPARange s_trimmed_ranges[SCNT_MAX_PA_RANGES];
static SceKernelPARange s_outer_ranges[SCNT_MAX_PA_RANGES];
static ScntHelperIpc s_ipc;

static int copy_from_user_chunked(SceUID pid, void *kdst, uint64_t uaddr, uint32_t len) {
    uint32_t off = 0;
    while (off < len) {
        uint32_t chunk = len - off;
        if (chunk > SCNT_COPY_CHUNK_BYTES) {
            chunk = SCNT_COPY_CHUNK_BYTES;
        }
        int res = ksceKernelCopyFromUserProc(
            pid,
            (uint8_t *)kdst + off,
            (const void *)(uintptr_t)(uaddr + off),
            (SceSize)chunk
        );
        if (res < 0) {
            return res;
        }
        off += chunk;
    }
    return 0;
}

static int copy_to_user_chunked(SceUID pid, uint64_t uaddr, const void *ksrc, uint32_t len) {
    uint32_t off = 0;
    while (off < len) {
        uint32_t chunk = len - off;
        if (chunk > SCNT_COPY_CHUNK_BYTES) {
            chunk = SCNT_COPY_CHUNK_BYTES;
        }
        int res = ksceKernelCopyToUserProc(
            pid,
            (void *)(uintptr_t)(uaddr + off),
            (const uint8_t *)ksrc + off,
            (SceSize)chunk
        );
        if (res < 0) {
            return res;
        }
        off += chunk;
    }
    return 0;
}

static void publish_ipc(void) {
    if (s_target_pid > 0 && s_user_ipc != NULL) {
        (void)ksceKernelCopyToUserProc(s_target_pid, s_user_ipc, &s_ipc, sizeof(s_ipc));
    }
}

typedef struct __attribute__((packed)) ScntModuleExports {
    uint16_t size;
    uint16_t version;
    uint16_t attribute;
    uint16_t num_functions;
    uint32_t num_vars;
    uint32_t num_tls_vars;
    uint32_t library_nid;
    uint32_t lib_name;
    uint32_t nid_table;
    uint32_t entry_table;
} ScntModuleExports;

static uintptr_t find_kernel_export_by_nid(const char *mod_name,
                                           uint32_t lib_nid,
                                           uint32_t func_nid) {
    tai_module_info_t mod_info;
    memset(&mod_info, 0, sizeof(mod_info));
    mod_info.size = sizeof(mod_info);

    if (taiGetModuleInfoForKernel(KERNEL_PID, mod_name, &mod_info) < 0) {
        return 0U;
    }

    uintptr_t cur = mod_info.exports_start;
    uintptr_t end = mod_info.exports_end;
    if (cur == 0U || end <= cur) {
        return 0U;
    }

    while (cur + sizeof(ScntModuleExports) <= end) {
        const ScntModuleExports *exp = (const ScntModuleExports *)cur;
        if (exp->size < sizeof(ScntModuleExports)) {
            break;
        }
        if (exp->library_nid == lib_nid && exp->nid_table != 0U && exp->entry_table != 0U) {
            const uint32_t *nids = (const uint32_t *)(uintptr_t)exp->nid_table;
            const uint32_t *entries = (const uint32_t *)(uintptr_t)exp->entry_table;
            for (uint16_t i = 0; i < exp->num_functions; i++) {
                if (nids[i] == func_nid) {
                    return (uintptr_t)entries[i];
                }
            }
        }
        cur += exp->size;
    }
    return 0U;
}

static int ensure_update_sm_started(void) {
    if (s_sm_id >= 0) {
        return 0;
    }

    SceAuthInfo ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.self_type = 2; /* SM */

    typedef int (*ScntSysrootGetSelfAuthFn)(SceUID pid, SceSelfAuthInfo *self_auth_info);
    uintptr_t fn_addr = find_kernel_export_by_nid("SceSysmem",
                                                  NID_LIB_SYSROOT_FOR_KERNEL,
                                                  NID_FUNC_SYSROOT_GET_SELF_AUTH);
    int got_auth = -1;
    if (fn_addr != 0U) {
        ScntSysrootGetSelfAuthFn fn_get_self_auth = (ScntSysrootGetSelfAuthFn)fn_addr;
        got_auth = fn_get_self_auth(KERNEL_PID, &ctx.request);
        if (got_auth >= 0) {
            s_auth_source = 1U;
        } else {
            got_auth = fn_get_self_auth(0, &ctx.request);
            if (got_auth >= 0) {
                s_auth_source = 2U;
            }
        }
    }
    if (got_auth < 0) {
        s_auth_source = (fn_addr == 0U) ? 3U : 4U;
        ctx.request.program_authority_id = 0x2800000000000001ULL;
        memset(ctx.request.capability, 0xFF, sizeof(ctx.request.capability));
    }

    SceUInt32 media_type = SCNT_MEDIA_TYPE_OS; /* 2 */
    (void)ksceSblACMgrGetMediaType(UPDATE_SERVICE_SM_PATH, &media_type);
    ctx.media_type = media_type;

    SceSblSmCommId sm_id = -1;
    int res = ksceSblSmCommStartSmFromFile(
        1,
        UPDATE_SERVICE_SM_PATH,
        0,
        &ctx,
        &sm_id
    );
    if (res < 0) {
        return res;
    }
    if (sm_id < 0) {
        return -1;
    }

    s_sm_id = sm_id;
    return 0;
}

static void stop_update_sm(void) {
    if (s_sm_id >= 0) {
        SceSblSmCommPair stop_pair;
        memset(&stop_pair, 0, sizeof(stop_pair));
        (void)ksceSblSmCommStopSm(s_sm_id, &stop_pair);
        s_sm_id = -1;
    }
    s_auth_source = 0U;
}

static uint32_t build_trimmed_ranges(const SceKernelPAVector *pkg_vec,
                                     uint32_t exact_bytes,
                                     SceKernelPARange *out_ranges) {
    uint32_t remaining = exact_bytes;
    uint32_t out_count = 0U;

    for (uint32_t i = 0; i < pkg_vec->ret_count && remaining > 0U; i++) {
        uint32_t chunk = (uint32_t)s_pkg_ranges[i].size;
        if (chunk > remaining) {
            chunk = remaining;
        }
        out_ranges[out_count].addr = s_pkg_ranges[i].addr;
        out_ranges[out_count].size = (SceSize)chunk;
        out_count++;
        remaining -= chunk;
    }
    return out_count;
}

/*
 * Command 0x40002 (sceSblUsSmAuthSpkg) in os0:sm/update_service_sm.self expects a
 * 2-level PA vector:
 *   0x00: uint64_t 0
 *   0x08: uint64_t mode (1)
 *   0x10: SceKernelPAVector outer_vec (points via entries[] at 0x38 to inner PA list)
 *   0x24: SceKernelPAVector pkg_vec   (describes inner PA list pointing to SPKG buffer)
 *   0x38: SceKernelPARange entries[0x1F1]
 *
 * Variants 1..7 probe canonical 2-level parameters before falling back to 1-level (v8).
 */
static int call_auth_spkg_variant(const SceKernelPAVector *pkg_vec,
                                  uint32_t exact_spkg_size,
                                  uint32_t variant,
                                  SceUInt32 *out_f00d_resp) {
    memset(&s_cmd, 0, sizeof(s_cmd));
    s_cmd.unk0 = 0ULL;
    s_cmd.mode = (variant == 7U) ? 0ULL : 1ULL;

    if (variant == 8U) {
        s_cmd.outer_vec.size = (SceSize)sizeof(SceKernelPAVector);
        s_cmd.outer_vec.list_size = SCNT_MAX_PA_RANGES;
        s_cmd.outer_vec.ret_length = (uint32_t)(pkg_vec->ret_count * sizeof(SceKernelPARange));
        s_cmd.outer_vec.ret_count = pkg_vec->ret_count;
        s_cmd.outer_vec.ranges = NULL;

        s_cmd.pkg_vec.size = (SceSize)sizeof(SceKernelPAVector);
        s_cmd.pkg_vec.list_size = SCNT_MAX_PA_RANGES;
        s_cmd.pkg_vec.ret_length = pkg_vec->ret_length;
        s_cmd.pkg_vec.ret_count = pkg_vec->ret_count;
        s_cmd.pkg_vec.ranges = NULL;

        memcpy(s_cmd.entries, s_pkg_ranges, (size_t)pkg_vec->ret_count * sizeof(SceKernelPARange));
        return ksceSblSmCommCallFunc(
            s_sm_id,
            SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG,
            out_f00d_resp,
            &s_cmd,
            (SceSize)sizeof(s_cmd)
        );
    }

    int use_exact_pkg = (variant == 2U || variant == 4U);
    int unclamped_outer = (variant == 3U || variant == 4U);

    const SceKernelPARange *inner_src = s_pkg_ranges;
    uint32_t inner_count = pkg_vec->ret_count;
    uint32_t inner_data_len = pkg_vec->ret_length;

    if (use_exact_pkg) {
        inner_count = build_trimmed_ranges(pkg_vec, exact_spkg_size, s_trimmed_ranges);
        if (inner_count == 0U) {
            return -1;
        }
        inner_src = s_trimmed_ranges;
        inner_data_len = exact_spkg_size;
    }

    SceUID inner_uid = ksceKernelAllocMemBlock(
        "scnt_inner_pa",
        SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_ROOT_RW,
        0x1000U,
        NULL
    );
    if (inner_uid < 0) {
        return inner_uid;
    }

    void *inner_base = NULL;
    int res = ksceKernelGetMemBlockBase(inner_uid, &inner_base);
    if (res < 0 || inner_base == NULL) {
        ksceKernelFreeMemBlock(inner_uid);
        return (res < 0) ? res : -1;
    }

    uint32_t inner_bytes = (uint32_t)(inner_count * sizeof(SceKernelPARange));
    memset(inner_base, 0, 0x1000U);
    memcpy(inner_base, inner_src, inner_bytes);
    ksceKernelDcacheCleanInvalidateRange(inner_base, 0x1000U);

    SceKernelVARange outer_va;
    outer_va.addr = (uint32_t)(uintptr_t)inner_base;
    outer_va.size = (SceSize)0x1000U;

    SceKernelPAVector outer_vec;
    memset(&outer_vec, 0, sizeof(outer_vec));
    outer_vec.size = (SceSize)sizeof(SceKernelPAVector);
    outer_vec.list_size = SCNT_MAX_PA_RANGES;
    outer_vec.ranges = s_outer_ranges;

    res = ksceKernelVARangeToPAVector(&outer_va, &outer_vec);
    if (res >= 0 && outer_vec.ret_count >= 1U && outer_vec.ret_count <= SCNT_MAX_PA_RANGES) {
        uint32_t outer_len = outer_vec.ret_length;
        if (!unclamped_outer && outer_vec.ret_count == 1U && s_outer_ranges[0].size > inner_bytes) {
            s_outer_ranges[0].size = (SceSize)inner_bytes;
            outer_len = inner_bytes;
        }

        uint32_t outer_list_size = SCNT_MAX_PA_RANGES;
        uint32_t pkg_list_size = SCNT_MAX_PA_RANGES;
        SceSize call_size = (SceSize)sizeof(s_cmd);

        if (variant == 5U) {
            outer_list_size = (outer_vec.ret_count <= 8U) ? 8U : outer_vec.ret_count;
            pkg_list_size = (inner_count <= 8U) ? 8U : inner_count;
        } else if (variant == 6U) {
            outer_list_size = outer_vec.ret_count;
            pkg_list_size = inner_count;
            call_size = (SceSize)(0x38U + outer_vec.ret_count * sizeof(SceKernelPARange));
        }

        s_cmd.outer_vec.size = (SceSize)sizeof(SceKernelPAVector);
        s_cmd.outer_vec.list_size = outer_list_size;
        s_cmd.outer_vec.ret_length = outer_len;
        s_cmd.outer_vec.ret_count = outer_vec.ret_count;
        s_cmd.outer_vec.ranges = NULL;

        s_cmd.pkg_vec.size = (SceSize)sizeof(SceKernelPAVector);
        s_cmd.pkg_vec.list_size = pkg_list_size;
        s_cmd.pkg_vec.ret_length = inner_data_len;
        s_cmd.pkg_vec.ret_count = inner_count;
        s_cmd.pkg_vec.ranges = NULL;

        memcpy(s_cmd.entries, s_outer_ranges, (size_t)outer_vec.ret_count * sizeof(SceKernelPARange));
        res = ksceSblSmCommCallFunc(
            s_sm_id,
            SCE_SBL_SM_COMM_FID_SM_AUTH_SPKG,
            out_f00d_resp,
            &s_cmd,
            call_size
        );
    } else if (res >= 0) {
        res = -1;
    }

    ksceKernelFreeMemBlock(inner_uid);
    return res;
}

static void handle_decrypt_request(const ScntHelperIpc *req) {
    s_ipc.result = -1;
    s_ipc.f00d_resp = 0;
    s_ipc.stage = SCNT_STAGE_NONE;
    s_ipc.pa_count = 0;
    s_ipc.mem_type_used = 0;
    s_ipc.variant_used = 0;
    s_ipc.reserved = s_auth_source;

    if (req->user_buf_addr == 0U || req->spkg_size < 0x480U ||
        req->spkg_size > SCNT_MAX_SPKG_BYTES || req->alloc_size < req->spkg_size) {
        s_ipc.stage = SCNT_STAGE_BAD_ARGS;
        s_ipc.result = -1;
        return;
    }

    int sm_res = ensure_update_sm_started();
    s_ipc.reserved = s_auth_source;
    if (sm_res < 0) {
        s_ipc.stage = SCNT_STAGE_START_SM;
        s_ipc.result = sm_res;
        return;
    }

    uint32_t ksize = ALIGN_4K(req->spkg_size);
    uint32_t phy_size = ALIGN_1M(ksize);
    uint32_t mem_type = SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_ROOT_PHYCONT_RW;
    SceUID kmem_uid = ksceKernelAllocMemBlock("scnt_f00d_p", mem_type, (SceSize)phy_size, NULL);
    uint32_t alloc_bytes = phy_size;

    if (kmem_uid < 0) {
        mem_type = SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_ROOT_RW;
        alloc_bytes = ksize;
        kmem_uid = ksceKernelAllocMemBlock("scnt_f00d_k", mem_type, (SceSize)alloc_bytes, NULL);
    }
    s_ipc.mem_type_used = mem_type;

    if (kmem_uid < 0) {
        s_ipc.stage = SCNT_STAGE_ALLOC_KMEM;
        s_ipc.result = (int32_t)kmem_uid;
        return;
    }

    void *kbuf = NULL;
    int base_res = ksceKernelGetMemBlockBase(kmem_uid, &kbuf);
    if (base_res < 0 || kbuf == NULL) {
        ksceKernelFreeMemBlock(kmem_uid);
        s_ipc.stage = SCNT_STAGE_ALLOC_KMEM;
        s_ipc.result = (base_res < 0) ? (int32_t)base_res : -1;
        return;
    }

    int copy_res = copy_from_user_chunked(s_target_pid, kbuf, req->user_buf_addr, req->spkg_size);
    if (copy_res < 0) {
        ksceKernelFreeMemBlock(kmem_uid);
        s_ipc.stage = SCNT_STAGE_COPY_FROM_USER;
        s_ipc.result = (int32_t)copy_res;
        return;
    }

    if (ksize > req->spkg_size) {
        memset((uint8_t *)kbuf + req->spkg_size, 0, ksize - req->spkg_size);
    }

    SceKernelVARange pkg_va;
    pkg_va.addr = (uint32_t)(uintptr_t)kbuf;
    pkg_va.size = (SceSize)ksize;

    SceKernelPAVector pkg_vec;
    memset(&pkg_vec, 0, sizeof(pkg_vec));
    pkg_vec.size = (SceSize)sizeof(SceKernelPAVector);
    pkg_vec.list_size = SCNT_MAX_PA_RANGES;
    pkg_vec.ranges = s_pkg_ranges;

    int pv_res = ksceKernelVARangeToPAVector(&pkg_va, &pkg_vec);
    s_ipc.pa_count = pkg_vec.ret_count;
    if (pv_res < 0 || pkg_vec.ret_count == 0U || pkg_vec.ret_count > SCNT_MAX_PA_RANGES) {
        ksceKernelFreeMemBlock(kmem_uid);
        s_ipc.stage = SCNT_STAGE_PA_VEC;
        s_ipc.result = (pv_res < 0) ? (int32_t)pv_res : -2;
        return;
    }

    SceUInt32 f00d_resp = 0;
    int call_res = -1;
    uint32_t used_variant = 0;

    for (uint32_t variant = 1U; variant <= 8U; variant++) {
        /* Flush ARM L1/L2 Dcache to DRAM before F00D processes kbuf via physical addresses. */
        ksceKernelDcacheCleanInvalidateRange(kbuf, ksize);
        used_variant = variant;
        f00d_resp = 0;
        call_res = call_auth_spkg_variant(&pkg_vec, req->spkg_size, variant, &f00d_resp);
        if (call_res < 0) {
            break;
        }
        if (f00d_resp != SCE_SBL_ERROR_SL_EINVAL && f00d_resp != SCE_SBL_ERROR_SL_EDATA) {
            break;
        }
    }

    /* Invalidate ARM L1/L2 Dcache so CPU reads F00D's decrypted output from DRAM. */
    ksceKernelDcacheInvalidateRange(kbuf, ksize);

    s_ipc.variant_used = used_variant;
    s_ipc.f00d_resp = (int32_t)f00d_resp;

    if (call_res < 0) {
        ksceKernelFreeMemBlock(kmem_uid);
        s_ipc.stage = SCNT_STAGE_SM_CALL;
        s_ipc.result = (int32_t)call_res;
        return;
    }

    /*
     * F00D update_service_sm (0x40002) decrypts the SPKG buffer in place and
     * returns either 0 or SCE_SBL_ERROR_SL_ESYSVER (0x800F0237) on newer FW.
     */
    if (f00d_resp != 0U && f00d_resp != SCE_SBL_ERROR_SL_ESYSVER) {
        ksceKernelFreeMemBlock(kmem_uid);
        s_ipc.stage = SCNT_STAGE_F00D_RESP;
        s_ipc.result = (int32_t)f00d_resp;
        return;
    }

    copy_res = copy_to_user_chunked(s_target_pid, req->user_buf_addr, kbuf, req->spkg_size);
    ksceKernelFreeMemBlock(kmem_uid);

    if (copy_res < 0) {
        s_ipc.stage = SCNT_STAGE_COPY_TO_USER;
        s_ipc.result = (int32_t)copy_res;
        return;
    }

    s_ipc.stage = SCNT_STAGE_NONE;
    s_ipc.result = 0;
}

static int helper_worker_thread(SceSize args, void *argp) {
    (void)args;
    (void)argp;

    memset(&s_ipc, 0, sizeof(s_ipc));
    s_ipc.magic = SCNT_HELPER_IPC_MAGIC;
    publish_ipc();

    uint32_t last_seq = 0U;

    while (!s_stop_requested) {
        ScntHelperIpc req;
        memset(&req, 0, sizeof(req));
        int r = ksceKernelCopyFromUserProc(s_target_pid, &req, s_user_ipc, sizeof(req));
        if (r >= 0 && req.op == SCNT_IPC_OP_DECRYPT_SPKG && req.seq_req != last_seq) {
            last_seq = req.seq_req;
            s_ipc.magic = SCNT_HELPER_IPC_MAGIC;
            s_ipc.seq_req = req.seq_req;
            s_ipc.pkg_type = req.pkg_type;
            s_ipc.user_buf_addr = req.user_buf_addr;
            s_ipc.alloc_size = req.alloc_size;
            s_ipc.spkg_size = req.spkg_size;

            handle_decrypt_request(&req);

            s_ipc.op = SCNT_IPC_OP_DONE;
            s_ipc.seq_ack = req.seq_req;
            publish_ipc();
        } else {
            ksceKernelDelayThread(2000);
        }
    }

    stop_update_sm();
    return 0;
}

void _start() __attribute__((weak, alias("module_start")));

int module_start(SceSize args, void *argp) {
    s_stop_requested = 0;
    s_sm_id = -1;
    s_worker_thid = -1;
    s_target_pid = -1;
    s_user_ipc = NULL;

    if (args != sizeof(ScntHelperArgs) || argp == NULL) {
        return SCE_KERNEL_START_FAILED;
    }

    const ScntHelperArgs *ha = (const ScntHelperArgs *)argp;
    if (ha->pid <= 0 || ha->user_ipc_addr == 0U) {
        return SCE_KERNEL_START_FAILED;
    }

    s_target_pid = ha->pid;
    s_user_ipc = (void *)(uintptr_t)ha->user_ipc_addr;

    s_worker_thid = ksceKernelCreateThread(
        "scnt_f00d_worker",
        helper_worker_thread,
        0x10000100,
        0x4000,
        0,
        0,
        NULL
    );
    if (s_worker_thid < 0) {
        s_target_pid = -1;
        s_user_ipc = NULL;
        return SCE_KERNEL_START_FAILED;
    }

    int st_res = ksceKernelStartThread(s_worker_thid, 0, NULL);
    if (st_res < 0) {
        ksceKernelDeleteThread(s_worker_thid);
        s_worker_thid = -1;
        s_target_pid = -1;
        s_user_ipc = NULL;
        return SCE_KERNEL_START_FAILED;
    }

    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, void *argp) {
    (void)args;
    (void)argp;

    s_stop_requested = 1;

    if (s_worker_thid >= 0) {
        int wait_stat = 0;
        SceUInt timeout = 3000000U;
        (void)ksceKernelWaitThreadEnd(s_worker_thid, &wait_stat, &timeout);
        (void)ksceKernelDeleteThread(s_worker_thid);
        s_worker_thid = -1;
    }

    stop_update_sm();
    s_user_ipc = NULL;
    s_target_pid = -1;
    return SCE_KERNEL_STOP_SUCCESS;
}
