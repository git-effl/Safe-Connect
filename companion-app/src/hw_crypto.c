/*
 * Clean-room hardware SPKG decryption manager using PS Vita F00D
 * update_service_sm.self (0x40002) via the temporary PID-scoped kernel helper
 * (safeconnect_ushelper.skprx).
 * ZERO software AES keys are used.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "hw_crypto.h"
#include <psp2/types.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/sysmem.h>
#include <psp2/kernel/threadmgr.h>
#include <taihen.h>
#include <stdio.h>
#include <string.h>

#define TITLE_ID_STR            "SCNT00001"
#define HELPER_TMP_COPY_PATH    "ux0:data/safeconnect_ushelper_tmp.skprx"
#define HELPER_READY_TIMEOUT_MS 2000U
#define SPKG_POLL_TIMEOUT_MS    90000U
#define ALIGN_4K(x)             (((x) + 0xFFFU) & ~0xFFFU)
#define MAX_TRACKED_MEMBLOCKS   8

#define SCNT_HELPER_IPC_MAGIC   0x53434E55U /* "SCNU" */
#define SCNT_IPC_OP_IDLE        0U
#define SCNT_IPC_OP_DECRYPT_SPKG 1U
#define SCNT_IPC_OP_DONE        2U

typedef struct ScntHelperArgs {
    SceUID pid;
    uint32_t reserved;
    uint64_t user_ipc_addr;
} ScntHelperArgs;

typedef struct ScntHelperIpc {
    volatile uint32_t magic;
    volatile uint32_t seq_req;
    volatile uint32_t seq_ack;
    volatile uint32_t op;
    volatile uint32_t pkg_type;
    volatile uint32_t alloc_size;
    volatile uint32_t spkg_size;
    volatile int32_t  result;
    volatile int32_t  f00d_resp;
    volatile uint32_t stage;
    volatile uint32_t pa_count;
    volatile uint32_t mem_type_used;
    volatile uint32_t variant_used;
    volatile uint32_t reserved;
    volatile uint64_t user_buf_addr;
} ScntHelperIpc;

typedef struct TrackedUserBlock {
    void *base;
    SceUID uid;
} TrackedUserBlock;

static bool s_initialized = false;
static SceUID s_helper_modid = -1;
static bool s_copied_tmp_helper = false;
static HwCryptoStats s_stats;
static ScntHelperIpc s_ipc;
static uint32_t s_next_seq = 1U;
static TrackedUserBlock s_blocks[MAX_TRACKED_MEMBLOCKS];

static const char *stage_name(uint32_t stage) {
    switch (stage) {
        case 1U: return "bad_args";
        case 2U: return "start_sm";
        case 3U: return "alloc_kmem";
        case 4U: return "copy_from_user";
        case 5U: return "pa_vec";
        case 6U: return "sm_call";
        case 7U: return "f00d_resp";
        case 8U: return "copy_to_user";
        default: return "ok";
    }
}

static int copy_app0_helper_to_tmp(const char *dst_path) {
    SceUID in_fd = sceIoOpen("app0:safeconnect_ushelper.skprx", SCE_O_RDONLY, 0);
    if (in_fd < 0) {
        return in_fd;
    }

    SceUID out_fd = sceIoOpen(dst_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    if (out_fd < 0) {
        sceIoClose(in_fd);
        return out_fd;
    }

    uint8_t buf[4096];
    int r;
    int status = 0;
    while ((r = sceIoRead(in_fd, buf, sizeof(buf))) > 0) {
        int w = sceIoWrite(out_fd, buf, (SceSize)r);
        if (w != r) {
            status = -1;
            break;
        }
    }
    if (r < 0) {
        status = r;
    }

    sceIoClose(out_fd);
    sceIoClose(in_fd);
    if (status < 0) {
        sceIoRemove(dst_path);
    }
    return status;
}

static bool file_exists(const char *path) {
    SceIoStat st;
    memset(&st, 0, sizeof(st));
    return (sceIoGetstat(path, &st) >= 0 && st.st_size > 0);
}

int hw_crypto_init(void) {
    if (s_initialized && s_helper_modid >= 0) {
        return 0;
    }

    memset(&s_stats, 0, sizeof(s_stats));
    memset(&s_blocks, 0, sizeof(s_blocks));
    for (int i = 0; i < MAX_TRACKED_MEMBLOCKS; i++) {
        s_blocks[i].uid = -1;
    }
    s_helper_modid = -1;
    s_copied_tmp_helper = false;
    s_next_seq = 1U;

    SceUID pid = sceKernelGetProcessId();
    if (pid <= 0) {
        return (pid < 0) ? pid : -1;
    }

    memset((void *)&s_ipc, 0, sizeof(s_ipc));
    ScntHelperArgs helper_args;
    helper_args.pid = pid;
    helper_args.reserved = 0U;
    helper_args.user_ipc_addr = (uint64_t)(uintptr_t)&s_ipc;

    const char *candidates[] = {
        "ux0:app/" TITLE_ID_STR "/safeconnect_ushelper.skprx",
        "uma0:app/" TITLE_ID_STR "/safeconnect_ushelper.skprx",
        "ux0:patch/" TITLE_ID_STR "/safeconnect_ushelper.skprx"
    };

    int last_err = -1;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (file_exists(candidates[i])) {
            SceUID mod = taiLoadStartKernelModule(candidates[i], sizeof(helper_args), &helper_args, 0);
            if (mod >= 0) {
                s_helper_modid = mod;
                break;
            }
            last_err = mod;
        }
    }

    if (s_helper_modid < 0) {
        if (copy_app0_helper_to_tmp(HELPER_TMP_COPY_PATH) >= 0) {
            s_copied_tmp_helper = true;
            SceUID mod = taiLoadStartKernelModule(HELPER_TMP_COPY_PATH, sizeof(helper_args), &helper_args, 0);
            if (mod >= 0) {
                s_helper_modid = mod;
            } else {
                last_err = mod;
                sceIoRemove(HELPER_TMP_COPY_PATH);
                s_copied_tmp_helper = false;
            }
        }
    }

    if (s_helper_modid < 0) {
        return (last_err < 0) ? last_err : -1;
    }

    uint32_t waited = 0;
    while (s_ipc.magic != SCNT_HELPER_IPC_MAGIC && waited < HELPER_READY_TIMEOUT_MS) {
        sceKernelDelayThread(2000);
        waited += 2U;
    }
    if (s_ipc.magic != SCNT_HELPER_IPC_MAGIC) {
        hw_crypto_term();
        return -10;
    }

    s_stats.hardware_engine_ready = true;
    s_stats.helper_module_loaded = true;
    s_initialized = true;
    return 0;
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    uint64_t lo = (uint64_t)read_le32(p);
    uint64_t hi = (uint64_t)read_le32(p + 4);
    return lo | (hi << 32);
}

int hw_crypto_alloc_buffer(size_t size, void **out_buf, size_t *out_alloc_size,
                           int *out_error, char *out_diag, size_t out_diag_max) {
    if (out_buf) *out_buf = NULL;
    if (out_alloc_size) *out_alloc_size = 0;
    if (out_error) *out_error = 0;
    if (out_diag && out_diag_max > 0) out_diag[0] = '\0';

    if (!out_buf || size == 0 || size > (32U * 1024U * 1024U)) {
        if (out_error) *out_error = -1;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "bad size 0x%X (max 0x%X)",
                     (unsigned int)size, 32U * 1024U * 1024U);
        }
        return -1;
    }

    if (!s_initialized) {
        int init_res = hw_crypto_init();
        if (init_res < 0) {
            if (out_error) *out_error = init_res;
            if (out_diag && out_diag_max > 0) {
                snprintf(out_diag, out_diag_max, "init 0x%08X", (unsigned int)init_res);
            }
            return init_res;
        }
    }

    int slot = -1;
    for (int i = 0; i < MAX_TRACKED_MEMBLOCKS; i++) {
        if (s_blocks[i].uid < 0 && s_blocks[i].base == NULL) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        if (out_error) *out_error = -2;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max, "no free buffer slot");
        }
        return -2;
    }

    SceSize aligned = (SceSize)ALIGN_4K(size);
    SceUID uid = sceKernelAllocMemBlock("scnt_spkg_u", SCE_KERNEL_MEMBLOCK_TYPE_USER_RW, aligned, NULL);
    if (uid < 0) {
        if (out_error) *out_error = uid;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "ualloc uid=0x%08X sz=0x%X",
                     (unsigned int)uid, (unsigned int)aligned);
        }
        return uid;
    }

    void *base = NULL;
    int base_res = sceKernelGetMemBlockBase(uid, &base);
    if (base_res < 0 || base == NULL) {
        sceKernelFreeMemBlock(uid);
        int err = (base_res < 0) ? base_res : -3;
        if (out_error) *out_error = err;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max, "ubase res=0x%08X", (unsigned int)err);
        }
        return err;
    }

    s_blocks[slot].uid = uid;
    s_blocks[slot].base = base;

    *out_buf = base;
    if (out_alloc_size) *out_alloc_size = (size_t)aligned;
    return 0;
}

int hw_crypto_decrypt_spkg_inplace(uint32_t pkg_type,
                                   void *user_buf, size_t alloc_size, size_t spkg_size,
                                   const uint8_t **out_payload, size_t *out_payload_size,
                                   int *out_error, char *out_diag, size_t out_diag_max) {
    if (out_payload) *out_payload = NULL;
    if (out_payload_size) *out_payload_size = 0;
    if (out_error) *out_error = 0;
    if (out_diag && out_diag_max > 0) out_diag[0] = '\0';

    if (!user_buf || alloc_size == 0 || spkg_size < 0x480U || spkg_size > alloc_size ||
        !out_payload || !out_payload_size) {
        if (out_error) *out_error = -1;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "bad args sz=0x%X alloc=0x%X",
                     (unsigned int)spkg_size, (unsigned int)alloc_size);
        }
        return -1;
    }

    if (!s_initialized || s_ipc.magic != SCNT_HELPER_IPC_MAGIC) {
        if (out_error) *out_error = -2;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max, "helper not ready (0x%08X)", (unsigned int)s_ipc.magic);
        }
        return -2;
    }

    uint32_t req_seq = s_next_seq++;
    if (s_next_seq == 0U) {
        s_next_seq = 1U;
    }

    s_ipc.pkg_type = pkg_type;
    s_ipc.user_buf_addr = (uint64_t)(uintptr_t)user_buf;
    s_ipc.alloc_size = (uint32_t)alloc_size;
    s_ipc.spkg_size = (uint32_t)spkg_size;
    s_ipc.result = -1;
    s_ipc.f00d_resp = 0;
    s_ipc.stage = 0U;
    s_ipc.seq_req = req_seq;
    __sync_synchronize();
    s_ipc.op = SCNT_IPC_OP_DECRYPT_SPKG;

    uint32_t waited_ms = 0;
    while (s_ipc.seq_ack != req_seq && waited_ms < SPKG_POLL_TIMEOUT_MS) {
        sceKernelDelayThread(2000);
        waited_ms += 2U;
    }

    if (s_ipc.seq_ack != req_seq) {
        s_ipc.op = SCNT_IPC_OP_IDLE;
        if (out_error) *out_error = -3;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "timeout ack=%u req=%u st=%s",
                     (unsigned int)s_ipc.seq_ack,
                     (unsigned int)req_seq,
                     stage_name(s_ipc.stage));
        }
        return -3;
    }

    int res = (int)s_ipc.result;
    int f00d_resp = (int)s_ipc.f00d_resp;
    s_ipc.op = SCNT_IPC_OP_IDLE;

    if (res < 0) {
        if (out_error) *out_error = res;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "%s r=%08X f=%08X p=%u m=%X v=%u a=%u",
                     stage_name(s_ipc.stage),
                     (unsigned int)res,
                     (unsigned int)f00d_resp,
                     (unsigned int)s_ipc.pa_count,
                     (unsigned int)s_ipc.mem_type_used,
                     (unsigned int)s_ipc.variant_used,
                     (unsigned int)s_ipc.reserved);
        }
        return res;
    }

    const uint8_t *dec_ptr = (const uint8_t *)user_buf;
    size_t payload_offset = 0;
    size_t payload_size = spkg_size;

    /*
     * F00D update_service_sm (0x40002) decrypts SPKG sections in-place inside the SCE\0 buffer.
     * Extract payload from header_length + 0x80, bounded by data_length - 0x80.
     */
    if (dec_ptr[0] == 'S' && dec_ptr[1] == 'C' && dec_ptr[2] == 'E' && dec_ptr[3] == 0x00) {
        uint64_t sce_hdr_len = read_le64(dec_ptr + 0x10);
        uint64_t sce_data_len = read_le64(dec_ptr + 0x18);
        if (sce_hdr_len <= spkg_size && (spkg_size - (size_t)sce_hdr_len) >= 0x80U) {
            payload_offset = (size_t)sce_hdr_len + 0x80U;
            size_t avail = spkg_size - payload_offset;
            if (sce_data_len > 0x80U && (sce_data_len - 0x80U) <= avail) {
                payload_size = (size_t)(sce_data_len - 0x80U);
            } else {
                payload_size = avail;
            }
        }
    }

    if (payload_size == 0) {
        if (out_error) *out_error = -7;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "empty payload sz=0x%X f00d=0x%08X",
                     (unsigned int)spkg_size, (unsigned int)f00d_resp);
        }
        return -7;
    }

    *out_payload = dec_ptr + payload_offset;
    *out_payload_size = payload_size;

    s_stats.bytes_decrypted += (uint64_t)payload_size;
    s_stats.spkgs_processed++;
    return 0;
}

void hw_crypto_release_buffer(void *user_buf) {
    if (!user_buf) {
        return;
    }
    for (int i = 0; i < MAX_TRACKED_MEMBLOCKS; i++) {
        if (s_blocks[i].base == user_buf && s_blocks[i].uid >= 0) {
            sceKernelFreeMemBlock(s_blocks[i].uid);
            s_blocks[i].uid = -1;
            s_blocks[i].base = NULL;
            return;
        }
    }
}

int hw_crypto_decrypt_spkg(uint32_t pkg_type,
                           const uint8_t *spkg_data, size_t spkg_size,
                           uint8_t *out_buf, size_t out_max,
                           size_t *out_written, int *out_error) {
    if (out_written) *out_written = 0;
    if (out_error) *out_error = 0;

    if (!spkg_data || spkg_size < 0x480U || !out_buf || out_max == 0) {
        if (out_error) *out_error = -1;
        return -1;
    }

    void *user_buf = NULL;
    size_t alloc_size = 0;
    int res = hw_crypto_alloc_buffer(spkg_size, &user_buf, &alloc_size, out_error, NULL, 0);
    if (res < 0) {
        return res;
    }

    memcpy(user_buf, spkg_data, spkg_size);
    if (alloc_size > spkg_size) {
        memset((uint8_t *)user_buf + spkg_size, 0, alloc_size - spkg_size);
    }

    const uint8_t *payload_ptr = NULL;
    size_t payload_size = 0;
    res = hw_crypto_decrypt_spkg_inplace(pkg_type, user_buf, alloc_size, spkg_size,
                                         &payload_ptr, &payload_size, out_error, NULL, 0);
    if (res == 0) {
        size_t copy_len = (payload_size > out_max) ? out_max : payload_size;
        memcpy(out_buf, payload_ptr, copy_len);
        if (out_written) {
            *out_written = copy_len;
        }
    }

    hw_crypto_release_buffer(user_buf);
    return res;
}

void hw_crypto_get_stats(HwCryptoStats *stats) {
    if (!stats) {
        return;
    }
    memcpy(stats, &s_stats, sizeof(HwCryptoStats));
}

void hw_crypto_term(void) {
    for (int i = 0; i < MAX_TRACKED_MEMBLOCKS; i++) {
        if (s_blocks[i].uid >= 0) {
            sceKernelFreeMemBlock(s_blocks[i].uid);
            s_blocks[i].uid = -1;
            s_blocks[i].base = NULL;
        }
    }
    if (s_helper_modid >= 0) {
        int stop_res = 0;
        taiStopUnloadKernelModule(s_helper_modid, 0, NULL, 0, NULL, &stop_res);
        s_helper_modid = -1;
    }
    if (s_copied_tmp_helper) {
        sceIoRemove(HELPER_TMP_COPY_PATH);
        s_copied_tmp_helper = false;
    }
    s_stats.hardware_engine_ready = false;
    s_stats.helper_module_loaded = false;
    s_initialized = false;
}
