/*
 * Clean-room hardware SPKG decryption manager using PS Vita SceSblSsUpdateMgr
 * and the temporary scoped kernel helper (safeconnect_ushelper.skprx).
 * ZERO software AES keys are used.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "hw_crypto.h"
#include <psp2/types.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/threadmgr.h>
#include <taihen.h>
#include <stdio.h>
#include <string.h>

/*
 * ABI-verified SceSblSsUpdateMgr constants & 0x2C-byte argument block
 * (from VitaSDK vita-headers include/psp2/update.h & db/360/SceSblUpdateMgr.yml).
 * Declared directly so compilation succeeds identically across 2017-2026+ VitaSDK releases.
 */
#define SCNT_SPACKAGE_REQUEST_EXTRACT            3
#define SCNT_SPACKAGE_STATE_COMPLETED            5U
#define SCNT_SPACKAGE_FLAGS_SKIP_SYSVER_CHECK    0x00000005U

typedef struct ScntSpackageArgs {
    SceSize size;
    SceUInt32 package_type;
    void *buffer;
    SceSize buffer_size;
    SceUInt32 flags;
    SceUInt32 reserved[2];
    SceUInt32 *sequence_number;
    SceInt32 *request_result;
    SceUInt32 *request_state;
    SceUInt32 *written_rate;
} ScntSpackageArgs;

int sceSblUsAllocateBuffer(SceSize size, void **user_buffer);
int sceSblUsExtractSpackage(int package_type, const ScntSpackageArgs *args, int *request_id);
int sceSblUsGetExtractSpackage(int request_type, int request_id, ScntSpackageArgs *args);
int sceSblUsGetStatus(int request_type, int request_id, const ScntSpackageArgs *args);
int sceSblUsGetUpdateMode(char *mode);
int sceSblUsReleaseBuffer(void *user_buffer);

#define TITLE_ID_STR            "SCNT00001"
#define HELPER_TMP_COPY_PATH    "ux0:data/safeconnect_ushelper_tmp.skprx"
#define SPKG_POLL_TIMEOUT_MS    90000U
#define ALIGN_4K(x)             (((x) + 0xFFFU) & ~0xFFFU)
#define ALIGN_1M(x)             (((x) + 0xFFFFFU) & ~0xFFFFFU)
#define BUF_SENTINEL            ((void *)(uintptr_t)0xDEADBEEFU)
#define SCNT_HELPER_DIAG_MAGIC  0x53434E54U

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

static bool s_initialized = false;
static SceUID s_helper_modid = -1;
static bool s_copied_tmp_helper = false;
static HwCryptoStats s_stats;
static ScntHelperDiag s_helper_diag;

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
    s_helper_modid = -1;
    s_copied_tmp_helper = false;

    SceUID pid = sceKernelGetProcessId();
    if (pid <= 0) {
        return (pid < 0) ? pid : -1;
    }

    memset(&s_helper_diag, 0, sizeof(s_helper_diag));
    ScntHelperArgs helper_args;
    helper_args.pid = pid;
    helper_args.user_diag_addr = (uint32_t)(uintptr_t)&s_helper_diag;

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

    if (!out_buf || size == 0 || size > (64U * 1024U * 1024U)) {
        if (out_error) *out_error = -1;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "bad size 0x%X (max 0x%X)",
                     (unsigned int)size, 64U * 1024U * 1024U);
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

    static void *s_alloc_out = NULL;
    SceSize try_sizes[2];
    int try_count = 0;

    SceSize align_4k = (SceSize)ALIGN_4K(size);
    SceSize align_1m = (SceSize)ALIGN_1M(size);
    try_sizes[try_count++] = align_4k;
    if (align_1m != align_4k && align_1m <= (64U * 1024U * 1024U)) {
        try_sizes[try_count++] = align_1m;
    }

    int first_res = 0;
    void *first_buf = NULL;
    int first_wrote = 0;
    int last_res = 0;

    for (int i = 0; i < try_count; i++) {
        s_alloc_out = BUF_SENTINEL;
        int res = sceSblUsAllocateBuffer(try_sizes[i], &s_alloc_out);
        void *got = s_alloc_out;
        int wrote = (got != BUF_SENTINEL) ? 1 : 0;
        if (!wrote) {
            got = NULL;
        }

        if (i == 0) {
            first_res = res;
            first_buf = got;
            first_wrote = wrote;
        }
        last_res = res;

        if (res >= 0 && got != NULL) {
            *out_buf = got;
            if (out_alloc_size) *out_alloc_size = (size_t)try_sizes[i];
            return 0;
        }
    }

    /* Diagnose why allocation returned NULL: test 4 KiB slot and update-mode ACL. */
    s_alloc_out = BUF_SENTINEL;
    int probe_res = sceSblUsAllocateBuffer(0x1000U, &s_alloc_out);
    void *probe_buf = (s_alloc_out != BUF_SENTINEL) ? s_alloc_out : NULL;
    int probe_wrote = (s_alloc_out != BUF_SENTINEL) ? 1 : 0;
    if (probe_res >= 0 && probe_buf != NULL) {
        sceSblUsReleaseBuffer(probe_buf);
    }

    char mode = 0;
    int um_res = sceSblUsGetUpdateMode(&mode);

    int err = (first_res < 0) ? first_res : ((last_res < 0) ? last_res : -2);
    if (out_error) *out_error = err;
    if (out_diag && out_diag_max > 0) {
        if (s_helper_diag.magic == SCNT_HELPER_DIAG_MAGIC) {
            char ev_kind = (s_helper_diag.fail_tag != 0U) ? 'f' : 'l';
            uint32_t ev_tag = (s_helper_diag.fail_tag != 0U)
                ? s_helper_diag.fail_tag : s_helper_diag.last_tag;
            int32_t ev_res = (s_helper_diag.fail_tag != 0U)
                ? s_helper_diag.fail_res : s_helper_diag.last_res;
            uint32_t ev_type = (s_helper_diag.fail_tag != 0U)
                ? s_helper_diag.fail_type : s_helper_diag.last_type;
            uint32_t ev_size = (s_helper_diag.fail_tag != 0U)
                ? s_helper_diag.fail_size : s_helper_diag.last_size;
            char tag_ch = (ev_tag >= 32U && ev_tag <= 126U) ? (char)ev_tag : '-';
            snprintf(out_diag, out_diag_max,
                     "a=%X/%X(%d) p=%X/%X u=%X/%X hm=%X ac=%u m=%u %c=%c:%X/%X/%X",
                     (unsigned int)first_res, (unsigned int)(uintptr_t)first_buf, first_wrote,
                     (unsigned int)probe_res, (unsigned int)(uintptr_t)probe_buf,
                     (unsigned int)um_res, (unsigned int)(unsigned char)mode,
                     (unsigned int)s_helper_diag.hook_mask,
                     (unsigned int)s_helper_diag.ac_hits,
                     (unsigned int)s_helper_diag.mem_calls,
                     ev_kind, tag_ch,
                     (unsigned int)ev_res,
                     (unsigned int)ev_type,
                     (unsigned int)ev_size);
        } else {
            snprintf(out_diag, out_diag_max,
                     "a=%X/%X w=%d sz=%X p=%X/%X(%d) u=%X/%X",
                     (unsigned int)first_res, (unsigned int)(uintptr_t)first_buf, first_wrote,
                     (unsigned int)align_4k,
                     (unsigned int)probe_res, (unsigned int)(uintptr_t)probe_buf, probe_wrote,
                     (unsigned int)um_res, (unsigned int)(unsigned char)mode);
        }
    }
    return err;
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

    SceUInt32 seq = 0;
    SceInt32 req_result = 0;
    SceUInt32 req_state = 0;
    SceUInt32 written_rate = 0;
    int req_id = 0;

    ScntSpackageArgs args;
    memset(&args, 0, sizeof(args));
    args.size = sizeof(args);
    args.package_type = (SceUInt32)pkg_type;
    args.buffer = user_buf;
    args.buffer_size = (SceSize)alloc_size;
    args.flags = SCNT_SPACKAGE_FLAGS_SKIP_SYSVER_CHECK;
    args.sequence_number = &seq;
    args.request_result = &req_result;
    args.request_state = &req_state;
    args.written_rate = &written_rate;

    int res = sceSblUsExtractSpackage((int)pkg_type, &args, &req_id);
    if (res < 0) {
        if (out_error) *out_error = res;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "extract res=0x%08X req=%d sz=0x%X",
                     (unsigned int)res, req_id, (unsigned int)alloc_size);
        }
        return res;
    }

    uint32_t waited_ms = 0;
    while (waited_ms < SPKG_POLL_TIMEOUT_MS) {
        res = sceSblUsGetStatus(SCNT_SPACKAGE_REQUEST_EXTRACT, req_id, &args);
        if (res < 0) {
            if (out_error) *out_error = res;
            if (out_diag && out_diag_max > 0) {
                snprintf(out_diag, out_diag_max,
                         "status res=0x%08X st=%u rr=0x%08X",
                         (unsigned int)res, (unsigned int)req_state, (unsigned int)req_result);
            }
            return res;
        }
        if (req_state == SCNT_SPACKAGE_STATE_COMPLETED) {
            break;
        }
        sceKernelDelayThread(1000);
        waited_ms++;
    }

    if (req_state != SCNT_SPACKAGE_STATE_COMPLETED) {
        if (out_error) *out_error = -3;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "timeout st=%u rr=0x%08X rate=%u",
                     (unsigned int)req_state, (unsigned int)req_result, (unsigned int)written_rate);
        }
        return -3;
    }

    if (req_result < 0) {
        if (out_error) *out_error = req_result;
        if (out_diag && out_diag_max > 0) {
            snprintf(out_diag, out_diag_max,
                     "f00d rr=0x%08X st=%u seq=%u",
                     (unsigned int)req_result, (unsigned int)req_state, (unsigned int)seq);
        }
        return req_result;
    }

    ScntSpackageArgs get_args;
    memset(&get_args, 0, sizeof(get_args));
    get_args.size = sizeof(get_args);
    get_args.buffer = user_buf;
    get_args.buffer_size = (SceSize)alloc_size;
    (void)sceSblUsGetExtractSpackage(SCNT_SPACKAGE_REQUEST_EXTRACT, req_id, &get_args);

    const uint8_t *dec_ptr = (const uint8_t *)(get_args.buffer ? get_args.buffer : user_buf);
    size_t payload_offset = 0;
    size_t payload_size = spkg_size;

    /*
     * F00D update_service_sm decrypts SPKG sections in-place inside the SCE\0 buffer.
     * Check whether the SCE\0 container header is still present at byte 0; if so,
     * extract from header_length + 0x80, bounded by data_length - 0x80.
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
            snprintf(out_diag, out_diag_max, "empty payload sz=0x%X", (unsigned int)spkg_size);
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
    if (user_buf) {
        sceSblUsReleaseBuffer(user_buf);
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
