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
int sceSblUsReleaseBuffer(void *user_buffer);

#define TITLE_ID_STR            "SCNT00001"
#define HELPER_TMP_COPY_PATH    "ux0:data/safeconnect_ushelper_tmp.skprx"
#define SPKG_POLL_TIMEOUT_MS    90000U
#define ALIGN_4K(x)             (((x) + 0xFFFU) & ~0xFFFU)

static bool s_initialized = false;
static SceUID s_helper_modid = -1;
static bool s_copied_tmp_helper = false;
static HwCryptoStats s_stats;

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

    const char *candidates[] = {
        "ux0:app/" TITLE_ID_STR "/safeconnect_ushelper.skprx",
        "uma0:app/" TITLE_ID_STR "/safeconnect_ushelper.skprx",
        "ux0:patch/" TITLE_ID_STR "/safeconnect_ushelper.skprx"
    };

    int last_err = -1;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (file_exists(candidates[i])) {
            SceUID mod = taiLoadStartKernelModule(candidates[i], sizeof(pid), &pid, 0);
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
            SceUID mod = taiLoadStartKernelModule(HELPER_TMP_COPY_PATH, sizeof(pid), &pid, 0);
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

int hw_crypto_decrypt_spkg(uint32_t pkg_type,
                           const uint8_t *spkg_data, size_t spkg_size,
                           uint8_t *out_buf, size_t out_max,
                           size_t *out_written, int *out_error) {
    if (out_written) *out_written = 0;
    if (out_error) *out_error = 0;

    if (!spkg_data || spkg_size < 0x480U || !out_buf || out_max == 0) {
        return -1;
    }

    if (!s_initialized) {
        int init_res = hw_crypto_init();
        if (init_res < 0) {
            if (out_error) *out_error = init_res;
            return init_res;
        }
    }

    SceSize alloc_size = (SceSize)ALIGN_4K(spkg_size);
    void *user_buf = NULL;
    int res = sceSblUsAllocateBuffer(alloc_size, &user_buf);
    if (res < 0 || !user_buf) {
        if (out_error) *out_error = (res < 0) ? res : -2;
        return (res < 0) ? res : -2;
    }

    memset(user_buf, 0, alloc_size);
    memcpy(user_buf, spkg_data, spkg_size);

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
    args.buffer_size = alloc_size;
    args.flags = SCNT_SPACKAGE_FLAGS_SKIP_SYSVER_CHECK;
    args.sequence_number = &seq;
    args.request_result = &req_result;
    args.request_state = &req_state;
    args.written_rate = &written_rate;

    res = sceSblUsExtractSpackage((int)pkg_type, &args, &req_id);
    if (res < 0) {
        if (out_error) *out_error = res;
        sceSblUsReleaseBuffer(user_buf);
        return res;
    }

    uint32_t waited_ms = 0;
    while (waited_ms < SPKG_POLL_TIMEOUT_MS) {
        res = sceSblUsGetStatus(SCNT_SPACKAGE_REQUEST_EXTRACT, req_id, &args);
        if (res < 0) {
            if (out_error) *out_error = res;
            sceSblUsReleaseBuffer(user_buf);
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
        sceSblUsReleaseBuffer(user_buf);
        return -3;
    }

    if (req_result < 0) {
        if (out_error) *out_error = req_result;
        sceSblUsReleaseBuffer(user_buf);
        return req_result;
    }

    ScntSpackageArgs get_args;
    memset(&get_args, 0, sizeof(get_args));
    get_args.size = sizeof(get_args);
    get_args.buffer = user_buf;
    get_args.buffer_size = alloc_size;
    (void)sceSblUsGetExtractSpackage(SCNT_SPACKAGE_REQUEST_EXTRACT, req_id, &get_args);

    const uint8_t *dec_ptr = (const uint8_t *)(get_args.buffer ? get_args.buffer : user_buf);
    size_t payload_offset = 0;
    size_t payload_size = spkg_size;

    /*
     * F00D update_service_sm decrypts SPKG sections in-place inside the SCE\0 buffer.
     * Check whether the SCE\0 container header is still present at byte 0; if so,
     * extract from header_length + sizeof(SpkgHeader) (0x480), bounded by data_length - 0x80.
     */
    if (dec_ptr[0] == 'S' && dec_ptr[1] == 'C' && dec_ptr[2] == 'E' && dec_ptr[3] == 0x00) {
        uint64_t sce_hdr_len = read_le64(dec_ptr + 0x10);
        uint64_t sce_data_len = read_le64(dec_ptr + 0x18);
        if (sce_hdr_len + 0x80U <= spkg_size) {
            payload_offset = (size_t)(sce_hdr_len + 0x80U);
            if (sce_data_len > 0x80U && payload_offset + (size_t)(sce_data_len - 0x80U) <= spkg_size) {
                payload_size = (size_t)(sce_data_len - 0x80U);
            } else {
                payload_size = spkg_size - payload_offset;
            }
        }
    }

    if (payload_size > out_max) {
        payload_size = out_max;
    }

    memcpy(out_buf, dec_ptr + payload_offset, payload_size);
    if (out_written) {
        *out_written = payload_size;
    }

    s_stats.bytes_decrypted += (uint64_t)payload_size;
    s_stats.spkgs_processed++;

    sceSblUsReleaseBuffer(user_buf);
    return 0;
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
