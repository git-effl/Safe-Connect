/*
 * Clean-room path filter & storage resolver for Safe-Connect kernel plugin.
 * Thread-safe and silent (zero debug printing).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "redirect.h"
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/io/stat.h>

static SceUID s_mutex = -1;
static volatile SceUID s_probe_thid = -1;

static RedirectStatus s_status = {
    .active_target = REDIRECT_TARGET_NONE,
    .base_dir = "",
    .items = {
        {
            .orig_pattern_1 = "vs0:sys/external/libssl.suprx",
            .orig_pattern_2 = "vs0:/sys/external/libssl.suprx",
            .card_filename  = "libssl.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/libhttp.suprx",
            .orig_pattern_2 = "vs0:/sys/external/libhttp.suprx",
            .card_filename  = "libhttp.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:data/external/cert/CA_LIST.cer",
            .orig_pattern_2 = "vs0:/data/external/cert/CA_LIST.cer",
            .card_filename  = "CA_LIST.cer",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_auth.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_auth.suprx",
            .card_filename  = "np_auth.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_common.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_common.suprx",
            .card_filename  = "np_common.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_basic.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_basic.suprx",
            .card_filename  = "np_basic.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_commerce2.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_commerce2.suprx",
            .card_filename  = "np_commerce2.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_webapi.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_webapi.suprx",
            .card_filename  = "np_webapi.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_trophy.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_trophy.suprx",
            .card_filename  = "np_trophy.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_matching2.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_matching2.suprx",
            .card_filename  = "np_matching2.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_signaling.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_signaling.suprx",
            .card_filename  = "np_signaling.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:sys/external/np_tus.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_tus.suprx",
            .card_filename  = "np_tus.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        },
        {
            .orig_pattern_1 = "vs0:data/external/webcore/ScePsp2Compat.suprx",
            .orig_pattern_2 = "vs0:/data/external/webcore/ScePsp2Compat.suprx",
            .card_filename  = "ScePsp2Compat.suprx",
            .uma0_available = false,
            .ux0_available  = false,
            .ur0_available  = false,
            .available      = false,
            .redirect_count = 0
        }
    },
    .total_redirects = 0,
    .fallback_count = 0
};

static bool file_exists_kernel(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }

    SceIoStat stat;
    memset(&stat, 0, sizeof(stat));
    int res = ksceIoGetstat(path, &stat);
    return (res >= 0 && stat.st_size > 0);
}

static void refresh_storage_locked(void) {
    SceUID cur_thid = ksceKernelGetThreadId();
    if (s_probe_thid == cur_thid) {
        return;
    }

    s_probe_thid = cur_thid;
    s_status.active_target = REDIRECT_TARGET_NONE;
    s_status.base_dir[0] = '\0';

    int uma0_count = 0;
    int ux0_count = 0;
    int ur0_count = 0;
    char test_path[MAX_PATH_LEN];

    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        snprintf(test_path, sizeof(test_path), "%s/%s", SD2VITA_SCNT_DIR, s_status.items[i].card_filename);
        bool on_uma0 = file_exists_kernel(test_path);

        snprintf(test_path, sizeof(test_path), "%s/%s", MEMCARD_SCNT_DIR, s_status.items[i].card_filename);
        bool on_ux0 = file_exists_kernel(test_path);

        snprintf(test_path, sizeof(test_path), "%s/%s", INTERNAL_SCNT_DIR, s_status.items[i].card_filename);
        bool on_ur0 = file_exists_kernel(test_path);

        s_status.items[i].uma0_available = on_uma0;
        s_status.items[i].ux0_available  = on_ux0;
        s_status.items[i].ur0_available  = on_ur0;
        s_status.items[i].available      = (on_uma0 || on_ux0 || on_ur0);

        if (on_uma0) uma0_count++;
        if (on_ux0)  ux0_count++;
        if (on_ur0)  ur0_count++;
    }

    int mounted_targets = (uma0_count > 0 ? 1 : 0) + (ux0_count > 0 ? 1 : 0) + (ur0_count > 0 ? 1 : 0);
    if (mounted_targets > 1) {
        s_status.active_target = REDIRECT_TARGET_BOTH;
        snprintf(s_status.base_dir, sizeof(s_status.base_dir), "%s",
                 (uma0_count > 0) ? SD2VITA_SCNT_DIR : MEMCARD_SCNT_DIR);
    } else if (uma0_count > 0) {
        s_status.active_target = REDIRECT_TARGET_SD2VITA;
        snprintf(s_status.base_dir, sizeof(s_status.base_dir), "%s", SD2VITA_SCNT_DIR);
    } else if (ux0_count > 0) {
        s_status.active_target = REDIRECT_TARGET_MEMCARD;
        snprintf(s_status.base_dir, sizeof(s_status.base_dir), "%s", MEMCARD_SCNT_DIR);
    } else if (ur0_count > 0) {
        s_status.active_target = REDIRECT_TARGET_INTERNAL;
        snprintf(s_status.base_dir, sizeof(s_status.base_dir), "%s", INTERNAL_SCNT_DIR);
    }

    s_probe_thid = -1;
}

void redirect_refresh_storage(void) {
    SceUID cur_thid = ksceKernelGetThreadId();
    if (s_probe_thid == cur_thid) {
        return;
    }

    if (s_mutex >= 0) {
        ksceKernelLockMutex(s_mutex, 1, NULL);
        refresh_storage_locked();
        ksceKernelUnlockMutex(s_mutex, 1);
    } else {
        refresh_storage_locked();
    }
}

int redirect_init(void) {
    if (s_mutex < 0) {
        s_mutex = ksceKernelCreateMutex("scnt_redir_mtx", 0, 0, NULL);
    }
    redirect_refresh_storage();
    return 0;
}

void redirect_term(void) {
    if (s_mutex >= 0) {
        ksceKernelDeleteMutex(s_mutex);
        s_mutex = -1;
    }
    s_probe_thid = -1;
}

bool redirect_resolve_path(const char *orig_path, char *output_path, size_t max_len) {
    if (!orig_path || !output_path || max_len == 0) {
        return false;
    }

    /*
     * STRICT FILTER (lock-free fast path):
     * Check ONLY against the 13 specified target files:
     *  1. vs0:sys/external/libssl.suprx
     *  2. vs0:sys/external/libhttp.suprx
     *  3. vs0:data/external/cert/CA_LIST.cer
     *  4. vs0:sys/external/np_auth.suprx
     *  5. vs0:sys/external/np_common.suprx
     *  6. vs0:sys/external/np_basic.suprx
     *  7. vs0:sys/external/np_commerce2.suprx
     *  8. vs0:sys/external/np_webapi.suprx
     *  9. vs0:sys/external/np_trophy.suprx
     * 10. vs0:sys/external/np_matching2.suprx
     * 11. vs0:sys/external/np_signaling.suprx
     * 12. vs0:sys/external/np_tus.suprx
     * 13. vs0:data/external/webcore/ScePsp2Compat.suprx
     *
     * DO NOT REDIRECT ANY OTHER SYSTEM FILES.
     */
    int matched_idx = -1;
    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        if (strcmp(orig_path, s_status.items[i].orig_pattern_1) == 0 ||
            strcmp(orig_path, s_status.items[i].orig_pattern_2) == 0) {
            matched_idx = i;
            break;
        }
    }

    /* Any other path: strictly NOT redirected */
    if (matched_idx < 0) {
        return false;
    }

    /* Re-entrancy guard ONLY for the thread currently executing ksceIoGetstat */
    if (ksceKernelGetThreadId() == s_probe_thid) {
        return false;
    }

    bool redirected = false;
    if (s_mutex >= 0) {
        ksceKernelLockMutex(s_mutex, 1, NULL);
    }

    /*
     * At *KERNEL boot time, uma0:/ux0: may not be mounted when module_start runs.
     * Lazily probe both partitions on demand if not yet ready.
     */
    if (!s_status.items[matched_idx].available) {
        refresh_storage_locked();
    }

    /* Priority 1: uma0:data/safeconnect (SD2Vita / USB) */
    if (s_status.items[matched_idx].uma0_available) {
        snprintf(output_path, max_len, "%s/%s",
                 SD2VITA_SCNT_DIR, s_status.items[matched_idx].card_filename);
        s_status.items[matched_idx].redirect_count++;
        s_status.total_redirects++;
        redirected = true;
    } else if (s_status.items[matched_idx].ux0_available) {
        /* Priority 2: ux0:data/safeconnect (Memory Card / ux0:) */
        snprintf(output_path, max_len, "%s/%s",
                 MEMCARD_SCNT_DIR, s_status.items[matched_idx].card_filename);
        s_status.items[matched_idx].redirect_count++;
        s_status.total_redirects++;
        redirected = true;
    } else if (s_status.items[matched_idx].ur0_available) {
        /* Priority 3: ur0:data/safeconnect (Internal Storage) */
        snprintf(output_path, max_len, "%s/%s",
                 INTERNAL_SCNT_DIR, s_status.items[matched_idx].card_filename);
        s_status.items[matched_idx].redirect_count++;
        s_status.total_redirects++;
        redirected = true;
    } else {
        /* Target file missing on uma0:, ux0:, and ur0:; safe fallback to original vs0: */
        s_status.fallback_count++;
    }

    if (s_mutex >= 0) {
        ksceKernelUnlockMutex(s_mutex, 1);
    }

    return redirected;
}

void redirect_get_status(RedirectStatus *status) {
    if (!status) {
        return;
    }
    if (s_mutex >= 0) {
        ksceKernelLockMutex(s_mutex, 1, NULL);
    }
    memcpy(status, &s_status, sizeof(RedirectStatus));
    if (s_mutex >= 0) {
        ksceKernelUnlockMutex(s_mutex, 1);
    }
}
