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

#define PROBE_COOLDOWN_US 2000000U

static SceUID s_mutex = -1;
static volatile SceUID s_probe_thid = -1;
static bool s_has_probed = false;
static SceUInt32 s_last_probe_us = 0;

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
            .orig_pattern_1 = "vs0:sys/external/np_manager.suprx",
            .orig_pattern_2 = "vs0:/sys/external/np_manager.suprx",
            .card_filename  = "np_manager.suprx",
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

static char s_probe_path[MAX_PATH_LEN];
static SceIoStat s_probe_stat;

static bool file_exists_kernel(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }

    memset(&s_probe_stat, 0, sizeof(s_probe_stat));
    int res = ksceIoGetstat(path, &s_probe_stat);
    return (res >= 0 && s_probe_stat.st_size > 0);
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

    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        snprintf(s_probe_path, sizeof(s_probe_path), "%s/%s", SD2VITA_SCNT_DIR, s_status.items[i].card_filename);
        bool on_uma0 = file_exists_kernel(s_probe_path);

        snprintf(s_probe_path, sizeof(s_probe_path), "%s/%s", MEMCARD_SCNT_DIR, s_status.items[i].card_filename);
        bool on_ux0 = file_exists_kernel(s_probe_path);

        snprintf(s_probe_path, sizeof(s_probe_path), "%s/%s", INTERNAL_SCNT_DIR, s_status.items[i].card_filename);
        bool on_ur0 = file_exists_kernel(s_probe_path);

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

    s_last_probe_us = ksceKernelGetSystemTimeLow();
    s_has_probed = true;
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
    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        s_status.items[i].failed = false;
    }
    redirect_refresh_storage();
    return 0;
}

void redirect_term(void) {
    if (s_mutex >= 0) {
        ksceKernelDeleteMutex(s_mutex);
        s_mutex = -1;
    }
    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        s_status.items[i].failed = false;
    }
    s_probe_thid = -1;
    s_has_probed = false;
    s_last_probe_us = 0;
}

static int find_target_index(const char *orig_path) {
    if (!orig_path) {
        return -1;
    }
    for (int i = 0; i < TARGET_FILE_COUNT; i++) {
        if (strcmp(orig_path, s_status.items[i].orig_pattern_1) == 0 ||
            strcmp(orig_path, s_status.items[i].orig_pattern_2) == 0) {
            return i;
        }
    }
    return -1;
}

int redirect_find_index(const char *orig_path) {
    return find_target_index(orig_path);
}

void redirect_mark_failed(const char *orig_path) {
    if (!orig_path) {
        return;
    }
    int matched_idx = find_target_index(orig_path);
    if (matched_idx < 0) {
        return;
    }
    if (s_mutex >= 0) {
        ksceKernelLockMutex(s_mutex, 1, NULL);
    }
    /* Do NOT permanently set .failed = true on a single transient error;
       just count the fallback so PlayStation Store can retry after boot settles. */
    s_status.fallback_count++;
    if (s_mutex >= 0) {
        ksceKernelUnlockMutex(s_mutex, 1);
    }
}

bool redirect_resolve_path(const char *orig_path, char *output_path, size_t max_len) {
    if (!orig_path || !output_path || max_len == 0) {
        return false;
    }

    /*
     * STRICT FILTER (lock-free fast path):
     * Check ONLY against the 6 specified target files:
     *  1. vs0:sys/external/libssl.suprx
     *  2. vs0:sys/external/libhttp.suprx
     *  3. vs0:data/external/cert/CA_LIST.cer
     *  4. vs0:sys/external/np_manager.suprx
     *  5. vs0:sys/external/np_commerce2.suprx
     *  6. vs0:data/external/webcore/ScePsp2Compat.suprx
     *
     * DO NOT REDIRECT ANY OTHER SYSTEM FILES.
     */
    int matched_idx = find_target_index(orig_path);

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

    /* If a previous redirected load failed (e.g. 0x800F0516 / C1-6703-6), use stock vs0: */
    /*
    if (s_status.items[matched_idx].failed) {
        s_status.fallback_count++;
        if (s_mutex >= 0) {
            ksceKernelUnlockMutex(s_mutex, 1);
        }
        return false;
    }
    /*
    
    /*
     * At *KERNEL boot time, uma0:/ux0: may not be mounted when module_start runs.
     * Lazily probe both partitions on demand if not yet ready.
     */
    if (!s_status.items[matched_idx].available) {
        SceUInt32 now = ksceKernelGetSystemTimeLow();
        if (!s_has_probed || (SceUInt32)(now - s_last_probe_us) >= PROBE_COOLDOWN_US) {
            refresh_storage_locked();
        }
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
