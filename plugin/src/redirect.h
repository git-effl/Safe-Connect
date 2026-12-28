#ifndef REDIRECT_H
#define REDIRECT_H

#include <psp2kern/types.h>
#include <stddef.h>
#include <stdbool.h>

#define MAX_PATH_LEN 256

/* Storage medium priority paths */
#define SD2VITA_SCNT_DIR  "uma0:data/safeconnect"
#define MEMCARD_SCNT_DIR  "ux0:data/safeconnect"
#define INTERNAL_SCNT_DIR "ur0:data/safeconnect"

/*
 * The EXACT 6 target files allowed for redirection:
 *  1. vs0:sys/external/libssl.suprx
 *  2. vs0:sys/external/libhttp.suprx
 *  3. vs0:data/external/cert/CA_LIST.cer
 *  4. vs0:sys/external/np_manager.suprx
 *  5. vs0:sys/external/np_commerce2.suprx
 *  6. vs0:data/external/webcore/ScePsp2Compat.suprx
 * NO OTHER FILES SHALL BE REDIRECTED.
 */

#define TARGET_FILE_COUNT 6

typedef struct {
    const char *orig_pattern_1; /* e.g. "vs0:sys/external/libssl.suprx" */
    const char *orig_pattern_2; /* with leading slash e.g. "vs0:/sys/external/libssl.suprx" */
    const char *card_filename;  /* e.g. "libssl.suprx" */
    bool uma0_available;
    bool ux0_available;
    bool ur0_available;
    bool available;             /* true if present on uma0:, ux0:, OR ur0: */
    bool failed;                /* true if redirected load failed; fall back to vs0: */
    uint32_t redirect_count;
} RedirectItem;

typedef enum {
    REDIRECT_TARGET_NONE = 0,
    REDIRECT_TARGET_SD2VITA,   /* uma0:data/safeconnect */
    REDIRECT_TARGET_MEMCARD,   /* ux0:data/safeconnect */
    REDIRECT_TARGET_INTERNAL,  /* ur0:data/safeconnect */
    REDIRECT_TARGET_BOTH       /* Present on multiple partitions */
} RedirectTarget;

typedef struct {
    RedirectTarget active_target;
    char base_dir[64];
    RedirectItem items[TARGET_FILE_COUNT];
    uint32_t total_redirects;
    uint32_t fallback_count;
} RedirectStatus;

/**
 * @brief Initialize redirect table, mutex, and probe uma0:, ux0:, and ur0: data/safeconnect.
 */
int redirect_init(void);

/**
 * @brief Release kernel mutex allocated by redirect_init.
 */
void redirect_term(void);

/**
 * @brief Checks if given path targets one of the EXACT 6 allowed files.
 * Thread-safe via kernel mutex and per-thread re-entrancy guard.
 * Checks uma0:data/safeconnect, then ux0:data/safeconnect, then ur0:data/safeconnect,
 * and falls back safely to vs0: if none hold the file or if redirected load failed.
 */
bool redirect_resolve_path(const char *orig_path, char *output_path, size_t max_len);

/**
 * @brief Return target index (0..TARGET_FILE_COUNT-1) if orig_path matches one of the 6 targets, else -1.
 */
int redirect_find_index(const char *orig_path);

/**
 * @brief Mark a matched target as failed for the current boot so future opens use stock vs0:.
 */
void redirect_mark_failed(const char *orig_path);

/**
 * @brief Get live redirection status and statistics.
 */
void redirect_get_status(RedirectStatus *status);

/**
 * @brief Re-probe uma0:, ux0:, and ur0: storage partitions (mutex & re-entrancy safe).
 */
void redirect_refresh_storage(void);

#endif /* REDIRECT_H */
