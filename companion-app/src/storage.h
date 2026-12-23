#ifndef STORAGE_H
#define STORAGE_H

#include <psp2/types.h>
#include <stddef.h>
#include <stdbool.h>

#define PATH_MAX_LEN 256

#define UMA0_SCNT_DIR "uma0:/data/safeconnect"
#define UX0_SCNT_DIR  "ux0:/data/safeconnect"
#define UR0_SCNT_DIR  "ur0:/data/safeconnect"

typedef enum {
    STORAGE_UNKNOWN = 0,
    STORAGE_UX0 = 1,       /* Sony Official Memory Card or ux0: storage */
    STORAGE_UMA0 = 2,      /* SD2Vita or USB mass storage adapter */
    STORAGE_UR0 = 3        /* Internal PS Vita ur0: partition */
} StorageMedium;

typedef enum {
    PARTITION_CHOICE_UMA0 = 0, /* Install to uma0:/data/safeconnect */
    PARTITION_CHOICE_UX0  = 1, /* Install to ux0:/data/safeconnect */
    PARTITION_CHOICE_UR0  = 2  /* Install to ur0:/data/safeconnect */
} StoragePartitionChoice;

typedef struct {
    bool uma0_mounted;
    bool ux0_mounted;
    bool ur0_mounted;
} StorageAvailability;

typedef struct {
    StorageMedium medium;
    char root_path[16];           /* "ux0:", "uma0:", or "ur0:" */
    char data_dir[PATH_MAX_LEN];  /* "ux0:/data/safeconnect", "uma0:/data/safeconnect", or "ur0:/data/safeconnect" */
    uint64_t free_space_bytes;
    uint64_t total_space_bytes;
    bool is_sd2vita;
} StorageTarget;

/**
 * @brief Probes whether uma0:, ux0:, and ur0: partitions are currently mounted.
 */
void storage_probe_partitions(StorageAvailability *avail);

/**
 * @brief Configures a StorageTarget struct for the chosen partition (STORAGE_UMA0, STORAGE_UX0, or STORAGE_UR0).
 * @return 0 if the requested partition is mounted, -1 otherwise.
 */
int storage_configure_target(StorageMedium medium, StorageTarget *target);

/**
 * @brief Auto-probes connected storage media (uma0: -> ux0: -> ur0:) and selects default target.
 */
int storage_detect_target(StorageTarget *target);

/**
 * @brief Ensures directory path exists recursively (mkdir -p).
 */
int storage_make_dir_recursive(const char *dir_path);

/**
 * @brief Check if a file or directory exists.
 */
bool storage_path_exists(const char *path);

/**
 * @brief Formats human-readable byte sizes (e.g., "128.4 MB").
 */
void storage_format_size(uint64_t bytes, char *out_str, size_t out_max);

#endif /* STORAGE_H */
