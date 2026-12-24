#ifndef PUP_EXTRACTOR_H
#define PUP_EXTRACTOR_H

#include <psp2/types.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "hw_crypto.h"

#define PUP_MAGIC_STRING "SCEUF"
#define PUP_MAX_ENTRIES  128
#define SCE_MAGIC_VALUE  0x00454353U /* "SCE\0" */
#define TARGET_FILE_COUNT 13

/*
 * Exact 0x80-byte PS Vita PUP Header ("SCEUF\0\0\1") and 32-byte PupEntry table.
 */
#pragma pack(push, 1)
typedef struct {
    char magic[8];            /* "SCEUF\0\0\x01" */
    uint64_t package_version; /* Format version (2) */
    uint64_t image_version;   /* Firmware version */
    uint64_t file_count;      /* Number of entries */
    uint64_t header_length;   /* Header + entry table + hashes length */
    uint64_t package_length;  /* Package payload length */
    uint8_t reserved[80];
} PupHeader;

typedef struct {
    uint64_t file_id;
    uint64_t file_offset;
    uint64_t file_length;
    uint64_t flags;
} PupEntry;

typedef struct {
    uint32_t magic;           /* 0x00454353 ("SCE\0") */
    uint32_t version;
    uint8_t platform;
    uint8_t key_revision;
    uint16_t sce_type;        /* 3 = SPKG */
    uint32_t metadata_offset;
    uint64_t header_length;   /* 0x400 for SPKG */
    uint64_t data_length;
} PupSceHeader;

typedef struct {
    uint32_t field_0;
    uint32_t pkg_type;        /* 0xA = vs0 */
    uint32_t flags;
    uint32_t field_C;
    uint64_t update_version;
    uint64_t final_size;
    uint64_t decrypted_size;
    uint64_t field_28;
    uint32_t field_30;
    uint32_t field_34;
    uint32_t field_38;
    uint32_t field_3C;
    uint64_t field_40;
    uint64_t field_48;
    uint64_t offset;          /* Offset within target partition image (vs0.img) */
    uint64_t size;
    uint64_t part_idx;
    uint64_t total_parts;
    uint64_t field_70;
    uint64_t field_78;
} PupSpkgHeader;
#pragma pack(pop)

typedef enum {
    PUP_EXTRACT_IDLE = 0,
    PUP_EXTRACT_READING_HEADER,
    PUP_EXTRACT_HARDWARE_DECRYPT,
    PUP_EXTRACT_FILESYSTEM_EXTRACT,
    PUP_EXTRACT_COMPLETED,
    PUP_EXTRACT_ERROR
} PupExtractStatus;

typedef struct {
    PupExtractStatus status;
    uint32_t current_target_index;
    uint32_t total_targets;
    char current_target_name[64];
    uint64_t bytes_processed;
    double progress_percent;
    int error_code;
    char error_message[128];
} PupExtractProgress;

typedef void (*PupExtractCallback)(const PupExtractProgress *progress, void *userdata);

/**
 * @brief Decrypts vs0 SPKG segments strictly in PS Vita hardware via SceSblSsUpdateMgr,
 * reassembles vs0.img, extracts ONLY the 13 target Safe-Connect files into output_dir,
 * and deletes temporary vs0.img while keeping PSVUPDAT.PUP.
 * ZERO software AES keys are used.
 */
int pup_extract_target_modules(const char *pup_path, const char *output_dir,
                               PupExtractCallback callback, void *userdata);

#endif /* PUP_EXTRACTOR_H */
