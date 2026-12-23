#ifndef FS_EXTRACTOR_H
#define FS_EXTRACTOR_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define FS_TARGET_FILE_COUNT 13

typedef enum {
    FS_FORMAT_UNKNOWN = 0,
    FS_FORMAT_FAT16,
    FS_FORMAT_FAT32,
    FS_FORMAT_EXFAT
} FsImageFormat;

typedef void (*FsExtractFileCallback)(uint32_t index, uint32_t total,
                                      const char *filename, uint64_t bytes_written,
                                      void *userdata);

/**
 * @brief Parses a decrypted vs0 partition image (FAT16/FAT32/exFAT) and writes
 * strictly ONLY the exact 13 target Safe-Connect files into output_dir:
 *   1. sys/external/libssl.suprx               -> <output_dir>/libssl.suprx
 *   2. sys/external/libhttp.suprx              -> <output_dir>/libhttp.suprx
 *   3. data/external/cert/CA_LIST.cer          -> <output_dir>/CA_LIST.cer
 *   4. sys/external/np_auth.suprx              -> <output_dir>/np_auth.suprx
 *   5. sys/external/np_common.suprx            -> <output_dir>/np_common.suprx
 *   6. sys/external/np_basic.suprx             -> <output_dir>/np_basic.suprx
 *   7. sys/external/np_commerce2.suprx         -> <output_dir>/np_commerce2.suprx
 *   8. sys/external/np_webapi.suprx            -> <output_dir>/np_webapi.suprx
 *   9. sys/external/np_trophy.suprx            -> <output_dir>/np_trophy.suprx
 *  10. sys/external/np_matching2.suprx         -> <output_dir>/np_matching2.suprx
 *  11. sys/external/np_signaling.suprx         -> <output_dir>/np_signaling.suprx
 *  12. sys/external/np_tus.suprx               -> <output_dir>/np_tus.suprx
 *  13. data/external/webcore/ScePsp2Compat.suprx -> <output_dir>/ScePsp2Compat.suprx
 *
 * All other files inside the partition image are strictly ignored.
 *
 * @param image_path   Path to decrypted vs0.img file.
 * @param output_dir   Destination directory (must already exist).
 * @param cb           Optional progress callback per extracted target file.
 * @param userdata     User context pointer forwarded to cb.
 * @param out_error    Optional error message buffer.
 * @param out_err_max  Size of out_error buffer.
 * @return 0 if all 13 target files were extracted with size > 0, < 0 on failure.
 */
int fs_extractor_extract_vs0_targets(const char *image_path,
                                     const char *output_dir,
                                     FsExtractFileCallback cb,
                                     void *userdata,
                                     char *out_error,
                                     size_t out_err_max);

#endif /* FS_EXTRACTOR_H */
