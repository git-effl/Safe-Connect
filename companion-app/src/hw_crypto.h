#ifndef HW_CRYPTO_H
#define HW_CRYPTO_H

#include <psp2/types.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/*
 * PS Vita Hardware F00D / SceSblUpdateMgr SPKG Decryption Interface
 * Decryption executes strictly inside Sony's F00D security co-processor
 * (update_service_sm.self via SceSblUpdateMgr / SceSblSsUpdateMgr).
 * ZERO SOFTWARE AES KEYS ARE INCLUDED, LOADED, OR HELD IN RAM.
 */
#define HW_SPKG_TYPE_VS0 10U /* SCE_SBL_US_SPACKAGE_TYPE_VS0 */

typedef struct {
    bool hardware_engine_ready;
    bool helper_module_loaded;
    uint64_t bytes_decrypted;
    uint32_t spkgs_processed;
} HwCryptoStats;

/**
 * @brief Loads the temporary kernel helper (safeconnect_ushelper.skprx) scoped to
 * this process PID so SceSblSsUpdateMgr can decrypt SPKGs in F00D hardware.
 * @return 0 on success, negative Vita/taiHEN error code on failure.
 */
int hw_crypto_init(void);

/**
 * @brief Allocates a 4 KiB-aligned SceSblSsUpdateMgr buffer directly so callers can
 * read SPKGs straight from storage without extra heap copies.
 *
 * @param size           Raw SPKG byte size (rounded up to 4 KiB internally).
 * @param out_buf        Receives the mapped user-space buffer pointer.
 * @param out_alloc_size Optional; receives the aligned allocation size passed to SceSblSsUpdateMgr.
 * @param out_error      Optional; receives the raw negative error code (or -2 if res >= 0 with NULL buffer).
 * @param out_diag       Optional diagnostic string describing the exact failure stage and raw values.
 * @param out_diag_max   Capacity of out_diag.
 * @return 0 on success, < 0 on failure.
 */
int hw_crypto_alloc_buffer(size_t size, void **out_buf, size_t *out_alloc_size,
                           int *out_error, char *out_diag, size_t out_diag_max);

/**
 * @brief Decrypts an SPKG already loaded inside a buffer from hw_crypto_alloc_buffer.
 * The returned payload pointer references memory owned by user_buf and remains valid
 * until hw_crypto_release_buffer(user_buf) is called.
 */
int hw_crypto_decrypt_spkg_inplace(uint32_t pkg_type,
                                   void *user_buf, size_t alloc_size, size_t spkg_size,
                                   const uint8_t **out_payload, size_t *out_payload_size,
                                   int *out_error, char *out_diag, size_t out_diag_max);

/**
 * @brief Releases a buffer returned by hw_crypto_alloc_buffer.
 */
void hw_crypto_release_buffer(void *user_buf);

/**
 * @brief Decrypts a complete SPKG chunk strictly in F00D hardware via SceSblSsUpdateMgr.
 *
 * @param pkg_type    SPKG type (e.g. HW_SPKG_TYPE_VS0 == 10).
 * @param spkg_data   Pointer to raw SPKG container ("SCE\0" header + SpkgHeader + encrypted data).
 * @param spkg_size   Total byte size of the SPKG container.
 * @param out_buf     Output buffer receiving the decrypted payload bytes.
 * @param out_max     Capacity of out_buf in bytes.
 * @param out_written Actual decrypted payload size written to out_buf.
 * @param out_error   Optional detailed SceSblUpdateMgr / F00D result code.
 * @return 0 on success, < 0 on failure.
 */
int hw_crypto_decrypt_spkg(uint32_t pkg_type,
                           const uint8_t *spkg_data, size_t spkg_size,
                           uint8_t *out_buf, size_t out_max,
                           size_t *out_written, int *out_error);

/**
 * @brief Query hardware crypto statistics.
 */
void hw_crypto_get_stats(HwCryptoStats *stats);

/**
 * @brief Immediately unloads safeconnect_ushelper.skprx and removes any temporary copy.
 */
void hw_crypto_term(void);

#endif /* HW_CRYPTO_H */
