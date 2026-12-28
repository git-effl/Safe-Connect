/*
 * Clean-room PS Vita PUP + SPKG hardware extractor.
 *
 * Pipeline:
 *  1. Parse exact 0x80-byte SCEUF PupHeader and 32-byte PupEntry table.
 *  2. Identify vs0 SPKG entries (sce_type == 3, SpkgHeader.pkg_type == 0xA).
 *  3. Decrypt each vs0 SPKG chunk strictly in F00D hardware via hw_crypto_decrypt_spkg
 *     (SceSblSsUpdateMgr + temporary scoped safeconnect_ushelper.skprx; zero software keys).
 *  4. Inflate if zlib-compressed and assemble <output_dir>/vs0.img at SpkgHeader.offset.
 *  5. Immediately unload temporary kernel helper, extract ONLY the 13 target files
 *     from vs0.img via fs_extractor, delete temporary vs0.img, and keep PSVUPDAT.PUP.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "pup_extractor.h"
#include "hw_crypto.h"
#include "fs_extractor.h"
#include "storage.h"
#include <psp2/io/fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==================== Clean-Room RFC 1950/1951 Inflate ==================== */

typedef struct {
    const uint8_t *src;
    size_t src_len;
    size_t src_pos;
    uint32_t bit_buf;
    int bit_cnt;
} BitReader;

static uint32_t br_bits(BitReader *br, int n, bool *ok) {
    while (br->bit_cnt < n) {
        if (br->src_pos >= br->src_len) {
            *ok = false;
            return 0;
        }
        br->bit_buf |= ((uint32_t)br->src[br->src_pos++]) << br->bit_cnt;
        br->bit_cnt += 8;
    }
    uint32_t val = br->bit_buf & ((1U << n) - 1U);
    br->bit_buf >>= n;
    br->bit_cnt -= n;
    return val;
}

static void br_align_byte(BitReader *br) {
    int skip = br->bit_cnt & 7;
    br->bit_buf >>= skip;
    br->bit_cnt -= skip;
}

#define MAX_BITS 15
#define MAX_LCODES 288
#define MAX_DCODES 32

typedef struct {
    int16_t count[MAX_BITS + 1];
    int16_t symbol[MAX_LCODES];
} HuffTable;

static int huff_build(HuffTable *h, const uint8_t *lengths, int num_syms) {
    int16_t offs[MAX_BITS + 1];
    for (int i = 0; i <= MAX_BITS; i++) h->count[i] = 0;
    for (int i = 0; i < num_syms; i++) {
        if (lengths[i] > MAX_BITS) return -1;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == num_syms) return 0;

    int left = 1;
    for (int len = 1; len <= MAX_BITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }

    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; len++) {
        offs[len + 1] = (int16_t)(offs[len] + h->count[len]);
    }
    for (int sym = 0; sym < num_syms; sym++) {
        if (lengths[sym] != 0) {
            h->symbol[offs[lengths[sym]]++] = (int16_t)sym;
        }
    }
    return 0;
}

static int huff_decode(BitReader *br, const HuffTable *h, bool *ok) {
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= MAX_BITS; len++) {
        code |= (int)br_bits(br, 1, ok);
        if (!*ok) return -1;
        int count = h->count[len];
        if (code - count < first) {
            return h->symbol[index + (code - first)];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    *ok = false;
    return -1;
}

static int zlib_inflate_buffer(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t dst_cap, size_t *out_len) {
    if (!src || src_len < 6 || !dst || !out_len) return -1;
    uint8_t cmf = src[0];
    uint8_t flg = src[1];
    if ((cmf & 0x0F) != 8 || (cmf >> 4) > 7) return -2;
    if ((((uint32_t)cmf << 8) | flg) % 31U != 0U) return -3;
    if (flg & 0x20U) return -4; /* Preset FDICT unsupported */

    BitReader br;
    br.src = src + 2;
    br.src_len = src_len - 2;
    br.src_pos = 0;
    br.bit_buf = 0;
    br.bit_cnt = 0;

    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    static const uint8_t clen_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };

    size_t out_pos = 0;
    bool ok = true;
    int bfinal = 0;

    do {
        bfinal = (int)br_bits(&br, 1, &ok);
        int btype = (int)br_bits(&br, 2, &ok);
        if (!ok) return -5;

        if (btype == 0) {
            br_align_byte(&br);
            if (br.src_pos + 4 > br.src_len) return -6;
            uint16_t len = (uint16_t)br.src[br.src_pos] | ((uint16_t)br.src[br.src_pos + 1] << 8);
            uint16_t nlen = (uint16_t)br.src[br.src_pos + 2] | ((uint16_t)br.src[br.src_pos + 3] << 8);
            br.src_pos += 4;
            if ((uint32_t)(len ^ nlen) != 0xFFFFU) return -7;
            if (br.src_pos + len > br.src_len || out_pos + len > dst_cap) return -8;
            memcpy(dst + out_pos, br.src + br.src_pos, len);
            br.src_pos += len;
            out_pos += len;
        } else if (btype == 1 || btype == 2) {
            HuffTable lit_tab, dist_tab;
            if (btype == 1) {
                uint8_t lit_lens[288], dist_lens[32];
                for (int i = 0; i <= 143; i++) lit_lens[i] = 8;
                for (int i = 144; i <= 255; i++) lit_lens[i] = 9;
                for (int i = 256; i <= 279; i++) lit_lens[i] = 7;
                for (int i = 280; i <= 287; i++) lit_lens[i] = 8;
                for (int i = 0; i < 32; i++) dist_lens[i] = 5;
                if (huff_build(&lit_tab, lit_lens, 288) < 0 ||
                    huff_build(&dist_tab, dist_lens, 32) < 0) return -9;
            } else {
                int hlit = (int)br_bits(&br, 5, &ok) + 257;
                int hdist = (int)br_bits(&br, 5, &ok) + 1;
                int hclen = (int)br_bits(&br, 4, &ok) + 4;
                if (!ok || hlit > MAX_LCODES || hdist > MAX_DCODES) return -10;

                uint8_t clen_lens[19];
                memset(clen_lens, 0, sizeof(clen_lens));
                for (int i = 0; i < hclen; i++) {
                    clen_lens[clen_order[i]] = (uint8_t)br_bits(&br, 3, &ok);
                }
                if (!ok) return -11;

                HuffTable clen_tab;
                if (huff_build(&clen_tab, clen_lens, 19) < 0) return -12;

                uint8_t all_lens[MAX_LCODES + MAX_DCODES];
                int idx = 0;
                int total = hlit + hdist;
                while (idx < total) {
                    int sym = huff_decode(&br, &clen_tab, &ok);
                    if (!ok) return -13;
                    if (sym < 16) {
                        all_lens[idx++] = (uint8_t)sym;
                    } else {
                        uint8_t rep_val = 0;
                        int rep_cnt = 0;
                        if (sym == 16) {
                            if (idx == 0) return -14;
                            rep_val = all_lens[idx - 1];
                            rep_cnt = 3 + (int)br_bits(&br, 2, &ok);
                        } else if (sym == 17) {
                            rep_cnt = 3 + (int)br_bits(&br, 3, &ok);
                        } else {
                            rep_cnt = 11 + (int)br_bits(&br, 7, &ok);
                        }
                        if (!ok || idx + rep_cnt > total) return -15;
                        for (int r = 0; r < rep_cnt; r++) all_lens[idx++] = rep_val;
                    }
                }
                if (huff_build(&lit_tab, all_lens, hlit) < 0 ||
                    huff_build(&dist_tab, all_lens + hlit, hdist) < 0) return -16;
            }

            for (;;) {
                int sym = huff_decode(&br, &lit_tab, &ok);
                if (!ok) return -17;
                if (sym < 256) {
                    if (out_pos >= dst_cap) return -18;
                    dst[out_pos++] = (uint8_t)sym;
                } else if (sym == 256) {
                    break;
                } else {
                    int lidx = sym - 257;
                    if (lidx >= 29) return -19;
                    size_t match_len = (size_t)len_base[lidx] + (size_t)br_bits(&br, len_extra[lidx], &ok);
                    int dsym = huff_decode(&br, &dist_tab, &ok);
                    if (!ok || dsym >= 30) return -20;
                    size_t dist = (size_t)dist_base[dsym] + (size_t)br_bits(&br, dist_extra[dsym], &ok);
                    if (!ok || dist == 0 || dist > out_pos || out_pos + match_len > dst_cap) return -21;
                    for (size_t k = 0; k < match_len; k++) {
                        dst[out_pos] = dst[out_pos - dist];
                        out_pos++;
                    }
                }
            }
        } else {
            return -22;
        }
    } while (!bfinal);

    *out_len = out_pos;
    return 0;
}

/* ==================== PUP + SPKG + vs0 Assembly ==================== */

static int read_exact(SceUID fd, SceOff offset, void *buf, size_t len) {
    if (sceIoLseek(fd, offset, SCE_SEEK_SET) < 0) {
        return -1;
    }
    size_t got = 0;
    uint8_t *dst = (uint8_t *)buf;
    while (got < len) {
        int r = sceIoRead(fd, dst + got, (SceSize)(len - got));
        if (r <= 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_exact_at(SceUID fd, SceOff offset, const void *buf, size_t len) {
    if (sceIoLseek(fd, offset, SCE_SEEK_SET) < 0) {
        return -1;
    }
    size_t sent = 0;
    const uint8_t *src = (const uint8_t *)buf;
    while (sent < len) {
        int w = sceIoWrite(fd, src + sent, (SceSize)(len - sent));
        if (w <= 0) {
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

typedef struct {
    PupExtractCallback cb;
    void *userdata;
    PupExtractProgress *progress;
} FsProgressBridge;

static void on_fs_extract_file(uint32_t index, uint32_t total,
                               const char *filename, uint64_t bytes_written,
                               void *userdata) {
    FsProgressBridge *bridge = (FsProgressBridge *)userdata;
    if (!bridge || !bridge->cb || !bridge->progress) return;

    bridge->progress->status = PUP_EXTRACT_FILESYSTEM_EXTRACT;
    bridge->progress->current_target_index = index;
    bridge->progress->total_targets = total;
    snprintf(bridge->progress->current_target_name,
             sizeof(bridge->progress->current_target_name),
             "%s", filename ? filename : "");
    bridge->progress->bytes_processed += bytes_written;
    bridge->progress->progress_percent = 70.0 + ((double)index / (double)total) * 30.0;
    bridge->cb(bridge->progress, bridge->userdata);
}

int pup_extract_target_modules(const char *pup_path, const char *output_dir,
                               PupExtractCallback callback, void *userdata) {
    if (!pup_path || !output_dir) {
        return -1;
    }

    PupExtractProgress progress;
    memset(&progress, 0, sizeof(progress));
    progress.status = PUP_EXTRACT_READING_HEADER;
    progress.total_targets = TARGET_FILE_COUNT;
    if (callback) callback(&progress, userdata);

    storage_make_dir_recursive(output_dir);

    char vs0_img_path[PATH_MAX_LEN];
    snprintf(vs0_img_path, sizeof(vs0_img_path), "%s/vs0.img", output_dir);
    sceIoRemove(vs0_img_path);

    SceUID pup_fd = sceIoOpen(pup_path, SCE_O_RDONLY, 0);
    if (pup_fd < 0) {
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = pup_fd;
        snprintf(progress.error_message, sizeof(progress.error_message),
                 "Cannot open update file (0x%08X)", (unsigned int)pup_fd);
        if (callback) callback(&progress, userdata);
        return pup_fd;
    }

    PupHeader pup_hdr;
    if (read_exact(pup_fd, 0, &pup_hdr, sizeof(pup_hdr)) < 0 ||
        memcmp(pup_hdr.magic, PUP_MAGIC_STRING, 5) != 0) {
        sceIoClose(pup_fd);
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = -2;
        snprintf(progress.error_message, sizeof(progress.error_message),
                 "Invalid update package header");
        if (callback) callback(&progress, userdata);
        return -2;
    }

    uint32_t file_count = (pup_hdr.file_count > PUP_MAX_ENTRIES)
        ? PUP_MAX_ENTRIES
        : (uint32_t)pup_hdr.file_count;

    PupEntry entries[PUP_MAX_ENTRIES];
    if (file_count == 0 ||
        read_exact(pup_fd, (SceOff)sizeof(PupHeader), entries, file_count * sizeof(PupEntry)) < 0) {
        sceIoClose(pup_fd);
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = -3;
        snprintf(progress.error_message, sizeof(progress.error_message),
                 "Update package entry table is invalid");
        if (callback) callback(&progress, userdata);
        return -3;
    }

    /* Count vs0 SPKG entries (sce_type == 3, pkg_type == 0xA) before decrypting */
    uint32_t vs0_indices[PUP_MAX_ENTRIES];
    PupSpkgHeader vs0_spkgs[PUP_MAX_ENTRIES];
    uint32_t vs0_count = 0;

    for (uint32_t i = 0; i < file_count; i++) {
        if (entries[i].file_id < 0x0300U || entries[i].file_id >= 0x0400U) {
            continue;
        }
        if (entries[i].file_length < 0x480U || entries[i].file_length > (32ULL * 1024ULL * 1024ULL)) {
            continue;
        }

        PupSceHeader sce_hdr;
        if (read_exact(pup_fd, (SceOff)entries[i].file_offset, &sce_hdr, sizeof(sce_hdr)) < 0) {
            continue;
        }
        if (sce_hdr.magic != SCE_MAGIC_VALUE || sce_hdr.sce_type != 3U ||
            sce_hdr.header_length < 0x80U ||
            sce_hdr.header_length > (entries[i].file_length - sizeof(PupSpkgHeader))) {
            continue;
        }

        PupSpkgHeader spkg_hdr;
        if (read_exact(pup_fd,
                       (SceOff)(entries[i].file_offset + sce_hdr.header_length),
                       &spkg_hdr, sizeof(spkg_hdr)) < 0) {
            continue;
        }

        if (spkg_hdr.pkg_type == HW_SPKG_TYPE_VS0) {
            vs0_indices[vs0_count] = i;
            vs0_spkgs[vs0_count] = spkg_hdr;
            vs0_count++;
        }
    }

    if (vs0_count == 0) {
        sceIoClose(pup_fd);
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = -4;
        snprintf(progress.error_message, sizeof(progress.error_message),
                 "No vs0 system partition chunks found in update package");
        if (callback) callback(&progress, userdata);
        return -4;
    }

    int hw_res = hw_crypto_init();
    if (hw_res < 0) {
        sceIoClose(pup_fd);
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = hw_res;
        snprintf(progress.error_message, sizeof(progress.error_message),
                 "Hardware helper start failed (0x%08X). Enable HENkaku unsafe homebrew.",
                 (unsigned int)hw_res);
        if (callback) callback(&progress, userdata);
        return hw_res;
    }

    SceUID img_fd = sceIoOpen(vs0_img_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    if (img_fd < 0) {
        hw_crypto_term();
        sceIoClose(pup_fd);
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = img_fd;
        snprintf(progress.error_message, sizeof(progress.error_message),
                 "Cannot create temporary vs0 image (0x%08X)", (unsigned int)img_fd);
        if (callback) callback(&progress, userdata);
        return img_fd;
    }

    int result = 0;

    for (uint32_t k = 0; k < vs0_count; k++) {
        const PupEntry *ent = &entries[vs0_indices[k]];
        const PupSpkgHeader *spkg = &vs0_spkgs[k];
        size_t spkg_len = (size_t)ent->file_length;

        progress.status = PUP_EXTRACT_HARDWARE_DECRYPT;
        progress.current_target_index = k + 1U;
        progress.total_targets = vs0_count;
        snprintf(progress.current_target_name, sizeof(progress.current_target_name),
                 "Decrypting system data (%u/%u)", (unsigned int)(k + 1U), (unsigned int)vs0_count);
        progress.progress_percent = ((double)k / (double)vs0_count) * 70.0;
        if (callback) callback(&progress, userdata);

        void *hw_buf = NULL;
        size_t hw_alloc_size = 0;
        int hw_err = 0;
        char hw_diag[96] = "";
        int alloc_res = hw_crypto_alloc_buffer(spkg_len, &hw_buf, &hw_alloc_size,
                                               &hw_err, hw_diag, sizeof(hw_diag));
        if (alloc_res < 0 || !hw_buf) {
            result = (alloc_res < 0) ? alloc_res : -2;
            snprintf(progress.error_message, sizeof(progress.error_message),
                     "Hardware decrypt failed (%u/%u): %.72s",
                     (unsigned int)(k + 1U), (unsigned int)vs0_count,
                     hw_diag[0] ? hw_diag : "alloc failed");
            break;
        }

        if (read_exact(pup_fd, (SceOff)ent->file_offset, hw_buf, spkg_len) < 0) {
            hw_crypto_release_buffer(hw_buf);
            result = -6;
            snprintf(progress.error_message, sizeof(progress.error_message),
                     "Failed reading update chunk (%u/%u)",
                     (unsigned int)(k + 1U), (unsigned int)vs0_count);
            break;
        }
        if (hw_alloc_size > spkg_len) {
            memset((uint8_t *)hw_buf + spkg_len, 0, hw_alloc_size - spkg_len);
        }

        const uint8_t *dec_ptr = NULL;
        size_t dec_written = 0;
        int dec_res = hw_crypto_decrypt_spkg_inplace(HW_SPKG_TYPE_VS0,
                                                     hw_buf, hw_alloc_size, spkg_len,
                                                     &dec_ptr, &dec_written,
                                                     &hw_err, hw_diag, sizeof(hw_diag));
        if (dec_res < 0 || !dec_ptr || dec_written == 0) {
            hw_crypto_release_buffer(hw_buf);
            result = (dec_res < 0) ? dec_res : -7;
            snprintf(progress.error_message, sizeof(progress.error_message),
                     "Hardware decrypt failed (%u/%u): %.72s",
                     (unsigned int)(k + 1U), (unsigned int)vs0_count,
                     hw_diag[0] ? hw_diag : "unknown");
            break;
        }

        const uint8_t *write_ptr = dec_ptr;
        size_t write_len = dec_written;
        uint8_t *decomp_buf = NULL;

        if (spkg->final_size > spkg->decrypted_size &&
            spkg->final_size <= (32ULL * 1024ULL * 1024ULL)) {
            if (dec_written < 6U || dec_ptr[0] != 0x78U) {
                hw_crypto_release_buffer(hw_buf);
                result = -10;
                snprintf(progress.error_message, sizeof(progress.error_message),
                         "SPKG (%u/%u) did not yield zlib payload (b0=%02X %02X)",
                         (unsigned int)(k + 1U), (unsigned int)vs0_count,
                         (unsigned int)dec_ptr[0],
                         (dec_written > 1U) ? (unsigned int)dec_ptr[1] : 0U);
                break;
            }
            size_t cap = (size_t)spkg->final_size;
            decomp_buf = (uint8_t *)malloc(cap);
            if (!decomp_buf) {
                hw_crypto_release_buffer(hw_buf);
                result = -8;
                snprintf(progress.error_message, sizeof(progress.error_message), "Out of memory");
                break;
            }
            size_t inf_len = 0;
            int inf_res = zlib_inflate_buffer(dec_ptr, dec_written, decomp_buf, cap, &inf_len);
            if (inf_res != 0 || inf_len == 0) {
                free(decomp_buf);
                hw_crypto_release_buffer(hw_buf);
                result = -11;
                snprintf(progress.error_message, sizeof(progress.error_message),
                         "SPKG (%u/%u) inflate failed (%d, sz=0x%X)",
                         (unsigned int)(k + 1U), (unsigned int)vs0_count,
                         inf_res, (unsigned int)dec_written);
                break;
            }
            write_ptr = decomp_buf;
            write_len = inf_len;
        } else if (spkg->final_size > 0 && write_len > (size_t)spkg->final_size) {
            write_len = (size_t)spkg->final_size;
        }

        if (write_exact_at(img_fd, (SceOff)spkg->offset, write_ptr, write_len) < 0) {
            free(decomp_buf);
            hw_crypto_release_buffer(hw_buf);
            result = -9;
            snprintf(progress.error_message, sizeof(progress.error_message),
                     "Failed writing temporary vs0 image (disk full?)");
            break;
        }

        progress.bytes_processed += (uint64_t)write_len;
        free(decomp_buf);
        hw_crypto_release_buffer(hw_buf);
    }

    sceIoClose(img_fd);
    sceIoClose(pup_fd);
    hw_crypto_term();

    if (result < 0) {
        sceIoRemove(vs0_img_path);
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = result;
        if (callback) callback(&progress, userdata);
        return result;
    }

    /* Extract strictly ONLY the 13 target Safe-Connect files from vs0.img */
    FsProgressBridge bridge;
    bridge.cb = callback;
    bridge.userdata = userdata;
    bridge.progress = &progress;

    char fs_err[128] = "";
    int fs_res = fs_extractor_extract_vs0_targets(vs0_img_path, output_dir,
                                                  on_fs_extract_file, &bridge,
                                                  fs_err, sizeof(fs_err));

    /* Always delete temporary vs0.img */
    sceIoRemove(vs0_img_path);

    if (fs_res < 0) {
        progress.status = PUP_EXTRACT_ERROR;
        progress.error_code = fs_res;
        snprintf(progress.error_message, sizeof(progress.error_message), "%s", fs_err);
        if (callback) callback(&progress, userdata);
        return fs_res;
    }

    /* Keep the downloaded PSVUPDAT.PUP on disk after extraction completes. */

    progress.status = PUP_EXTRACT_COMPLETED;
    progress.progress_percent = 100.0;
    if (callback) callback(&progress, userdata);
    return 0;
}
