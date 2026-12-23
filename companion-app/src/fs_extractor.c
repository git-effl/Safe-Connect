/*
 * Clean-room FAT16 / FAT32 / exFAT partition reader for decrypted PS Vita vs0.img.
 * Extracts strictly ONLY the 13 target Safe-Connect files directly from disk image without
 * loading the entire 117 MB partition into RAM.
 *
 * Supports:
 *   - FAT12 / FAT16 / FAT32 with 8.3 names and VFAT LFN entries
 *   - exFAT with File / StreamExtension / FileName directory entries & NoFatChain
 *
 * Compiles natively for PS Vita (sceIo*) and host tests (-DFSEXT_HOST_TEST).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "fs_extractor.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef FSEXT_HOST_TEST
typedef FILE *FsHandle;
#define FS_HANDLE_INVALID NULL
static FsHandle fs_open_ro(const char *path) { return fopen(path, "rb"); }
static FsHandle fs_open_wo(const char *path) { return fopen(path, "wb"); }
static void fs_close(FsHandle h) { if (h) fclose(h); }
static void fs_remove(const char *path) { remove(path); }
static int fs_read_at(FsHandle h, uint64_t off, void *buf, size_t len) {
    if (fseek(h, (long)off, SEEK_SET) != 0) return -1;
    size_t r = fread(buf, 1, len, h);
    return (r == len) ? (int)r : -1;
}
static int fs_write_seq(FsHandle h, const void *buf, size_t len) {
    size_t w = fwrite(buf, 1, len, h);
    return (w == len) ? (int)w : -1;
}
#else
#include <psp2/io/fcntl.h>
typedef SceUID FsHandle;
#define FS_HANDLE_INVALID (-1)
static FsHandle fs_open_ro(const char *path) { return sceIoOpen(path, SCE_O_RDONLY, 0); }
static FsHandle fs_open_wo(const char *path) { return sceIoOpen(path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777); }
static void fs_close(FsHandle h) { if (h >= 0) sceIoClose(h); }
static void fs_remove(const char *path) { sceIoRemove(path); }
static int fs_read_at(FsHandle h, uint64_t off, void *buf, size_t len) {
    if (sceIoLseek(h, (SceOff)off, SCE_SEEK_SET) < 0) return -1;
    size_t total = 0;
    uint8_t *dst = (uint8_t *)buf;
    while (total < len) {
        int r = sceIoRead(h, dst + total, (SceSize)(len - total));
        if (r <= 0) return -1;
        total += (size_t)r;
    }
    return (int)total;
}
static int fs_write_seq(FsHandle h, const void *buf, size_t len) {
    size_t total = 0;
    const uint8_t *src = (const uint8_t *)buf;
    while (total < len) {
        int w = sceIoWrite(h, src + total, (SceSize)(len - total));
        if (w <= 0) return -1;
        total += (size_t)w;
    }
    return (int)total;
}
#endif

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t le64(const uint8_t *p) {
    uint64_t lo = (uint64_t)le32(p);
    uint64_t hi = (uint64_t)le32(p + 4);
    return lo | (hi << 32);
}

static int ascii_tolower_c(int c) {
    if (c >= 'A' && c <= 'Z') return c + ('a' - 'A');
    return c;
}

static bool ascii_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (ascii_tolower_c((unsigned char)*a) != ascii_tolower_c((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

typedef struct {
    const char *rel_parts[4];
    int part_count;
    const char *dest_filename;
} TargetSpec;

static const TargetSpec k_targets[FS_TARGET_FILE_COUNT] = {
    { { "sys", "external", "libssl.suprx", NULL },                3, "libssl.suprx" },
    { { "sys", "external", "libhttp.suprx", NULL },               3, "libhttp.suprx" },
    { { "data", "external", "cert", "CA_LIST.cer" },              4, "CA_LIST.cer" },
    { { "sys", "external", "np_auth.suprx", NULL },               3, "np_auth.suprx" },
    { { "sys", "external", "np_common.suprx", NULL },             3, "np_common.suprx" },
    { { "sys", "external", "np_basic.suprx", NULL },              3, "np_basic.suprx" },
    { { "sys", "external", "np_commerce2.suprx", NULL },          3, "np_commerce2.suprx" },
    { { "sys", "external", "np_webapi.suprx", NULL },             3, "np_webapi.suprx" },
    { { "sys", "external", "np_trophy.suprx", NULL },             3, "np_trophy.suprx" },
    { { "sys", "external", "np_matching2.suprx", NULL },          3, "np_matching2.suprx" },
    { { "sys", "external", "np_signaling.suprx", NULL },          3, "np_signaling.suprx" },
    { { "sys", "external", "np_tus.suprx", NULL },                3, "np_tus.suprx" },
    { { "data", "external", "webcore", "ScePsp2Compat.suprx" },   4, "ScePsp2Compat.suprx" }
};

typedef struct {
    FsHandle img;
    FsImageFormat format;
    uint32_t bytes_per_sector;
    uint32_t sectors_per_cluster;
    uint32_t cluster_size;
    uint64_t fat_offset;
    uint64_t root_dir_offset;   /* FAT12/16 fixed root dir offset */
    uint32_t root_entry_count;  /* FAT12/16 root entries */
    uint64_t data_offset;       /* Start of cluster 2 */
    uint32_t root_cluster;      /* FAT32 / exFAT root cluster */
    uint32_t total_clusters;
} FsContext;

typedef struct {
    bool found;
    bool is_dir;
    bool no_fat_chain;          /* exFAT contiguous optimization */
    uint32_t first_cluster;
    uint64_t file_size;
} FsNode;

static bool is_eoc_cluster(const FsContext *ctx, uint32_t c) {
    if (c < 2) return true;
    if (ctx->format == FS_FORMAT_FAT16) {
        return (c >= 0xFFF8U);
    } else if (ctx->format == FS_FORMAT_FAT32) {
        return ((c & 0x0FFFFFFFU) >= 0x0FFFFFF8U);
    } else if (ctx->format == FS_FORMAT_EXFAT) {
        return (c >= 0xFFFFFFF8U);
    }
    return true;
}

static uint64_t cluster_to_offset(const FsContext *ctx, uint32_t cluster) {
    return ctx->data_offset + (uint64_t)(cluster - 2U) * (uint64_t)ctx->cluster_size;
}

static uint32_t fat_next_cluster(const FsContext *ctx, uint32_t cluster, bool no_fat_chain) {
    if (no_fat_chain) {
        if (cluster + 1U >= ctx->total_clusters + 2U) {
            return 0xFFFFFFFFU;
        }
        return cluster + 1U;
    }

    uint8_t buf[4];
    if (ctx->format == FS_FORMAT_FAT16) {
        uint64_t off = ctx->fat_offset + (uint64_t)cluster * 2U;
        if (fs_read_at(ctx->img, off, buf, 2) < 0) return 0xFFFFFFFFU;
        return (uint32_t)le16(buf);
    } else if (ctx->format == FS_FORMAT_FAT32) {
        uint64_t off = ctx->fat_offset + (uint64_t)cluster * 4U;
        if (fs_read_at(ctx->img, off, buf, 4) < 0) return 0xFFFFFFFFU;
        return le32(buf) & 0x0FFFFFFFU;
    } else if (ctx->format == FS_FORMAT_EXFAT) {
        uint64_t off = ctx->fat_offset + (uint64_t)cluster * 4U;
        if (fs_read_at(ctx->img, off, buf, 4) < 0) return 0xFFFFFFFFU;
        return le32(buf);
    }
    return 0xFFFFFFFFU;
}

/* ==================== FAT16 / FAT32 Helpers ==================== */

static uint8_t fat_short_checksum(const uint8_t name11[11]) {
    uint8_t sum = 0;
    for (int i = 0; i < 11; i++) {
        sum = (uint8_t)(((sum & 1U) ? 0x80U : 0U) + (sum >> 1) + name11[i]);
    }
    return sum;
}

static void fat_decode_short_name(const uint8_t raw[11], char *out, size_t max_len) {
    if (max_len == 0) return;
    size_t pos = 0;

    int base_end = 8;
    while (base_end > 0 && raw[base_end - 1] == ' ') base_end--;
    for (int i = 0; i < base_end && pos + 1 < max_len; i++) {
        uint8_t ch = raw[i];
        if (i == 0 && ch == 0x05) ch = 0xE5;
        out[pos++] = (char)ch;
    }

    int ext_end = 3;
    while (ext_end > 0 && raw[8 + ext_end - 1] == ' ') ext_end--;
    if (ext_end > 0 && pos + 1 < max_len) {
        out[pos++] = '.';
        for (int i = 0; i < ext_end && pos + 1 < max_len; i++) {
            out[pos++] = (char)raw[8 + i];
        }
    }
    out[pos] = '\0';
}

static void fat_extract_lfn_chunk(const uint8_t entry[32], char *slot13) {
    static const uint8_t offsets[13] = {
        1, 3, 5, 7, 9,
        14, 16, 18, 20, 22, 24,
        28, 30
    };
    for (int i = 0; i < 13; i++) {
        uint16_t ch = le16(entry + offsets[i]);
        if (ch == 0x0000 || ch == 0xFFFF) {
            slot13[i] = '\0';
        } else {
            slot13[i] = (ch < 0x80) ? (char)ch : '?';
        }
    }
    slot13[13] = '\0';
}

static bool fat_scan_dir_sector_stream(const FsContext *ctx,
                                       const FsNode *dir_node,
                                       const char *target_name,
                                       FsNode *out_node) {
    uint8_t *cluster_buf = (uint8_t *)malloc(ctx->cluster_size);
    if (!cluster_buf) return false;

    char lfn_buf[260];
    lfn_buf[0] = '\0';
    uint8_t lfn_checksum = 0;
    bool lfn_active = false;
    bool found = false;

    bool is_fixed_root = (dir_node == NULL && ctx->format == FS_FORMAT_FAT16);
    if (is_fixed_root) {
        uint32_t root_bytes = ctx->root_entry_count * 32U;
        uint8_t *root_buf = (uint8_t *)malloc(root_bytes);
        if (!root_buf) {
            free(cluster_buf);
            return false;
        }
        if (fs_read_at(ctx->img, ctx->root_dir_offset, root_buf, root_bytes) == (int)root_bytes) {
            for (uint32_t off = 0; off + 32 <= root_bytes; off += 32) {
                const uint8_t *e = root_buf + off;
                if (e[0] == 0x00) break;
                if (e[0] == 0xE5) {
                    lfn_active = false;
                    continue;
                }
                uint8_t attr = e[11];
                if (attr == 0x0F) {
                    uint8_t seq = e[0];
                    if (seq & 0x40U) {
                        memset(lfn_buf, 0, sizeof(lfn_buf));
                        lfn_checksum = e[13];
                        lfn_active = true;
                    }
                    uint8_t ord = (uint8_t)(seq & 0x1FU);
                    if (lfn_active && ord >= 1 && ord <= 20 && e[13] == lfn_checksum) {
                        char part[14];
                        fat_extract_lfn_chunk(e, part);
                        size_t base = (size_t)(ord - 1U) * 13U;
                        for (size_t k = 0; k < 13U && base + k < sizeof(lfn_buf) - 1U; k++) {
                            lfn_buf[base + k] = part[k];
                        }
                    } else {
                        lfn_active = false;
                    }
                    continue;
                }
                if (attr & 0x08U) { /* Volume ID */
                    lfn_active = false;
                    continue;
                }

                char short_name[32];
                fat_decode_short_name(e, short_name, sizeof(short_name));

                bool match = false;
                if (lfn_active && lfn_checksum == fat_short_checksum(e) && lfn_buf[0] != '\0') {
                    if (ascii_eq_ci(lfn_buf, target_name)) match = true;
                }
                if (!match && ascii_eq_ci(short_name, target_name)) {
                    match = true;
                }
                lfn_active = false;

                if (match) {
                    out_node->found = true;
                    out_node->is_dir = ((attr & 0x10U) != 0);
                    out_node->no_fat_chain = false;
                    out_node->first_cluster = ((uint32_t)le16(e + 20) << 16) | (uint32_t)le16(e + 26);
                    out_node->file_size = (uint64_t)le32(e + 28);
                    found = true;
                    break;
                }
            }
        }
        free(root_buf);
        free(cluster_buf);
        return found;
    }

    uint32_t cur = dir_node ? dir_node->first_cluster : ctx->root_cluster;
    uint32_t guard = 0;
    while (!is_eoc_cluster(ctx, cur) && guard++ < ctx->total_clusters + 4U) {
        uint64_t cl_off = cluster_to_offset(ctx, cur);
        if (fs_read_at(ctx->img, cl_off, cluster_buf, ctx->cluster_size) < 0) {
            break;
        }
        for (uint32_t off = 0; off + 32 <= ctx->cluster_size; off += 32) {
            const uint8_t *e = cluster_buf + off;
            if (e[0] == 0x00) {
                cur = 0xFFFFFFFFU;
                break;
            }
            if (e[0] == 0xE5) {
                lfn_active = false;
                continue;
            }
            uint8_t attr = e[11];
            if (attr == 0x0F) {
                uint8_t seq = e[0];
                if (seq & 0x40U) {
                    memset(lfn_buf, 0, sizeof(lfn_buf));
                    lfn_checksum = e[13];
                    lfn_active = true;
                }
                uint8_t ord = (uint8_t)(seq & 0x1FU);
                if (lfn_active && ord >= 1 && ord <= 20 && e[13] == lfn_checksum) {
                    char part[14];
                    fat_extract_lfn_chunk(e, part);
                    size_t base = (size_t)(ord - 1U) * 13U;
                    for (size_t k = 0; k < 13U && base + k < sizeof(lfn_buf) - 1U; k++) {
                        lfn_buf[base + k] = part[k];
                    }
                } else {
                    lfn_active = false;
                }
                continue;
            }
            if (attr & 0x08U) {
                lfn_active = false;
                continue;
            }

            char short_name[32];
            fat_decode_short_name(e, short_name, sizeof(short_name));

            bool match = false;
            if (lfn_active && lfn_checksum == fat_short_checksum(e) && lfn_buf[0] != '\0') {
                if (ascii_eq_ci(lfn_buf, target_name)) match = true;
            }
            if (!match && ascii_eq_ci(short_name, target_name)) {
                match = true;
            }
            lfn_active = false;

            if (match) {
                out_node->found = true;
                out_node->is_dir = ((attr & 0x10U) != 0);
                out_node->no_fat_chain = false;
                out_node->first_cluster = ((uint32_t)le16(e + 20) << 16) | (uint32_t)le16(e + 26);
                out_node->file_size = (uint64_t)le32(e + 28);
                found = true;
                break;
            }
        }
        if (found || is_eoc_cluster(ctx, cur)) break;
        cur = fat_next_cluster(ctx, cur, false);
    }

    free(cluster_buf);
    return found;
}

/* ==================== exFAT Directory Scanner ==================== */

static bool exfat_scan_dir(const FsContext *ctx,
                           const FsNode *dir_node,
                           const char *target_name,
                           FsNode *out_node) {
    uint8_t *cluster_buf = (uint8_t *)malloc(ctx->cluster_size);
    if (!cluster_buf) return false;

    uint32_t cur = dir_node ? dir_node->first_cluster : ctx->root_cluster;
    bool no_fat_chain = dir_node ? dir_node->no_fat_chain : false;
    uint32_t guard = 0;

    int state = 0; /* 0=expect 0x85, 1=expect 0xC0, 2=expect 0xC1 */
    uint8_t sec_remaining = 0;
    uint16_t file_attr = 0;
    uint8_t expected_name_len = 0;
    uint8_t stream_flags = 0;
    uint32_t first_cluster = 0;
    uint64_t data_len = 0;
    char name_buf[260];
    size_t name_pos = 0;
    bool found = false;

    while (!is_eoc_cluster(ctx, cur) && guard++ < ctx->total_clusters + 4U) {
        uint64_t cl_off = cluster_to_offset(ctx, cur);
        if (fs_read_at(ctx->img, cl_off, cluster_buf, ctx->cluster_size) < 0) {
            break;
        }

        for (uint32_t off = 0; off + 32 <= ctx->cluster_size; off += 32) {
            const uint8_t *e = cluster_buf + off;
            uint8_t etype = e[0];
            if (etype == 0x00) {
                cur = 0xFFFFFFFFU;
                break;
            }

            if (etype == 0x85) {
                sec_remaining = e[1];
                file_attr = le16(e + 4);
                state = (sec_remaining >= 2) ? 1 : 0;
                name_pos = 0;
                expected_name_len = 0;
                memset(name_buf, 0, sizeof(name_buf));
            } else if (state == 1 && etype == 0xC0) {
                sec_remaining--;
                stream_flags = e[1];
                expected_name_len = e[3];
                first_cluster = le32(e + 20);
                data_len = le64(e + 24);
                state = 2;
            } else if (state == 2 && etype == 0xC1) {
                if (sec_remaining > 0) sec_remaining--;
                for (int k = 0; k < 15; k++) {
                    uint16_t ch = le16(e + 2 + k * 2);
                    if (ch == 0 || name_pos >= expected_name_len || name_pos + 1 >= sizeof(name_buf)) {
                        break;
                    }
                    name_buf[name_pos++] = (ch < 0x80) ? (char)ch : '?';
                }
                name_buf[name_pos] = '\0';

                if (name_pos >= expected_name_len || sec_remaining == 0) {
                    state = 0;
                    if (ascii_eq_ci(name_buf, target_name)) {
                        out_node->found = true;
                        out_node->is_dir = ((file_attr & 0x10U) != 0);
                        out_node->no_fat_chain = ((stream_flags & 0x02U) != 0);
                        out_node->first_cluster = first_cluster;
                        out_node->file_size = data_len;
                        found = true;
                        break;
                    }
                }
            } else {
                if (state != 0 && sec_remaining > 0) {
                    sec_remaining--;
                    if (sec_remaining == 0) state = 0;
                } else {
                    state = 0;
                }
            }
        }

        if (found || is_eoc_cluster(ctx, cur)) break;
        cur = fat_next_cluster(ctx, cur, no_fat_chain);
    }

    free(cluster_buf);
    return found;
}

static bool fs_find_path(const FsContext *ctx, const char *const *parts, int count, FsNode *out_node) {
    FsNode current;
    memset(&current, 0, sizeof(current));
    const FsNode *cur_ptr = NULL;

    for (int i = 0; i < count; i++) {
        FsNode next;
        memset(&next, 0, sizeof(next));
        bool ok = (ctx->format == FS_FORMAT_EXFAT)
            ? exfat_scan_dir(ctx, cur_ptr, parts[i], &next)
            : fat_scan_dir_sector_stream(ctx, cur_ptr, parts[i], &next);
        if (!ok || !next.found) {
            return false;
        }
        bool expect_dir = (i < count - 1);
        if (expect_dir && !next.is_dir) {
            return false;
        }
        if (!expect_dir && next.is_dir) {
            return false;
        }
        current = next;
        cur_ptr = &current;
    }

    *out_node = current;
    return true;
}

static int fs_dump_node_to_file(const FsContext *ctx, const FsNode *node, const char *dest_path) {
    if (!node || !node->found || node->is_dir || node->file_size == 0 || node->first_cluster < 2) {
        return -1;
    }

    FsHandle out = fs_open_wo(dest_path);
    if (out == FS_HANDLE_INVALID) {
        return -2;
    }

    uint8_t *cluster_buf = (uint8_t *)malloc(ctx->cluster_size);
    if (!cluster_buf) {
        fs_close(out);
        fs_remove(dest_path);
        return -3;
    }

    uint64_t remaining = node->file_size;
    uint32_t cur = node->first_cluster;
    uint32_t guard = 0;
    int status = 0;

    while (remaining > 0 && !is_eoc_cluster(ctx, cur) && guard++ < ctx->total_clusters + 4U) {
        size_t chunk = (remaining > ctx->cluster_size) ? ctx->cluster_size : (size_t)remaining;
        uint64_t cl_off = cluster_to_offset(ctx, cur);
        if (fs_read_at(ctx->img, cl_off, cluster_buf, chunk) < 0) {
            status = -4;
            break;
        }
        if (fs_write_seq(out, cluster_buf, chunk) < 0) {
            status = -5;
            break;
        }
        remaining -= chunk;
        if (remaining > 0) {
            cur = fat_next_cluster(ctx, cur, node->no_fat_chain);
        }
    }

    free(cluster_buf);
    fs_close(out);

    if (status < 0 || remaining > 0) {
        fs_remove(dest_path);
        return (status < 0) ? status : -6;
    }
    return 0;
}

static int fs_parse_boot_sector(FsContext *ctx, char *err, size_t err_max) {
    uint8_t bs[512];
    if (fs_read_at(ctx->img, 0, bs, sizeof(bs)) < 0) {
        snprintf(err, err_max, "Failed to read vs0 image boot sector");
        return -1;
    }

    if (bs[510] != 0x55 || bs[511] != 0xAA) {
        snprintf(err, err_max, "Invalid vs0 boot sector signature");
        return -2;
    }

    if (memcmp(bs + 3, "EXFAT   ", 8) == 0) {
        uint8_t bps_shift = bs[0x6C];
        uint8_t spc_shift = bs[0x6D];
        if (bps_shift < 9 || bps_shift > 12 || (bps_shift + spc_shift) > 25) {
            snprintf(err, err_max, "Invalid exFAT geometry");
            return -3;
        }
        ctx->format = FS_FORMAT_EXFAT;
        ctx->bytes_per_sector = 1U << bps_shift;
        ctx->sectors_per_cluster = 1U << spc_shift;
        ctx->cluster_size = ctx->bytes_per_sector * ctx->sectors_per_cluster;
        ctx->fat_offset = (uint64_t)le32(bs + 0x50) * ctx->bytes_per_sector;
        ctx->data_offset = (uint64_t)le32(bs + 0x58) * ctx->bytes_per_sector;
        ctx->total_clusters = le32(bs + 0x5C);
        ctx->root_cluster = le32(bs + 0x60);
        return 0;
    }

    uint16_t bps = le16(bs + 11);
    uint8_t spc = bs[13];
    uint16_t rsvd = le16(bs + 14);
    uint8_t nfats = bs[16];
    uint16_t root_ents = le16(bs + 17);
    uint16_t tot16 = le16(bs + 19);
    uint16_t fatsz16 = le16(bs + 22);
    uint32_t tot32 = le32(bs + 32);
    uint32_t fatsz32 = le32(bs + 36);

    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0 || spc == 0 || (spc & (spc - 1)) != 0 || nfats == 0) {
        snprintf(err, err_max, "Unrecognized FAT BPB in vs0 image");
        return -4;
    }

    uint32_t fatsz = (fatsz16 != 0) ? fatsz16 : fatsz32;
    uint32_t totsec = (tot16 != 0) ? tot16 : tot32;
    uint32_t root_dir_sectors = ((uint32_t)root_ents * 32U + bps - 1U) / bps;
    uint32_t first_data_sector = (uint32_t)rsvd + ((uint32_t)nfats * fatsz) + root_dir_sectors;

    if (totsec <= first_data_sector) {
        snprintf(err, err_max, "Invalid FAT sector count in vs0 image");
        return -5;
    }

    uint32_t data_sectors = totsec - first_data_sector;
    uint32_t cluster_count = data_sectors / spc;

    ctx->bytes_per_sector = bps;
    ctx->sectors_per_cluster = spc;
    ctx->cluster_size = (uint32_t)bps * (uint32_t)spc;
    ctx->fat_offset = (uint64_t)rsvd * bps;
    ctx->root_dir_offset = ctx->fat_offset + (uint64_t)nfats * fatsz * bps;
    ctx->root_entry_count = root_ents;
    ctx->data_offset = (uint64_t)first_data_sector * bps;
    ctx->total_clusters = cluster_count;

    if (cluster_count < 65525U && fatsz16 != 0) {
        ctx->format = FS_FORMAT_FAT16;
        ctx->root_cluster = 0;
    } else {
        ctx->format = FS_FORMAT_FAT32;
        ctx->root_cluster = le32(bs + 44);
    }

    return 0;
}

int fs_extractor_extract_vs0_targets(const char *image_path,
                                     const char *output_dir,
                                     FsExtractFileCallback cb,
                                     void *userdata,
                                     char *out_error,
                                     size_t out_err_max) {
    char local_err[128] = "";
    char *err = (out_error && out_err_max > 0) ? out_error : local_err;
    size_t err_max = (out_error && out_err_max > 0) ? out_err_max : sizeof(local_err);
    err[0] = '\0';

    if (!image_path || !output_dir) {
        snprintf(err, err_max, "Invalid extractor arguments");
        return -1;
    }

    FsContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.img = fs_open_ro(image_path);
    if (ctx.img == FS_HANDLE_INVALID) {
        snprintf(err, err_max, "Cannot open decrypted vs0 image");
        return -2;
    }

    if (fs_parse_boot_sector(&ctx, err, err_max) < 0) {
        fs_close(ctx.img);
        return -3;
    }

    for (uint32_t i = 0; i < FS_TARGET_FILE_COUNT; i++) {
        FsNode node;
        memset(&node, 0, sizeof(node));
        if (!fs_find_path(&ctx, k_targets[i].rel_parts, k_targets[i].part_count, &node)) {
            snprintf(err, err_max, "Missing target in vs0: %s", k_targets[i].dest_filename);
            fs_close(ctx.img);
            return -4;
        }

        char dest_path[256];
        snprintf(dest_path, sizeof(dest_path), "%s/%s", output_dir, k_targets[i].dest_filename);

        if (fs_dump_node_to_file(&ctx, &node, dest_path) < 0) {
            snprintf(err, err_max, "Failed to write %s", k_targets[i].dest_filename);
            fs_close(ctx.img);
            return -5;
        }

        if (cb) {
            cb(i + 1U, FS_TARGET_FILE_COUNT, k_targets[i].dest_filename, node.file_size, userdata);
        }
    }

    fs_close(ctx.img);
    return 0;
}
