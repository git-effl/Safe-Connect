#ifndef SAFECONNECT_HOST_REDIRECT_H
#define SAFECONNECT_HOST_REDIRECT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Clean-room freestanding hostname / URL rewriter for Safe-Connect.
 * Redirects native.np.ac.playstation.net -> native-vita.np.ac.playstation.net.
 * Zero external library dependencies (usable in PIC shared blocks, user PRX, and host tests).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#define SCNT_PSN_SRC_HOST "native.np.ac.playstation.net"
#define SCNT_PSN_DST_HOST "native-vita.np.ac.playstation.net"
#define SCNT_PSN_SRC_LEN  28U
#define SCNT_PSN_DST_LEN  33U

static inline char scnt_ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static inline size_t scnt_strnlen(const char *s, size_t max_len) {
    size_t i = 0;
    if (!s) {
        return 0U;
    }
    while (i < max_len && s[i] != '\0') {
        i++;
    }
    return i;
}

static inline int scnt_ci_prefix_eq(const char *s, const char *lit, size_t n) {
    if (!s || !lit) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\0' || scnt_ascii_lower(s[i]) != scnt_ascii_lower(lit[i])) {
            return 0;
        }
    }
    return 1;
}

static inline int scnt_is_host_delim(char c) {
    return (c == '\0' || c == '/' || c == ':' || c == '?' || c == '#');
}

/*
 * Match an exact hostname string against native.np.ac.playstation.net (case-insensitive).
 * Expects src_host == SCNT_PSN_SRC_HOST and dst_host == SCNT_PSN_DST_HOST passed in
 * (or string literals) so PIC code has zero external .rodata references.
 */
static inline const char *scnt_redirect_hostname(
    const char *server_name,
    const char *src_host,
    const char *dst_host
) {
    if (!server_name || !src_host || !dst_host) {
        return server_name;
    }
    if (scnt_ci_prefix_eq(server_name, src_host, SCNT_PSN_SRC_LEN) &&
        server_name[SCNT_PSN_SRC_LEN] == '\0') {
        return dst_host;
    }
    return server_name;
}

/*
 * Rewrite an HTTP/HTTPS URL (or bare host[/path]) targeting native.np.ac.playstation.net
 * into out_buf as native-vita.np.ac.playstation.net.
 * Returns out_buf on match & successful rewrite, or original url otherwise.
 */
static inline const char *scnt_redirect_url(
    const char *url,
    char *out_buf,
    size_t out_cap,
    const char *src_host,
    const char *dst_host
) {
    if (!url || !out_buf || out_cap == 0U || !src_host || !dst_host) {
        return url;
    }

    size_t prefix_len = 0U;
    if (url[0] != '\0') {
        /* Check "https://" (8) or "http://" (7) case-insensitively without external literals */
        char c0 = scnt_ascii_lower(url[0]);
        char c1 = scnt_ascii_lower(url[1]);
        char c2 = scnt_ascii_lower(url[2]);
        char c3 = scnt_ascii_lower(url[3]);
        if (c0 == 'h' && c1 == 't' && c2 == 't' && c3 == 'p') {
            if (url[4] == ':' && url[5] == '/' && url[6] == '/') {
                prefix_len = 7U;
            } else if (scnt_ascii_lower(url[4]) == 's' &&
                       url[5] == ':' && url[6] == '/' && url[7] == '/') {
                prefix_len = 8U;
            }
        }
    }

    const char *host_start = url + prefix_len;
    if (!scnt_ci_prefix_eq(host_start, src_host, SCNT_PSN_SRC_LEN)) {
        return url;
    }

    const char *rest = host_start + SCNT_PSN_SRC_LEN;
    if (!scnt_is_host_delim(*rest)) {
        return url;
    }

    size_t rest_len = scnt_strnlen(rest, out_cap);
    size_t total_needed = prefix_len + SCNT_PSN_DST_LEN + rest_len + 1U;
    if (total_needed > out_cap || rest[rest_len] != '\0') {
        return url;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < prefix_len; i++) {
        out_buf[pos++] = url[i];
    }
    for (size_t i = 0U; i < SCNT_PSN_DST_LEN; i++) {
        out_buf[pos++] = dst_host[i];
    }
    for (size_t i = 0U; i < rest_len; i++) {
        out_buf[pos++] = rest[i];
    }
    out_buf[pos] = '\0';
    return out_buf;
}

#endif /* SAFECONNECT_HOST_REDIRECT_H */
