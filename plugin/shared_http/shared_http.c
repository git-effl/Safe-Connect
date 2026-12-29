/*
 * Clean-room position-independent ARMv7 shared HTTP/Net redirector.
 * Compiled into flat PIC code and placed into SCE_KERNEL_MEMBLOCK_TYPE_SHARED_RX
 * so shared modules (e.g., SceNpCommon, SceNpManager) safely redirect
 * native.np.ac.playstation.net -> native-vita.np.ac.playstation.net across all PIDs.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stddef.h>
#include <stdint.h>
#include "../src/host_redirect.h"
#include "shared_http_layout.h"

typedef int (*fn_http_create_conn_t)(int, const char *, const char *, unsigned short, int);
typedef int (*fn_http_create_conn_url_t)(int, const char *, int);
typedef int (*fn_http_create_req_url_t)(int, int, const char *, unsigned long long int);
typedef int (*fn_http_create_req_url2_t)(int, const char *, const char *, unsigned long long int);
typedef int (*fn_net_resolver_ntoa_t)(int, const char *, void *, int, int, int);

__attribute__((section(".text.data"), used))
const SharedHttpData g_shared_http_data = {
    .magic = SHARED_HTTP_MAGIC,
    .orig_conn = 0,
    .orig_conn_url = 0,
    .orig_req_url = 0,
    .orig_req_url2 = 0,
    .orig_net_resolve = 0,
    .src_host = SCNT_PSN_SRC_HOST,
    .dst_host = SCNT_PSN_DST_HOST
};

__attribute__((noinline))
static const volatile SharedHttpData *get_shared_data(void) {
    const volatile SharedHttpData *ptr;
    __asm__ volatile (
        "ldr %0, 1f\n"
        "0: add %0, pc, %0\n"
        "b 2f\n"
        "1: .word g_shared_http_data - (0b + 8)\n"
        "2:\n"
        : "=r"(ptr)
    );
    return ptr;
}

__attribute__((used))
int hook_http_create_conn(
    int tmpl_id, const char *server_name, const char *scheme,
    unsigned short port, int enable_keepalive
) {
    const volatile SharedHttpData *d = get_shared_data();
    fn_http_create_conn_t orig = (fn_http_create_conn_t)d->orig_conn;
    if (!orig) return -1;
    const char *redir = scnt_redirect_hostname(
        server_name, (const char *)d->src_host, (const char *)d->dst_host
    );
    return orig(tmpl_id, redir, scheme, port, enable_keepalive);
}

__attribute__((used))
int hook_http_create_conn_url(
    int tmpl_id, const char *url, int enable_keepalive
) {
    const volatile SharedHttpData *d = get_shared_data();
    fn_http_create_conn_url_t orig = (fn_http_create_conn_url_t)d->orig_conn_url;
    if (!orig) return -1;
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), (const char *)d->src_host, (const char *)d->dst_host
    );
    return orig(tmpl_id, redir, enable_keepalive);
}

__attribute__((used))
int hook_http_create_req_url(
    int conn_id, int method, const char *url, unsigned long long int content_len
) {
    const volatile SharedHttpData *d = get_shared_data();
    fn_http_create_req_url_t orig = (fn_http_create_req_url_t)d->orig_req_url;
    if (!orig) return -1;
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), (const char *)d->src_host, (const char *)d->dst_host
    );
    return orig(conn_id, method, redir, content_len);
}

__attribute__((used))
int hook_http_create_req_url2(
    int conn_id, const char *method, const char *url, unsigned long long int content_len
) {
    const volatile SharedHttpData *d = get_shared_data();
    fn_http_create_req_url2_t orig = (fn_http_create_req_url2_t)d->orig_req_url2;
    if (!orig) return -1;
    char buf[512];
    const char *redir = scnt_redirect_url(
        url, buf, sizeof(buf), (const char *)d->src_host, (const char *)d->dst_host
    );
    return orig(conn_id, method, redir, content_len);
}

__attribute__((used))
int hook_net_resolver_ntoa(
    int rid, const char *hostname, void *addr, int timeout, int retry, int flags
) {
    const volatile SharedHttpData *d = get_shared_data();
    fn_net_resolver_ntoa_t orig = (fn_net_resolver_ntoa_t)d->orig_net_resolve;
    if (!orig) return -1;
    const char *redir = scnt_redirect_hostname(
        hostname, (const char *)d->src_host, (const char *)d->dst_host
    );
    return orig(rid, redir, addr, timeout, retry, flags);
}

__attribute__((section(".text.entry"), naked, used))
void shared_http_entry_table(void) {
    __asm__ volatile (
        "b hook_http_create_conn\n"
        "b hook_http_create_conn_url\n"
        "b hook_http_create_req_url\n"
        "b hook_http_create_req_url2\n"
        "b hook_net_resolver_ntoa\n"
    );
}
