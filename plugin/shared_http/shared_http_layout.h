#ifndef SAFECONNECT_SHARED_HTTP_H
#define SAFECONNECT_SHARED_HTTP_H

#include <stdint.h>

/*
 * Shared RX trampoline layout at base of SCE_KERNEL_MEMBLOCK_TYPE_SHARED_RX.
 * Entry branch table sits at bytes 0x00..0x13 (5 ARM branch instructions),
 * followed immediately by SharedHttpData at offset 0x14.
 */
#define SHARED_HTTP_MAGIC          0x544E4353U /* "SCNT" */
#define SHARED_HTTP_OFF_CONN       0x00U
#define SHARED_HTTP_OFF_CONN_URL   0x04U
#define SHARED_HTTP_OFF_REQ_URL    0x08U
#define SHARED_HTTP_OFF_REQ_URL2   0x0CU
#define SHARED_HTTP_OFF_NET_RESOLVE 0x10U
#define SHARED_HTTP_DATA_OFFSET    0x14U

typedef struct {
    uint32_t magic;
    uint32_t orig_conn;
    uint32_t orig_conn_url;
    uint32_t orig_req_url;
    uint32_t orig_req_url2;
    uint32_t orig_net_resolve;
    char src_host[32];
    char dst_host[40];
} SharedHttpData;

#endif /* SAFECONNECT_SHARED_HTTP_H */
