#ifndef SV_SERVER_H
#define SV_SERVER_H

#include <stddef.h>

#include "net.h"
#include "storage.h"

typedef struct {
    store_t store;
    char token[256];
    size_t token_len;
    SSL_CTX *tls; /* NULL: the TCP port is plain */
} server_t;

/* Constant-time check of a presented access token. */
int token_ok(const server_t *srv, const char *given, size_t len);

void handle_transfer(server_t *srv, conn_t *c);
void handle_http(server_t *srv, conn_t *c);

#endif
