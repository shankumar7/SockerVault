/* A connection that is either a plain TCP socket or TLS over one. */
#ifndef SV_NET_H
#define SV_NET_H

#include <stddef.h>
#include <sys/types.h>
#include <openssl/ssl.h>

typedef struct {
    int fd;
    SSL *ssl; /* NULL for plain TCP */
} conn_t;

/* Read up to n bytes. Returns bytes read, 0 at end of stream, -1 on error. */
ssize_t conn_read(conn_t *c, void *buf, size_t n);
/* Read exactly n bytes. Returns 0, or -1 if the stream ended early or failed. */
int conn_read_full(conn_t *c, void *buf, size_t n);
/* Write all n bytes. Returns 0 or -1. */
int conn_write_all(conn_t *c, const void *buf, size_t n);
void conn_close(conn_t *c);

/* Seconds a connection may sit idle before it is dropped. */
void set_timeouts(int fd, int seconds);

/* Open a listening socket. bind_addr may be NULL for all interfaces. */
int listen_on(const char *bind_addr, int port);

/* Server TLS context from a certificate and key (PEM). NULL on error. */
SSL_CTX *tls_server_ctx(const char *cert_file, const char *key_file);

#endif
