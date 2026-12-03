/* The raw TCP side: one request per connection (see protocol.h). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protocol.h"
#include "server.h"

#define CHUNK 65536

static void reply(conn_t *c, enum sv_status status, const char *msg) {
    unsigned char head[3];
    size_t n = strlen(msg);
    head[0] = (unsigned char)status;
    head[1] = (unsigned char)(n >> 8);
    head[2] = (unsigned char)(n & 0xff);
    conn_write_all(c, head, 3);
    conn_write_all(c, msg, n);
}

/* Read a 1-byte length and that many bytes into a NUL-terminated string. */
static int read_short_string(conn_t *c, char *out, size_t cap) {
    unsigned char len;
    if (conn_read_full(c, &len, 1) < 0 || (size_t)len >= cap) return -1;
    if (len && conn_read_full(c, out, len) < 0) return -1;
    out[len] = '\0';
    return len;
}

static void do_upload(server_t *srv, conn_t *c, const char *name, const unsigned char *head) {
    unsigned char digest[SHA256_LEN];
    uint64_t size = get_u64(head);
    if (size > srv->store.max_size) return reply(c, SV_TOO_LARGE, "file is larger than this server accepts");

    save_t *w = save_begin(&srv->store, name);
    if (!w) return reply(c, SV_SERVER_ERROR, "could not start saving");
    reply(c, SV_OK, "send"); /* go ahead */
    unsigned char buf[CHUNK];
    uint64_t left = size;
    while (left > 0) {
        size_t want = left < CHUNK ? (size_t)left : CHUNK;
        ssize_t r = conn_read(c, buf, want);
        if (r <= 0 || save_write(w, buf, (size_t)r) < 0) {
            save_abort(w);
            fprintf(stderr, "[tcp] upload of %s cut off\n", name);
            return; /* the connection is broken; nothing to reply to */
        }
        left -= (uint64_t)r;
    }
    int rc = save_finish(w, head + 8, digest);
    if (rc == -2) {
        fprintf(stderr, "[tcp] upload of %s refused: SHA-256 mismatch\n", name);
        return reply(c, SV_HASH_MISMATCH, "SHA-256 does not match; nothing was saved");
    }
    if (rc < 0) return reply(c, SV_SERVER_ERROR, "could not save the file");
    printf("[tcp] saved %s (%llu bytes)\n", name, (unsigned long long)size);
    reply(c, SV_OK, "saved");
}

static void do_download(server_t *srv, conn_t *c, const char *name) {
    uint64_t size;
    unsigned char digest[SHA256_LEN], head[8 + SHA256_LEN], buf[CHUNK];
    FILE *fp = store_open(&srv->store, name, &size, digest);
    if (!fp) return reply(c, SV_NOT_FOUND, "no such file");
    reply(c, SV_OK, "ok");
    put_u64(head, size);
    memcpy(head + 8, digest, SHA256_LEN);
    if (conn_write_all(c, head, sizeof head) == 0) {
        size_t r;
        while ((r = fread(buf, 1, sizeof buf, fp)) > 0)
            if (conn_write_all(c, buf, r) < 0) break;
    }
    fclose(fp);
    printf("[tcp] sent %s\n", name);
}

static void do_list(server_t *srv, conn_t *c) {
    char *json = store_list_json(&srv->store);
    if (!json) return reply(c, SV_SERVER_ERROR, "could not list");
    unsigned char head[8];
    size_t n = strlen(json);
    reply(c, SV_OK, "ok");
    put_u64(head, n);
    if (conn_write_all(c, head, 8) == 0) conn_write_all(c, json, n);
    free(json);
}

void handle_transfer(server_t *srv, conn_t *c) {
    char magic[4], token[256], name[256];
    unsigned char op, upload_head[8 + SHA256_LEN];
    if (conn_read_full(c, magic, 4) < 0 || memcmp(magic, SV_MAGIC, 4) != 0 || conn_read_full(c, &op, 1) < 0)
        return reply(c, SV_BAD_REQUEST, "not a SocketVault v2 request");
    int tlen = read_short_string(c, token, sizeof token);
    if (tlen < 0 || read_short_string(c, name, sizeof name) < 0) return reply(c, SV_BAD_REQUEST, "bad request");
    /* Read everything the client sends before it waits, so a refusal is never lost to a reset. */
    if (op == 'U' && conn_read_full(c, upload_head, sizeof upload_head) < 0) return reply(c, SV_BAD_REQUEST, "bad request");
    if (!token_ok(srv, token, (size_t)tlen)) {
        fprintf(stderr, "[tcp] refused: wrong access token\n");
        return reply(c, SV_UNAUTHORIZED, "wrong access token");
    }
    if (op == 'L') return do_list(srv, c);
    if (!name_is_safe(name)) return reply(c, SV_BAD_REQUEST, "unsafe file name");
    switch (op) {
    case 'U': return do_upload(srv, c, name, upload_head);
    case 'D': return do_download(srv, c, name);
    case 'X':
        if (store_delete(&srv->store, name) < 0) return reply(c, SV_NOT_FOUND, "no such file");
        printf("[tcp] deleted %s\n", name);
        return reply(c, SV_OK, "deleted");
    default: return reply(c, SV_BAD_REQUEST, "unknown operation");
    }
}
