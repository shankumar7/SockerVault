/* A small HTTP/1.1 API for the web dashboard. One request per connection.
 *
 *   GET    /api/health          no token needed
 *   GET    /api/files           list
 *   PUT    /api/files/NAME      upload (body = file; optional X-SHA256 header is checked)
 *   GET    /api/files/NAME      download (X-SHA256 header carries the hash)
 *   DELETE /api/files/NAME      delete
 *
 * Every /api/files request needs "Authorization: Bearer <token>".
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "server.h"

#define HEAD_MAX 16384
#define CHUNK 65536

static const char CORS[] =
    "Access-Control-Allow-Origin: *\r\n"
    "Access-Control-Allow-Methods: GET, PUT, DELETE, OPTIONS\r\n"
    "Access-Control-Allow-Headers: Authorization, Content-Type, X-SHA256\r\n"
    "Access-Control-Expose-Headers: X-SHA256, Content-Disposition\r\n";

static void respond(conn_t *c, const char *status, const char *json) {
    char head[1024];
    size_t n = json ? strlen(json) : 0;
    int h = snprintf(head, sizeof head,
                     "HTTP/1.1 %s\r\n%sContent-Type: application/json\r\nContent-Length: %zu\r\n"
                     "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                     status, CORS, n);
    conn_write_all(c, head, (size_t)h);
    if (n) conn_write_all(c, json, n);
}

static void error_json(conn_t *c, const char *status, const char *msg) {
    char body[256];
    snprintf(body, sizeof body, "{\"error\":\"%s\"}", msg);
    respond(c, status, body);
}

/* Value of a header in the raw header block, copied into out. Returns 0 if present. */
static int header(const char *head, const char *name, char *out, size_t cap) {
    size_t nlen = strlen(name);
    for (const char *line = strstr(head, "\r\n"); line; line = strstr(line + 2, "\r\n")) {
        const char *p = line + 2;
        if (strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            p += nlen + 1;
            while (*p == ' ' || *p == '\t') p++;
            size_t len = strcspn(p, "\r\n");
            if (len >= cap) return -1;
            memcpy(out, p, len);
            out[len] = '\0';
            return 0;
        }
    }
    return -1;
}

/* Percent-decode a path segment. Refuses NUL and slashes. */
static int url_decode(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in[i]; i++) {
        if (o + 1 >= cap) return -1;
        char ch = in[i];
        if (ch == '%') {
            char hex[3] = {in[i + 1], in[i + 1] ? in[i + 2] : 0, 0};
            unsigned char b;
            if (!hex[0] || !hex[1] || hex_decode(hex, &b, 1) < 0) return -1;
            ch = (char)b;
            i += 2;
        }
        if (ch == '\0' || ch == '/') return -1;
        out[o++] = ch;
    }
    out[o] = '\0';
    return 0;
}

static int authorized(server_t *srv, const char *head) {
    char auth[400];
    if (header(head, "Authorization", auth, sizeof auth) < 0 || strncasecmp(auth, "Bearer ", 7) != 0) return 0;
    return token_ok(srv, auth + 7, strlen(auth + 7));
}

static void put_file(server_t *srv, conn_t *c, const char *head, const char *name,
                     const char *body, size_t have) {
    char cl[32], hexsum[80], te[64];
    unsigned char expected[SHA256_LEN], digest[SHA256_LEN];
    int check = 0;
    if (header(head, "Transfer-Encoding", te, sizeof te) == 0) return error_json(c, "411 Length Required", "send Content-Length, not chunked");
    if (header(head, "Content-Length", cl, sizeof cl) < 0) return error_json(c, "411 Length Required", "Content-Length is required");
    char *end;
    unsigned long long size = strtoull(cl, &end, 10);
    if (*end || cl[0] == '-' || cl[0] == '\0') return error_json(c, "400 Bad Request", "bad Content-Length");
    if (size > srv->store.max_size) return error_json(c, "413 Content Too Large", "file is larger than this server accepts");
    if (header(head, "X-SHA256", hexsum, sizeof hexsum) == 0) {
        if (hex_decode(hexsum, expected, SHA256_LEN) < 0) return error_json(c, "400 Bad Request", "X-SHA256 must be 64 hex digits");
        check = 1;
    }
    if (have > size) have = (size_t)size;

    save_t *w = save_begin(&srv->store, name);
    if (!w) return error_json(c, "500 Internal Server Error", "could not start saving");
    if (have && save_write(w, body, have) < 0) {
        save_abort(w);
        return error_json(c, "500 Internal Server Error", "could not save");
    }
    unsigned long long left = size - have;
    char *buf = malloc(CHUNK);
    while (buf && left > 0) {
        ssize_t r = conn_read(c, buf, left < CHUNK ? (size_t)left : CHUNK);
        if (r <= 0 || save_write(w, buf, (size_t)r) < 0) break;
        left -= (unsigned long long)r;
    }
    free(buf);
    if (left > 0) {
        save_abort(w);
        return error_json(c, "400 Bad Request", "upload cut off; nothing was saved");
    }
    int rc = save_finish(w, check ? expected : NULL, digest);
    if (rc == -2) return error_json(c, "422 Unprocessable Content", "SHA-256 does not match; nothing was saved");
    if (rc < 0) return error_json(c, "500 Internal Server Error", "could not save");

    char hex[SHA256_HEX], esc[SV_NAME_MAX * 6 + 1], out[1500];
    hex_encode(digest, SHA256_LEN, hex);
    json_escape(name, esc);
    snprintf(out, sizeof out, "{\"name\":\"%s\",\"size\":%llu,\"sha256\":\"%s\"}", esc, size, hex);
    printf("[http] saved %s (%llu bytes)\n", name, size);
    respond(c, "201 Created", out);
}

static void get_file(server_t *srv, conn_t *c, const char *name) {
    uint64_t size;
    unsigned char digest[SHA256_LEN];
    FILE *fp = store_open(&srv->store, name, &size, digest);
    if (!fp) return error_json(c, "404 Not Found", "no such file");
    char hex[SHA256_HEX], head[1200];
    hex_encode(digest, SHA256_LEN, hex);
    int h = snprintf(head, sizeof head,
                     "HTTP/1.1 200 OK\r\n%sContent-Type: application/octet-stream\r\nContent-Length: %llu\r\n"
                     "Content-Disposition: attachment; filename=\"%s\"\r\nX-SHA256: %s\r\n"
                     "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                     CORS, (unsigned long long)size, name, hex);
    if (conn_write_all(c, head, (size_t)h) == 0) {
        char *buf = malloc(CHUNK);
        size_t r;
        while (buf && (r = fread(buf, 1, CHUNK, fp)) > 0)
            if (conn_write_all(c, buf, r) < 0) break;
        free(buf);
    }
    fclose(fp);
}

void handle_http(server_t *srv, conn_t *c) {
    char *head = malloc(HEAD_MAX + 1);
    if (!head) return;
    size_t got = 0;
    char *end = NULL;
    while (got < HEAD_MAX) {
        ssize_t r = conn_read(c, head + got, HEAD_MAX - got);
        if (r <= 0) break;
        got += (size_t)r;
        head[got] = '\0';
        if ((end = strstr(head, "\r\n\r\n"))) break;
    }
    if (!end) {
        if (got) error_json(c, "431 Request Header Fields Too Large", "bad or oversized request");
        free(head);
        return;
    }
    end[2] = '\0'; /* headers end after the last header's \r\n */
    const char *body = end + 4;
    size_t have = got - (size_t)(body - head);

    char method[8], target[1024];
    if (sscanf(head, "%7s %1023s", method, target) != 2) {
        error_json(c, "400 Bad Request", "bad request line");
        free(head);
        return;
    }
    target[strcspn(target, "?#")] = '\0';

    if (strcmp(method, "OPTIONS") == 0) {
        respond(c, "204 No Content", NULL);
    } else if (strcmp(target, "/api/health") == 0 && strcmp(method, "GET") == 0) {
        char out[160];
        snprintf(out, sizeof out, "{\"ok\":true,\"tls\":%s,\"max_size\":%llu}", srv->tls ? "true" : "false",
                 (unsigned long long)srv->store.max_size);
        respond(c, "200 OK", out);
    } else if (strncmp(target, "/api/files", 10) != 0 || (target[10] != '\0' && target[10] != '/')) {
        error_json(c, "404 Not Found", "not found");
    } else if (!authorized(srv, head)) {
        fprintf(stderr, "[http] refused: missing or wrong token\n");
        error_json(c, "401 Unauthorized", "missing or wrong access token");
    } else if (target[10] == '\0' || (target[10] == '/' && target[11] == '\0')) {
        if (strcmp(method, "GET") != 0) {
            error_json(c, "405 Method Not Allowed", "use GET");
        } else {
            char *json = store_list_json(&srv->store);
            if (json) respond(c, "200 OK", json);
            else error_json(c, "500 Internal Server Error", "could not list");
            free(json);
        }
    } else {
        char name[SV_NAME_MAX + 1];
        if (url_decode(target + 11, name, sizeof name) < 0 || !name_is_safe(name)) {
            error_json(c, "400 Bad Request", "unsafe file name");
        } else if (strcmp(method, "PUT") == 0) {
            put_file(srv, c, head, name, body, have);
        } else if (strcmp(method, "GET") == 0) {
            get_file(srv, c, name);
        } else if (strcmp(method, "DELETE") == 0) {
            if (store_delete(&srv->store, name) == 0) {
                printf("[http] deleted %s\n", name);
                respond(c, "204 No Content", NULL);
            } else {
                error_json(c, "404 Not Found", "no such file");
            }
        } else {
            error_json(c, "405 Method Not Allowed", "use GET, PUT or DELETE");
        }
    }
    free(head);
}
