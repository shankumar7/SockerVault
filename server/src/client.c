/* socketvault: command-line client for the TCP transfer port.
 *
 *   socketvault [options] upload FILE [NAME]
 *   socketvault [options] download NAME [OUTPUT]
 *   socketvault [options] list
 *   socketvault [options] delete NAME
 */
#define _GNU_SOURCE
#include <getopt.h>
#include <libgen.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>

#include "net.h"
#include "protocol.h"
#include "storage.h"

#define CHUNK 65536

static const char *host = "127.0.0.1", *ca_file = NULL, *token = NULL;
static int port = SV_DEFAULT_TCP_PORT, use_tls = 0, insecure = 0;

static int die(int code, const char *msg) {
    fprintf(stderr, "socketvault: %s\n", msg);
    return code;
}

static int dial(conn_t *c) {
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *res, *ai;
    char ports[8];
    snprintf(ports, sizeof ports, "%d", port);
    if (getaddrinfo(host, ports, &hints, &res) != 0) return -1;
    c->fd = -1;
    c->ssl = NULL;
    for (ai = res; ai; ai = ai->ai_next) {
        c->fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (c->fd >= 0 && connect(c->fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        if (c->fd >= 0) close(c->fd);
        c->fd = -1;
    }
    freeaddrinfo(res);
    if (c->fd < 0) return -1;
    set_timeouts(c->fd, 60);
    if (!use_tls) return 0;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if ((ca_file ? SSL_CTX_load_verify_locations(ctx, ca_file, NULL) : SSL_CTX_set_default_verify_paths(ctx)) != 1) {
            SSL_CTX_free(ctx);
            return -1;
        }
    }
    c->ssl = SSL_new(ctx);
    SSL_CTX_free(ctx); /* the SSL object keeps its own reference */
    SSL_set_fd(c->ssl, c->fd);
    SSL_set_tlsext_host_name(c->ssl, host);
    if (!insecure) SSL_set1_host(c->ssl, host);
    if (SSL_connect(c->ssl) != 1) {
        ERR_print_errors_fp(stderr);
        return -2;
    }
    return 0;
}

/* Send magic, op, token and name. */
static int send_request(conn_t *c, char op, const char *name) {
    unsigned char buf[4 + 1 + 1 + 255 + 1 + 255];
    size_t tl = strlen(token), nl = strlen(name), n = 0;
    memcpy(buf, SV_MAGIC, 4);
    n = 4;
    buf[n++] = (unsigned char)op;
    buf[n++] = (unsigned char)tl;
    memcpy(buf + n, token, tl);
    n += tl;
    buf[n++] = (unsigned char)nl;
    memcpy(buf + n, name, nl);
    n += nl;
    return conn_write_all(c, buf, n);
}

/* Read the status and message. Prints the message when it is an error. Returns the status. */
static int read_status(conn_t *c) {
    unsigned char head[3];
    char msg[65536];
    if (conn_read_full(c, head, 3) < 0) return -1;
    size_t n = (size_t)head[1] << 8 | head[2];
    if (conn_read_full(c, msg, n) < 0) return -1;
    msg[n] = '\0';
    if (head[0] != SV_OK) fprintf(stderr, "socketvault: server says: %s\n", msg);
    return head[0];
}

static int exit_for(int status) {
    switch (status) {
    case SV_OK: return 0;
    case SV_UNAUTHORIZED: return 4;
    case SV_HASH_MISMATCH: return 3;
    case -1: return die(1, "connection lost");
    default: return 1;
    }
}

static int sha256_file(FILE *fp, unsigned char out[SHA256_LEN], uint64_t *size) {
    unsigned char buf[CHUNK];
    size_t r;
    unsigned int len;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);
    *size = 0;
    while ((r = fread(buf, 1, sizeof buf, fp)) > 0) {
        EVP_DigestUpdate(md, buf, r);
        *size += r;
    }
    EVP_DigestFinal_ex(md, out, &len);
    EVP_MD_CTX_free(md);
    rewind(fp);
    return ferror(fp) ? -1 : 0;
}

static int cmd_upload(conn_t *c, const char *path, const char *name) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return die(1, "cannot open the file");
    unsigned char head[8 + SHA256_LEN], buf[CHUNK];
    uint64_t size;
    if (sha256_file(fp, head + 8, &size) < 0) {
        fclose(fp);
        return die(1, "cannot read the file");
    }
    put_u64(head, size);
    if (send_request(c, 'U', name) < 0 || conn_write_all(c, head, sizeof head) < 0) {
        fclose(fp);
        return die(1, "connection lost");
    }
    int st = read_status(c); /* go-ahead, or the reason for refusing */
    if (st != SV_OK) {
        fclose(fp);
        return exit_for(st);
    }
    size_t r;
    while ((r = fread(buf, 1, sizeof buf, fp)) > 0)
        if (conn_write_all(c, buf, r) < 0) break;
    fclose(fp);
    st = read_status(c);
    if (st == SV_OK) {
        char hex[SHA256_HEX];
        hex_encode(head + 8, SHA256_LEN, hex);
        printf("uploaded %s (%llu bytes)\nsha256 %s\n", name, (unsigned long long)size, hex);
    }
    return exit_for(st);
}

static int cmd_download(conn_t *c, const char *name, const char *out) {
    if (send_request(c, 'D', name) < 0) return die(1, "connection lost");
    int st = read_status(c);
    if (st != SV_OK) return exit_for(st);
    unsigned char head[8 + SHA256_LEN], got[SHA256_LEN], buf[CHUNK];
    if (conn_read_full(c, head, sizeof head) < 0) return die(1, "connection lost");
    uint64_t size = get_u64(head), left = size;

    char part[4200];
    snprintf(part, sizeof part, "%s.part", out);
    FILE *fp = fopen(part, "wb");
    if (!fp) return die(1, "cannot write the output file");
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned int len;
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);
    while (left > 0) {
        ssize_t r = conn_read(c, buf, left < CHUNK ? (size_t)left : CHUNK);
        if (r <= 0) break;
        fwrite(buf, 1, (size_t)r, fp);
        EVP_DigestUpdate(md, buf, (size_t)r);
        left -= (uint64_t)r;
    }
    EVP_DigestFinal_ex(md, got, &len);
    EVP_MD_CTX_free(md);
    fclose(fp);
    if (left > 0) {
        unlink(part);
        return die(1, "download cut off; nothing was saved");
    }
    if (CRYPTO_memcmp(got, head + 8, SHA256_LEN) != 0) {
        unlink(part);
        return die(3, "SHA-256 does not match; the download was discarded");
    }
    if (rename(part, out) != 0) return die(1, "cannot write the output file");
    char hex[SHA256_HEX];
    hex_encode(got, SHA256_LEN, hex);
    printf("downloaded %s -> %s (%llu bytes)\nsha256 %s (verified)\n", name, out, (unsigned long long)size, hex);
    return 0;
}

static int cmd_list(conn_t *c) {
    if (send_request(c, 'L', "") < 0) return die(1, "connection lost");
    int st = read_status(c);
    if (st != SV_OK) return exit_for(st);
    unsigned char head[8];
    if (conn_read_full(c, head, 8) < 0) return die(1, "connection lost");
    uint64_t n = get_u64(head);
    if (n > 64 * 1024 * 1024) return die(1, "list too large");
    char *json = malloc((size_t)n + 1);
    if (!json || conn_read_full(c, json, (size_t)n) < 0) return die(1, "connection lost");
    json[n] = '\0';
    /* Names are restricted to safe characters, so no JSON escapes appear in them. */
    int count = 0;
    for (char *p = json; (p = strstr(p, "{\"name\":\"")); count++) {
        char name[SV_NAME_MAX + 1], hex[SHA256_HEX];
        unsigned long long size;
        if (sscanf(p, "{\"name\":\"%200[^\"]\",\"size\":%llu,\"sha256\":\"%64[0-9a-f]\"", name, &size, hex) != 3) break;
        printf("%12llu  %.12s  %s\n", size, hex, name);
        p++;
    }
    if (!count) printf("(no files)\n");
    free(json);
    return 0;
}

static int cmd_delete(conn_t *c, const char *name) {
    if (send_request(c, 'X', name) < 0) return die(1, "connection lost");
    int st = read_status(c);
    if (st == SV_OK) printf("deleted %s\n", name);
    return exit_for(st);
}

static void usage(void) {
    printf("Usage: socketvault [options] COMMAND\n\n"
           "Commands:\n"
           "  upload FILE [NAME]       send a file (stored as NAME, default: the file's own name)\n"
           "  download NAME [OUTPUT]   fetch a file and check its SHA-256\n"
           "  list                     list stored files\n"
           "  delete NAME              delete a stored file\n\n"
           "Options:\n"
           "  -H, --host HOST     server (default 127.0.0.1)\n"
           "  -p, --port N        port (default %d)\n"
           "  -t, --token TOKEN   access token (default: SOCKETVAULT_TOKEN)\n"
           "      --tls           use TLS and check the server's certificate\n"
           "      --ca FILE       trust this certificate (for a self-signed server)\n"
           "      --insecure      use TLS but skip the certificate check (testing only)\n",
           SV_DEFAULT_TCP_PORT);
}

int main(int argc, char **argv) {
    static struct option opts[] = {{"host", required_argument, 0, 'H'}, {"port", required_argument, 0, 'p'},
                                   {"token", required_argument, 0, 't'}, {"tls", no_argument, 0, 'T'},
                                   {"ca", required_argument, 0, 'C'},    {"insecure", no_argument, 0, 'I'},
                                   {"help", no_argument, 0, 'h'},        {0, 0, 0, 0}};
    int o;
    while ((o = getopt_long(argc, argv, "H:p:t:h", opts, NULL)) != -1) {
        switch (o) {
        case 'H': host = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 't': token = optarg; break;
        case 'T': use_tls = 1; break;
        case 'C': ca_file = optarg; use_tls = 1; break;
        case 'I': insecure = 1; use_tls = 1; break;
        case 'h': usage(); return 0;
        default: usage(); return 2;
        }
    }
    signal(SIGPIPE, SIG_IGN);
    if (!token) token = getenv("SOCKETVAULT_TOKEN");
    if (!token || !*token) return die(2, "no access token: use --token or set SOCKETVAULT_TOKEN");
    if (strlen(token) > 255) return die(2, "token too long");
    if (optind >= argc) {
        usage();
        return 2;
    }
    const char *cmd = argv[optind];
    const char *a1 = optind + 1 < argc ? argv[optind + 1] : NULL;
    const char *a2 = optind + 2 < argc ? argv[optind + 2] : NULL;

    char base[4096];
    const char *name = NULL;
    if (strcmp(cmd, "upload") == 0) {
        if (!a1) return die(2, "upload needs a file");
        snprintf(base, sizeof base, "%s", a1);
        name = a2 ? a2 : basename(base);
    } else if (strcmp(cmd, "download") == 0 || strcmp(cmd, "delete") == 0) {
        if (!a1) return die(2, "which file?");
        name = a1;
    } else if (strcmp(cmd, "list") != 0) {
        usage();
        return 2;
    }
    if (name && !name_is_safe(name))
        return die(2, "names may use letters, digits, spaces and ._-() only, and may not start with a dot");

    conn_t c;
    int d = dial(&c);
    if (d == -2) return die(1, "TLS handshake failed (wrong certificate? try --ca)");
    if (d < 0) return die(1, "cannot connect to the server");
    int rc;
    if (strcmp(cmd, "upload") == 0) rc = cmd_upload(&c, a1, name);
    else if (strcmp(cmd, "download") == 0) rc = cmd_download(&c, name, a2 ? a2 : name);
    else if (strcmp(cmd, "delete") == 0) rc = cmd_delete(&c, name);
    else rc = cmd_list(&c);
    conn_close(&c);
    return rc;
}
