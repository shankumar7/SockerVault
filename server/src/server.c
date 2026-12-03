/* socketvault-server: the TCP transfer port and the HTTP API in one program. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "protocol.h"
#include "server.h"

#define MAX_CONNECTIONS 64
#define IDLE_SECONDS 30

static server_t srv;
static atomic_int active = 0;

typedef struct {
    int fd;
    int http;
} job_t;

int token_ok(const server_t *s, const char *given, size_t len) {
    return len == s->token_len && CRYPTO_memcmp(given, s->token, len) == 0;
}

static void *serve(void *arg) {
    job_t job = *(job_t *)arg;
    free(arg);
    conn_t c = {.fd = job.fd, .ssl = NULL};
    set_timeouts(job.fd, IDLE_SECONDS);
    if (!job.http && srv.tls) {
        c.ssl = SSL_new(srv.tls);
        SSL_set_fd(c.ssl, job.fd);
        if (SSL_accept(c.ssl) != 1) {
            fprintf(stderr, "[tcp] TLS handshake failed\n");
            goto done;
        }
    }
    if (job.http) handle_http(&srv, &c);
    else handle_transfer(&srv, &c);
done:
    conn_close(&c);
    atomic_fetch_sub(&active, 1);
    return NULL;
}

static void accept_loop(int lfd, int http) {
    for (;;) {
        int fd = accept(lfd, NULL, NULL);
        if (fd < 0) continue;
        if (atomic_fetch_add(&active, 1) >= MAX_CONNECTIONS) {
            atomic_fetch_sub(&active, 1);
            close(fd); /* busy: refuse rather than pile up threads */
            continue;
        }
        job_t *job = malloc(sizeof *job);
        pthread_t t;
        if (!job) {
            close(fd);
            atomic_fetch_sub(&active, 1);
            continue;
        }
        job->fd = fd;
        job->http = http;
        if (pthread_create(&t, NULL, serve, job) != 0) {
            close(fd);
            free(job);
            atomic_fetch_sub(&active, 1);
            continue;
        }
        pthread_detach(t);
    }
}

static void *http_thread(void *arg) {
    accept_loop(*(int *)arg, 1);
    return NULL;
}

static int load_token(const char *file) {
    const char *env = getenv("SOCKETVAULT_TOKEN");
    if (file) {
        FILE *fp = fopen(file, "r");
        if (!fp || !fgets(srv.token, sizeof srv.token, fp)) {
            fprintf(stderr, "cannot read token file %s\n", file);
            if (fp) fclose(fp);
            return -1;
        }
        fclose(fp);
        srv.token[strcspn(srv.token, "\r\n")] = '\0';
    } else if (env && *env) {
        snprintf(srv.token, sizeof srv.token, "%s", env);
    } else {
        unsigned char rnd[24];
        if (RAND_bytes(rnd, sizeof rnd) != 1) return -1;
        hex_encode(rnd, sizeof rnd, srv.token);
        printf("No access token given, so one was made for this run:\n\n    %s\n\n"
               "Set SOCKETVAULT_TOKEN to keep the same token between runs.\n", srv.token);
    }
    srv.token_len = strlen(srv.token);
    if (srv.token_len < 12 || srv.token_len > 200) {
        fprintf(stderr, "the access token must be 12 to 200 characters\n");
        return -1;
    }
    return 0;
}

static void usage(const char *prog) {
    printf("Usage: %s [options]\n\n"
           "  -s, --storage DIR      where files are kept (default ./storage)\n"
           "  -p, --port N           TCP transfer port (default %d)\n"
           "  -b, --bind ADDR        address for the TCP port (default 0.0.0.0)\n"
           "      --http-port N      HTTP API port, 0 to turn it off (default %d)\n"
           "      --http-bind ADDR   address for the HTTP API (default 127.0.0.1)\n"
           "      --tls-cert FILE    certificate (PEM): turns on TLS for the TCP port\n"
           "      --tls-key FILE     private key (PEM) for the certificate\n"
           "      --token-file FILE  read the access token from a file\n"
           "      --max-size MB      largest file accepted (default 1024)\n\n"
           "The access token comes from --token-file, else SOCKETVAULT_TOKEN, else a new random one.\n",
           prog, SV_DEFAULT_TCP_PORT, SV_DEFAULT_HTTP_PORT);
}

int main(int argc, char **argv) {
    const char *storage = "./storage", *bind_addr = NULL, *http_bind = "127.0.0.1";
    const char *cert = NULL, *key = NULL, *token_file = NULL;
    int port = SV_DEFAULT_TCP_PORT, http_port = SV_DEFAULT_HTTP_PORT;
    unsigned long long max_mb = 1024;
    static struct option opts[] = {
        {"storage", required_argument, 0, 's'}, {"port", required_argument, 0, 'p'},
        {"bind", required_argument, 0, 'b'},    {"http-port", required_argument, 0, 'H'},
        {"http-bind", required_argument, 0, 'B'}, {"tls-cert", required_argument, 0, 'c'},
        {"tls-key", required_argument, 0, 'k'}, {"token-file", required_argument, 0, 't'},
        {"max-size", required_argument, 0, 'm'}, {"help", no_argument, 0, 'h'}, {0, 0, 0, 0}};
    int o;
    while ((o = getopt_long(argc, argv, "s:p:b:h", opts, NULL)) != -1) {
        switch (o) {
        case 's': storage = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'b': bind_addr = optarg; break;
        case 'H': http_port = atoi(optarg); break;
        case 'B': http_bind = optarg; break;
        case 'c': cert = optarg; break;
        case 'k': key = optarg; break;
        case 't': token_file = optarg; break;
        case 'm': max_mb = strtoull(optarg, NULL, 10); break;
        case 'h': usage(argv[0]); return 0;
        default: usage(argv[0]); return 2;
        }
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);

    if ((cert == NULL) != (key == NULL)) {
        fprintf(stderr, "give both --tls-cert and --tls-key\n");
        return 2;
    }
    if (max_mb == 0 || store_init(&srv.store, storage, max_mb * 1024 * 1024) < 0) {
        fprintf(stderr, "cannot use storage folder %s\n", storage);
        return 1;
    }
    if (load_token(token_file) < 0) return 1;
    if (cert && !(srv.tls = tls_server_ctx(cert, key))) return 1;

    int tcp_fd = listen_on(bind_addr, port);
    if (tcp_fd < 0) return 1;
    printf("SocketVault 2.0\n  storage   %s\n  transfer  %s:%d (%s)\n", storage, bind_addr ? bind_addr : "0.0.0.0",
           port, srv.tls ? "TLS" : "plain TCP, use --tls-cert/--tls-key for encryption");

    if (http_port > 0) {
        static int http_fd;
        http_fd = listen_on(http_bind, http_port);
        if (http_fd < 0) return 1;
        pthread_t t;
        pthread_create(&t, NULL, http_thread, &http_fd);
        pthread_detach(t);
        printf("  web API   http://%s:%d\n", http_bind, http_port);
    }
    accept_loop(tcp_fd, 0);
    return 0;
}
