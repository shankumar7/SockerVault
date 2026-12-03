#define _GNU_SOURCE
#include "storage.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

static pthread_mutex_t store_lock = PTHREAD_MUTEX_INITIALIZER;

struct save {
    store_t *store;
    char name[SV_NAME_MAX + 1];
    char tmp_path[1024];
    FILE *fp;
    EVP_MD_CTX *md;
    uint64_t written;
};

int name_is_safe(const char *name) {
    size_t n = strlen(name);
    if (n == 0 || n > SV_NAME_MAX || name[0] == '.' || name[0] == ' ' || name[n - 1] == ' ') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == '-' || c == ' ' || c == '(' || c == ')';
        if (!ok) return 0;
    }
    return 1;
}

void hex_encode(const unsigned char *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = '\0';
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_decode(const char *hex, unsigned char *out, size_t n) {
    if (strlen(hex) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)(hi << 4 | lo);
    }
    return 0;
}

static void path_of(store_t *s, const char *sub, const char *name, const char *ext, char *out, size_t cap) {
    snprintf(out, cap, "%s%s%s%s%s", s->root, sub ? "/" : "", sub ? sub : "", "/", name);
    if (ext) strncat(out, ext, cap - strlen(out) - 1);
}

int store_init(store_t *s, const char *root, uint64_t max_size) {
    snprintf(s->root, sizeof s->root, "%s", root);
    s->max_size = max_size;
    char p[600];
    if (mkdir(root, 0700) < 0 && errno != EEXIST) return -1;
    snprintf(p, sizeof p, "%s/.meta", root);
    if (mkdir(p, 0700) < 0 && errno != EEXIST) return -1;
    snprintf(p, sizeof p, "%s/.tmp", root);
    if (mkdir(p, 0700) < 0 && errno != EEXIST) return -1;
    return 0;
}

save_t *save_begin(store_t *s, const char *name) {
    if (!name_is_safe(name)) return NULL;
    save_t *w = calloc(1, sizeof *w);
    if (!w) return NULL;
    unsigned char rnd[8];
    char rhex[17];
    RAND_bytes(rnd, sizeof rnd);
    hex_encode(rnd, sizeof rnd, rhex);
    w->store = s;
    snprintf(w->name, sizeof w->name, "%s", name);
    snprintf(w->tmp_path, sizeof w->tmp_path, "%s/.tmp/%s.part", s->root, rhex);
    w->fp = fopen(w->tmp_path, "wb");
    w->md = EVP_MD_CTX_new();
    if (!w->fp || !w->md || EVP_DigestInit_ex(w->md, EVP_sha256(), NULL) != 1) {
        save_abort(w);
        return NULL;
    }
    return w;
}

int save_write(save_t *w, const void *buf, size_t n) {
    w->written += n;
    if (w->written > w->store->max_size) return -1;
    if (fwrite(buf, 1, n, w->fp) != n) return -1;
    return EVP_DigestUpdate(w->md, buf, n) == 1 ? 0 : -1;
}

static int write_meta(store_t *s, const char *name, const unsigned char digest[SHA256_LEN]) {
    char path[1024], tmp[1100], hex[SHA256_HEX];
    path_of(s, ".meta", name, ".sha256", path, sizeof path);
    snprintf(tmp, sizeof tmp, "%s.new", path);
    hex_encode(digest, SHA256_LEN, hex);
    FILE *fp = fopen(tmp, "w");
    if (!fp) return -1;
    fprintf(fp, "%s\n", hex);
    if (fclose(fp) != 0) return -1;
    return rename(tmp, path);
}

int save_finish(save_t *w, const unsigned char *expected, unsigned char digest[SHA256_LEN]) {
    unsigned int len = 0;
    int rc = 0;
    if (EVP_DigestFinal_ex(w->md, digest, &len) != 1) rc = -1;
    if (fflush(w->fp) != 0 || fsync(fileno(w->fp)) != 0) rc = -1;
    fclose(w->fp);
    w->fp = NULL;
    if (rc == 0 && expected && CRYPTO_memcmp(expected, digest, SHA256_LEN) != 0) rc = -2;
    if (rc == 0) {
        char final[1024];
        path_of(w->store, NULL, w->name, NULL, final, sizeof final);
        pthread_mutex_lock(&store_lock);
        if (rename(w->tmp_path, final) != 0 || write_meta(w->store, w->name, digest) != 0) rc = -1;
        pthread_mutex_unlock(&store_lock);
    }
    if (rc != 0) unlink(w->tmp_path);
    EVP_MD_CTX_free(w->md);
    free(w);
    return rc;
}

void save_abort(save_t *w) {
    if (!w) return;
    if (w->fp) fclose(w->fp);
    unlink(w->tmp_path);
    EVP_MD_CTX_free(w->md);
    free(w);
}

/* Hash of a stored file: from its .sha256 note, or computed if the note is missing. */
static int file_digest(store_t *s, const char *name, FILE *fp, unsigned char digest[SHA256_LEN]) {
    char path[1024], hex[SHA256_HEX + 2] = {0};
    path_of(s, ".meta", name, ".sha256", path, sizeof path);
    FILE *m = fopen(path, "r");
    if (m) {
        int ok = fgets(hex, sizeof hex, m) != NULL;
        fclose(m);
        hex[strcspn(hex, "\r\n")] = '\0';
        if (ok && hex_decode(hex, digest, SHA256_LEN) == 0) return 0;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned char buf[65536];
    size_t r;
    unsigned int len;
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);
    while ((r = fread(buf, 1, sizeof buf, fp)) > 0) EVP_DigestUpdate(md, buf, r);
    EVP_DigestFinal_ex(md, digest, &len);
    EVP_MD_CTX_free(md);
    rewind(fp);
    write_meta(s, name, digest);
    return 0;
}

FILE *store_open(store_t *s, const char *name, uint64_t *size, unsigned char digest[SHA256_LEN]) {
    if (!name_is_safe(name)) return NULL;
    char path[1024];
    struct stat st;
    path_of(s, NULL, name, NULL, path, sizeof path);
    pthread_mutex_lock(&store_lock);
    FILE *fp = fopen(path, "rb");
    if (fp && (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode))) {
        fclose(fp);
        fp = NULL;
    }
    if (fp) {
        *size = (uint64_t)st.st_size;
        file_digest(s, name, fp, digest);
    }
    pthread_mutex_unlock(&store_lock);
    return fp;
}

int store_delete(store_t *s, const char *name) {
    if (!name_is_safe(name)) return -1;
    char path[1024], meta[1024];
    path_of(s, NULL, name, NULL, path, sizeof path);
    path_of(s, ".meta", name, ".sha256", meta, sizeof meta);
    pthread_mutex_lock(&store_lock);
    int rc = unlink(path);
    unlink(meta);
    pthread_mutex_unlock(&store_lock);
    return rc == 0 ? 0 : -1;
}

void json_escape(const char *in, char *out) {
    for (; *in; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            *out++ = '\\';
            *out++ = (char)c;
        } else if (c < 0x20) {
            out += sprintf(out, "\\u%04x", c);
        } else {
            *out++ = (char)c;
        }
    }
    *out = '\0';
}

char *store_list_json(store_t *s) {
    size_t cap = 4096, len = 0;
    char *out = malloc(cap);
    if (!out) return NULL;
    len += (size_t)sprintf(out, "[");
    DIR *dir = opendir(s->root);
    struct dirent *e;
    int first = 1;
    while (dir && (e = readdir(dir))) {
        if (!name_is_safe(e->d_name)) continue; /* skips ., .., .meta, .tmp and odd names */
        uint64_t size;
        unsigned char digest[SHA256_LEN];
        char path[1024], hex[SHA256_HEX], esc[SV_NAME_MAX * 6 + 1];
        struct stat st;
        path_of(s, NULL, e->d_name, NULL, path, sizeof path);
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        FILE *fp = store_open(s, e->d_name, &size, digest);
        if (!fp) continue;
        fclose(fp);
        hex_encode(digest, SHA256_LEN, hex);
        json_escape(e->d_name, esc);
        size_t need = len + strlen(esc) + 200;
        if (need > cap) {
            while (cap < need) cap *= 2;
            char *grown = realloc(out, cap);
            if (!grown) break;
            out = grown;
        }
        len += (size_t)sprintf(out + len, "%s{\"name\":\"%s\",\"size\":%llu,\"sha256\":\"%s\",\"modified\":%lld}",
                               first ? "" : ",", esc, (unsigned long long)size, hex, (long long)st.st_mtime);
        first = 0;
    }
    if (dir) closedir(dir);
    if (len + 2 > cap) out = realloc(out, len + 2);
    strcpy(out + len, "]");
    return out;
}
