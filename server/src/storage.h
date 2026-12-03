/* The file store: one folder of files, with a SHA-256 kept beside each one. */
#ifndef SV_STORAGE_H
#define SV_STORAGE_H

#include <stdint.h>
#include <stdio.h>

#define SV_NAME_MAX 200
#define SHA256_LEN 32
#define SHA256_HEX (SHA256_LEN * 2 + 1)

typedef struct {
    char root[512];     /* storage folder */
    uint64_t max_size;  /* largest accepted file in bytes */
} store_t;

/* Create the folders. Returns 0 or -1. */
int store_init(store_t *s, const char *root, uint64_t max_size);

/* A name is safe when it is 1..200 characters of letters, digits, space and ._-()
 * and does not start with a dot. That rules out paths ("../x", "a/b") and hidden files. */
int name_is_safe(const char *name);

void hex_encode(const unsigned char *in, size_t n, char *out);
int hex_decode(const char *hex, unsigned char *out, size_t n);

/* Saving a file: data goes to a temporary file while it is hashed, and only replaces
 * the stored file (atomically, by rename) once its size and hash are right. */
typedef struct save save_t;
save_t *save_begin(store_t *s, const char *name);
int save_write(save_t *w, const void *buf, size_t n);
/* expected may be NULL (then any content is accepted). Returns 0, or
 * -1 on I/O error, -2 if the hash does not match. digest receives the actual hash. */
int save_finish(save_t *w, const unsigned char *expected, unsigned char digest[SHA256_LEN]);
void save_abort(save_t *w);

/* Open a stored file for reading; fills its size and hash. NULL if it does not exist. */
FILE *store_open(store_t *s, const char *name, uint64_t *size, unsigned char digest[SHA256_LEN]);

/* Returns 0, or -1 if there was no such file. */
int store_delete(store_t *s, const char *name);

/* JSON array of {name, size, sha256, modified}. Caller frees. */
char *store_list_json(store_t *s);

/* Escape a string for JSON into out (out must hold 6*len+1). */
void json_escape(const char *in, char *out);

#endif
