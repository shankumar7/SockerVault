#define _GNU_SOURCE
/* Unit tests for the storage helpers. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "storage.h"

static int failures = 0;
#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) {                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                \
        }                                                              \
    } while (0)

static void test_names(void) {
    const char *good[] = {"report.pdf", "My Photo (1).jpg", "a", "data_v2-final.tar.gz"};
    const char *bad[] = {"", ".", "..", "../etc/passwd", "a/b", "/abs", ".hidden", "back\\slash",
                         "quote\"", "new\nline", " lead", "trail ", "semi;colon", "per%cent"};
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) CHECK(name_is_safe(good[i]));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) CHECK(!name_is_safe(bad[i]));
    char longname[300];
    memset(longname, 'x', sizeof longname - 1);
    longname[200] = '\0';
    CHECK(name_is_safe(longname));
    longname[200] = 'x';
    longname[201] = '\0';
    CHECK(!name_is_safe(longname));
}

static void test_hex(void) {
    unsigned char in[3] = {0x00, 0xab, 0xff}, out[3];
    char hex[7];
    hex_encode(in, 3, hex);
    CHECK(strcmp(hex, "00abff") == 0);
    CHECK(hex_decode("00ABff", out, 3) == 0 && memcmp(in, out, 3) == 0);
    CHECK(hex_decode("00abf", out, 3) < 0);
    CHECK(hex_decode("00abzz", out, 3) < 0);
}

static void test_json_escape(void) {
    char out[64];
    json_escape("a\"b\\c\n", out);
    CHECK(strcmp(out, "a\\\"b\\\\c\\u000a") == 0);
}

static void test_save_and_hash(void) {
    char root[] = "/tmp/sv-unit-XXXXXX";
    CHECK(mkdtemp(root) != NULL);
    store_t s;
    CHECK(store_init(&s, root, 1024) == 0);
    unsigned char digest[SHA256_LEN], again[SHA256_LEN];
    char hex[SHA256_HEX];

    /* SHA-256("abc") from FIPS 180-2 */
    save_t *w = save_begin(&s, "abc.txt");
    CHECK(w && save_write(w, "abc", 3) == 0 && save_finish(w, NULL, digest) == 0);
    hex_encode(digest, SHA256_LEN, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    uint64_t size = 0;
    FILE *fp = store_open(&s, "abc.txt", &size, again);
    CHECK(fp && size == 3 && memcmp(digest, again, SHA256_LEN) == 0);
    if (fp) fclose(fp);

    /* a wrong expected hash leaves the stored file untouched */
    unsigned char wrong[SHA256_LEN] = {0};
    w = save_begin(&s, "abc.txt");
    CHECK(w && save_write(w, "xyz", 3) == 0 && save_finish(w, wrong, digest) == -2);
    fp = store_open(&s, "abc.txt", &size, again);
    char content[8] = {0};
    CHECK(fp && fread(content, 1, 7, fp) == 3 && strcmp(content, "abc") == 0);
    if (fp) fclose(fp);

    /* over the size limit */
    w = save_begin(&s, "big.bin");
    char kb[1025] = {0};
    CHECK(w && save_write(w, kb, 1025) < 0);
    save_abort(w);
    CHECK(store_open(&s, "big.bin", &size, again) == NULL);

    char *json = store_list_json(&s);
    CHECK(json && strstr(json, "\"name\":\"abc.txt\"") && !strstr(json, "big.bin") && !strstr(json, ".meta"));
    free(json);

    CHECK(store_delete(&s, "abc.txt") == 0);
    CHECK(store_delete(&s, "abc.txt") < 0);
    CHECK(store_open(&s, "../abc.txt", &size, again) == NULL);
    char cmd[80];
    snprintf(cmd, sizeof cmd, "rm -rf %s", root);
    CHECK(system(cmd) == 0);
}

int main(void) {
    test_names();
    test_hex();
    test_json_escape();
    test_save_and_hash();
    if (failures) {
        fprintf(stderr, "%d unit check(s) failed\n", failures);
        return 1;
    }
    printf("unit tests passed\n");
    return 0;
}
