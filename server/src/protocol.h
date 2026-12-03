/* SocketVault transfer protocol, version 2. All integers are big-endian.
 *
 * Request
 *   magic      4  "SVT2"
 *   op         1  'U' upload, 'D' download, 'L' list, 'X' delete
 *   token_len  1, token      token_len bytes
 *   name_len   1, name       name_len bytes (empty for 'L')
 *   'U' only:  size 8, sha256 32
 *
 * Response
 *   status     1  (see below)
 *   msg_len    2, msg        human-readable message
 *
 * Upload is two steps, like HTTP's "100 Continue": the server checks the token,
 * name and size first and answers OK ("send"). Only then does the client send
 * exactly `size` bytes, and the server answers once more after checking the hash.
 * A refused upload therefore never sends the data, and the refusal always arrives.
 *
 *   'D' only, when status is OK: size 8, sha256 32, then the data
 *   'L' only, when status is OK: size 8, then that many bytes of JSON
 *
 * The receiver of a file always checks the SHA-256, so a corrupted or cut-off
 * transfer is refused instead of saved.
 */
#ifndef SV_PROTOCOL_H
#define SV_PROTOCOL_H

#include <stdint.h>

#define SV_MAGIC "SVT2"
#define SV_DEFAULT_TCP_PORT 9000
#define SV_DEFAULT_HTTP_PORT 8000

enum sv_status {
    SV_OK = 0,
    SV_BAD_REQUEST = 1,
    SV_UNAUTHORIZED = 2,
    SV_NOT_FOUND = 3,
    SV_TOO_LARGE = 4,
    SV_HASH_MISMATCH = 5,
    SV_SERVER_ERROR = 6,
};

static inline void put_u64(unsigned char *p, uint64_t v) {
    for (int i = 7; i >= 0; i--, v >>= 8) p[i] = (unsigned char)(v & 0xff);
}

static inline uint64_t get_u64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}

#endif
