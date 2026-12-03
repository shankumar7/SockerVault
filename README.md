# SocketVault

[![ci](https://github.com/shankumar7/SockerVault/actions/workflows/ci.yml/badge.svg)](https://github.com/shankumar7/SockerVault/actions/workflows/ci.yml)
![C11](https://img.shields.io/badge/C-11-00599c)
![OpenSSL](https://img.shields.io/badge/TLS-OpenSSL-721412)
![React](https://img.shields.io/badge/web-React%20%2B%20Vite-61dafb)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A file vault written in **C with raw POSIX sockets**: a TCP transfer protocol with **TLS**, an access token and
**SHA-256 integrity checks**, an HTTP API written by hand, and a React dashboard on top.

![The SocketVault dashboard listing four files with their sizes, SHA-256 hashes and download buttons](docs/vault.webp)

## What it does

- **Transfers files over its own TCP protocol** in 64 KB chunks, with a command-line client.
- **Encrypts the transfer port with TLS** (OpenSSL, TLS 1.2+), and the client checks the server's certificate.
- **Refuses anything without the access token**, on both the TCP port and the web API.
- **Checks every file with SHA-256** on the way in and on the way out. A damaged or tampered transfer is
  refused, and the stored copy is never replaced by a half-written file.
- **Serves a web dashboard** through a small HTTP/1.1 API written directly on sockets: drag-and-drop upload with
  progress, download with a hash check in the browser, delete.
- **Is attacked by its own tests:** path traversal, wrong tokens, tampered and cut-off uploads, oversized
  requests, untrusted certificates and 20 clients at once, all run under AddressSanitizer in CI.

## How it fits together

```mermaid
flowchart LR
    CLI["socketvault (C client)"] -- "SocketVault protocol v2<br/>TCP 9000, TLS" --> TCP
    Web["Dashboard (React)"] -- "HTTP API<br/>127.0.0.1:8000" --> HTTP
    subgraph Server ["socketvault-server (one C program, a thread per connection)"]
        TCP["transfer.c"] --> Store
        HTTP["http.c"] --> Store
        Store["storage.c<br/>safe names · temp file + rename · SHA-256 notes"]
    end
    Store --> Disk[("storage/")]
```

| File | What it does |
|---|---|
| [`server/src/server.c`](server/src/server.c) | Options, access token, accept loops, a thread per connection (64 at most) |
| [`server/src/transfer.c`](server/src/transfer.c) | The binary protocol on the TCP port |
| [`server/src/http.c`](server/src/http.c) | The HTTP API: request parsing, CORS, upload, download, list, delete |
| [`server/src/storage.c`](server/src/storage.c) | Name checks, atomic saves, SHA-256, listing as JSON |
| [`server/src/net.c`](server/src/net.c) | One read/write interface for plain TCP and TLS |
| [`server/src/client.c`](server/src/client.c) | The `socketvault` command |
| [`web/src/`](web/src) | The dashboard |

### The protocol

All integers are big-endian. The full description is in [`protocol.h`](server/src/protocol.h).

```
request    "SVT2" | op (U D L X) | token_len, token | name_len, name | upload: size (8), sha256 (32)
response   status (1) | msg_len (2), message
upload     server checks token, name and size and answers OK "send"   ← go-ahead, like HTTP 100-continue
           client sends exactly `size` bytes
           server hashes while writing to a temp file, compares, renames into place, answers OK or HASH_MISMATCH
download   OK | size (8) | sha256 (32) | data        client hashes while saving and discards a mismatch
```

The go-ahead step means a refused upload (wrong token, unsafe name, too large) never sends its data, and the
refusal always reaches the client instead of being lost to a connection reset.

## Run it

You need a C compiler, `make` and OpenSSL's headers (`sudo apt install build-essential libssl-dev`), plus
Node.js 20+ for the dashboard.

```bash
cd server
make
export SOCKETVAULT_TOKEN="$(openssl rand -hex 24)"   # or let the server make one and print it
./socketvault-server
```

```
SocketVault 2.0
  storage   ./storage
  transfer  0.0.0.0:9000 (plain TCP, use --tls-cert/--tls-key for encryption)
  web API   http://127.0.0.1:8000
```

### With TLS

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout key.pem -out cert.pem \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost
./socketvault-server --tls-cert cert.pem --tls-key key.pem
```

### The client

`make install` puts `socketvault` and `socketvault-server` in `/usr/local/bin` (or run `./socketvault` from
`server/`). A real session against a TLS server:

```console
$ socketvault -H localhost --ca cert.pem upload results.txt
uploaded results.txt (12 bytes)
sha256 c57cb0d156ae8c642243243365146176ee56c6c9f30b78cb905882798ff4ff9e

$ socketvault -H localhost --ca cert.pem list
          12  c57cb0d156ae  results.txt

$ socketvault -H localhost --ca cert.pem download results.txt copy.txt
downloaded results.txt -> copy.txt (12 bytes)
sha256 c57cb0d156ae8c642243243365146176ee56c6c9f30b78cb905882798ff4ff9e (verified)

$ socketvault -H localhost --ca cert.pem -t wrong-token-here list
socketvault: server says: wrong access token

$ socketvault -H localhost --tls list          # without --ca the self-signed certificate is not trusted
socketvault: TLS handshake failed (wrong certificate? try --ca)
```

The token comes from `--token` or `SOCKETVAULT_TOKEN`. Exit codes: 0 done, 1 error, 2 usage, 3 SHA-256 mismatch,
4 wrong token.

### The dashboard

```bash
cd web
npm install
npm run dev          # http://localhost:5173
```

Sign in with the server address and the access token. The token lives in the tab's session storage and is gone
when the tab closes. Set `VITE_API_URL` to point the dashboard at a server elsewhere.

<p>
  <img src="docs/signin.webp" alt="The sign-in card asking for the server address and access token" width="58%">
  <img src="docs/phone.webp" alt="The dashboard on a phone" width="22%">
</p>

### Server options

| Option | Default | |
|---|---|---|
| `-s, --storage DIR` | `./storage` | Where files are kept |
| `-p, --port N` | 9000 | TCP transfer port |
| `-b, --bind ADDR` | all interfaces | Address for the TCP port |
| `--http-port N` | 8000 | HTTP API port, `0` turns it off |
| `--http-bind ADDR` | `127.0.0.1` | Address for the HTTP API |
| `--tls-cert`, `--tls-key` | off | TLS for the TCP port |
| `--token-file FILE` | | Read the token from a file instead of `SOCKETVAULT_TOKEN` |
| `--max-size MB` | 1024 | Largest file accepted |

## Tests

```bash
cd server
make test     # C unit tests + 21 end-to-end tests against the real server
make asan     # the same under AddressSanitizer and UndefinedBehaviorSanitizer
```

The end-to-end tests ([`server/tests/test_e2e.py`](server/tests/test_e2e.py)) start real servers and try to
break them:

| Attack | Expected |
|---|---|
| `../escape.txt`, `../../etc/passwd`, `a/b`, `.hidden`, `..` over TCP | refused as unsafe, nothing written |
| `..%2Fescape.txt`, `%2e%2e`, `.meta`, `a%00b` over HTTP | 400, nothing written |
| Wrong or missing token, TCP and HTTP | refused (exit 4 / 401), nothing stored |
| Upload whose data does not match its SHA-256 | refused, stored copy untouched, no temp file left |
| Connection dropped half-way through an upload | nothing stored, no temp file left |
| File over the size limit, `Content-Length` of 99 TB, 20 KB of headers | refused (413, 431) |
| Client that does not trust the server's certificate; plain client on the TLS port | handshake fails |
| 20 uploads and 20 downloads at the same time | every file arrives intact |
| The old v1 protocol | refused |

CI also builds with `-Werror` and runs everything under the sanitizers. The C code is also clean under GCC's
static analyser (`-fanalyzer`).

## Security

What it protects against, and what it does not (the HTTP API is plain HTTP on localhost; one shared token;
no encryption at rest), is in [SECURITY.md](SECURITY.md).

## History

Version 1 was a Computer Networks Lab project (the presentations are in [`docs/slides/`](docs/slides)). Version
2 rewrote the server after a review found that the login accepted anyone, the web API allowed path traversal,
delete did nothing and there were no integrity checks. See the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE)
