# Changelog

## [2.0.0] - 2026-12-03

A rewrite of the server so that "secure" in the name is true.

### Security
- Access token for both the TCP port and the HTTP API. The old login accepted any username and password.
- TLS for the transfer port (`--tls-cert`, `--tls-key`; client `--tls`, `--ca`).
- SHA-256 checked on every upload and download; mismatched files are refused.
- Fixed path traversal in the HTTP API: a name like `../../file` could read or overwrite files outside the
  storage folder.
- Fixed a buffer overflow in the file list: it was built with `strcat` into a fixed 64 KB buffer, so a few
  hundred files overran it.
- Size limit, header limit, idle timeouts and a connection cap.
- The HTTP API listens only on `127.0.0.1` unless told otherwise.

### Changed
- New binary protocol (v2) with lengths, sizes and hashes, and a go-ahead step before upload data.
- Uploads are written to a temporary file and renamed into place when complete.
- Delete actually deletes (it used to report success and do nothing).
- One `make` builds `socketvault-server` and the `socketvault` client.
- Dashboard: token sign-in, drag-and-drop upload with progress, SHA-256 shown and checked in the browser,
  works on phones.
- Project layout: `server/` and `web/`.

### Added
- 21 end-to-end tests (including path traversal, wrong tokens, tampered and cut-off uploads, TLS and
  20 clients at once) and C unit tests; CI runs them normally and under AddressSanitizer and UBSan.
- MIT license and a security policy.

## [1.0.0] - 2026-09-29

- Computer Networks Lab project: C TCP server and client with a React dashboard.
