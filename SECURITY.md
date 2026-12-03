# Security

## What SocketVault protects against

- **Strangers:** every request needs the access token. Tokens are compared in constant time.
- **Eavesdroppers on the transfer port:** with `--tls-cert` and `--tls-key`, the TCP port uses TLS 1.2 or newer,
  and the client checks the certificate (`--ca` for a self-signed one).
- **Damaged or tampered files:** both directions carry a SHA-256. A file whose hash does not match is refused
  and never replaces the stored copy.
- **Path tricks:** names are limited to letters, digits, spaces and `._-()` and may not start with a dot, so
  `../`, absolute paths and hidden files are impossible.
- **Half-written files:** uploads go to a temporary file and are renamed into place only when complete.
- **Resource abuse:** a size limit (`--max-size`), a 16 KB limit on HTTP headers, 30-second idle timeouts and
  at most 64 connections at once.

## What it does not do

- The **HTTP API is plain HTTP** and listens on `127.0.0.1` by default. To reach it from other machines, put it
  behind a reverse proxy with HTTPS (Caddy, nginx) rather than opening port 8000.
- There is **one shared token**, not user accounts.
- Files are **not encrypted at rest**: anyone with access to the storage folder can read them.

## Reporting a problem

Please open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue.
