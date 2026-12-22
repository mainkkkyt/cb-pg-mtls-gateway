#!/usr/bin/env python3
"""PostgreSQL-aware mTLS gateway.

Fronts an internal-only PostgreSQL over a public TCP endpoint while restricting
access by client certificate. Flow per connection:

  1. Speak the Postgres SSL negotiation (reply 'S' to SSLRequest) so a plain
     `psql "sslmode=verify-full ..."` works directly against this gateway.
  2. Terminate TLS requiring a client certificate signed by our private CA.
  3. Allow only certificates whose CN is in ALLOWED_CNS (comma-separated).
     Revoke a person by removing their CN and redeploying (fail-closed).
  4. Forward the stream to the internal PostgreSQL (use a read-only DB role so a
     gateway compromise can never write).

Identity/audit comes from the client cert CN, not the source IP (Railway's TCP
proxy does not preserve client IP). The CA *private* key is never deployed here
— only the CA certificate (to verify clients) and this gateway's own keypair.
"""
import base64
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time

SSL_REQUEST_CODE = 80877103
GSSENC_REQUEST_CODE = 80877104


def env(name, default=None, required=False):
    val = os.environ.get(name, default)
    if required and not val:
        sys.exit(f"FATAL: missing required env {name}")
    return val


def write_temp(data_b64, suffix, mode=0o600):
    raw = base64.b64decode(data_b64)
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return path


LISTEN_PORT = int(env("PORT", "6432"))
UPSTREAM_HOST = env("UPSTREAM_HOST", required=True)
UPSTREAM_PORT = int(env("UPSTREAM_PORT", "5432"))
UPSTREAM_TLS = env("UPSTREAM_TLS", "false").lower() in ("1", "true", "yes")
ALLOWED_CNS = {c.strip() for c in env("ALLOWED_CNS", "").split(",") if c.strip()}

if not ALLOWED_CNS:
    sys.exit("FATAL: ALLOWED_CNS is empty — refusing to start (fail closed)")

CA_FILE = write_temp(env("CA_CERT_B64", required=True), "-ca.crt")
SRV_CERT = write_temp(env("SERVER_CERT_B64", required=True), "-srv.crt")
SRV_KEY = write_temp(env("SERVER_KEY_B64", required=True), "-srv.key")

TLS_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS_CTX.load_cert_chain(SRV_CERT, SRV_KEY)
TLS_CTX.load_verify_locations(cafile=CA_FILE)
TLS_CTX.verify_mode = ssl.CERT_REQUIRED
TLS_CTX.minimum_version = ssl.TLSVersion.TLSv1_2


def log(*parts):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *parts, flush=True)


def recvall(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed during negotiation")
        buf += chunk
    return buf


def peer_cn(cert):
    for rdn in (cert or {}).get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                return val
    return None


def negotiate_ssl(conn):
    """Consume the client's pre-TLS negotiation; return True once SSLRequest is
    acknowledged, False if the client refuses TLS."""
    for _ in range(3):
        header = recvall(conn, 4)
        length = struct.unpack("!I", header)[0]
        if length != 8:
            return False  # StartupMessage/CancelRequest without SSL — reject
        code = struct.unpack("!I", recvall(conn, 4))[0]
        if code == SSL_REQUEST_CODE:
            conn.sendall(b"S")
            return True
        if code == GSSENC_REQUEST_CODE:
            conn.sendall(b"N")  # no GSSAPI; client will retry with SSLRequest
            continue
        return False
    return False


def connect_upstream():
    sock = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=15)
    if UPSTREAM_TLS:
        sock.sendall(struct.pack("!II", 8, SSL_REQUEST_CODE))
        if sock.recv(1) != b"S":
            sock.close()
            raise ConnectionError("upstream refused TLS")
        uctx = ssl.create_default_context()
        uctx.check_hostname = False
        uctx.verify_mode = ssl.CERT_NONE  # private network; trust Railway internal
        sock = uctx.wrap_socket(sock, server_hostname=UPSTREAM_HOST)
    return sock


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn, addr):
    edge = f"{addr[0]}:{addr[1]}"  # Railway edge, not the real client
    tls = None
    up = None
    try:
        conn.settimeout(30)
        if not negotiate_ssl(conn):
            log("reject edge=%s reason=no-ssl" % edge)
            return
        try:
            tls = TLS_CTX.wrap_socket(conn, server_side=True)
        except ssl.SSLError as exc:
            log("reject edge=%s reason=tls/clientcert err=%s" % (edge, exc))
            return
        cn = peer_cn(tls.getpeercert())
        if cn not in ALLOWED_CNS:
            log("deny edge=%s cn=%r reason=not-allowlisted" % (edge, cn))
            return
        tls.settimeout(None)
        up = connect_upstream()
        log("open edge=%s cn=%s upstream=%s:%d" % (edge, cn, UPSTREAM_HOST, UPSTREAM_PORT))
        started = time.time()
        t = threading.Thread(target=pipe, args=(up, tls), daemon=True)
        t.start()
        pipe(tls, up)
        t.join()
        log("close edge=%s cn=%s dur=%.1fs" % (edge, cn, time.time() - started))
    except Exception as exc:  # noqa: BLE001 — never let one conn kill the loop
        log("error edge=%s err=%s" % (edge, exc))
    finally:
        for s in (up, tls, conn):
            try:
                if s:
                    s.close()
            except OSError:
                pass


def main():
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::", LISTEN_PORT))
    srv.listen(128)
    log("listening port=%d upstream=%s:%d upstream_tls=%s allowlist=%d cn(s)"
        % (LISTEN_PORT, UPSTREAM_HOST, UPSTREAM_PORT, UPSTREAM_TLS, len(ALLOWED_CNS)))
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
