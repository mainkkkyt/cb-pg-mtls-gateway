# cb-pg-mtls-gateway

PostgreSQL-aware **mTLS gateway**: exposes an internal-only PostgreSQL over a
public TCP endpoint while restricting access to holders of a client certificate
signed by a private CA. Access is **per-person** (by certificate CN), auditable,
and fails closed.

## Why this exists

The production PostgreSQL has no public entrance (private network only). This
gateway is the controlled way to reach it from outside — **not** by reopening a
raw public DB port. Two deliberate design facts:

- **Identity is the certificate, not the IP.** Railway's public TCP proxy is a
  raw L4 relay that does **not** preserve the client's source IP (no PROXY
  protocol), so a source-IP allowlist is impossible to enforce in-container. A
  client certificate travels inside the TLS stream and *does* survive, so access
  control is keyed on the cert CN instead.
- **The CA signing key never lives here.** The gateway only holds the CA
  *certificate* (to verify clients) and its own server keypair. Minting new
  client certs happens offline with the CA private key, which is kept out of the
  gateway entirely — so a gateway compromise cannot forge client certs.

## Request flow

```
psql "sslmode=verify-full host=<proxy-domain> port=<proxy-port>
      sslrootcert=ca.crt sslcert=<person>.crt sslkey=<person>.key ..."
  → gateway: reply 'S' to Postgres SSLRequest
  → gateway: terminate TLS, REQUIRE client cert signed by our CA
  → gateway: allow only if cert CN ∈ ALLOWED_CNS   (else drop + log)
  → forward to UPSTREAM_HOST:UPSTREAM_PORT (internal PostgreSQL, read-only role)
```

## Environment variables

| Var | Required | Meaning |
|---|---|---|
| `PORT` | (Railway sets) | Listen port. Default `6432` locally. |
| `CA_CERT_B64` | yes | base64 of the CA **certificate** (verifies client certs). |
| `SERVER_CERT_B64` | yes | base64 of the gateway's server certificate (leaf). |
| `SERVER_KEY_B64` | yes | base64 of the gateway's server private key. |
| `ALLOWED_CNS` | yes | Comma-separated allowed client-cert CNs. Empty ⇒ refuse to start. |
| `UPSTREAM_HOST` | yes | Internal PostgreSQL host (e.g. `postgres.railway.internal`). |
| `UPSTREAM_PORT` | no | Default `5432`. |
| `UPSTREAM_TLS` | no | `true` to speak TLS to the upstream (internal, unverified). Default `false`. |

## Issuing a client certificate (per person)

With the CA key kept offline:

```bash
openssl ecparam -genkey -name prime256v1 -out alice.key
openssl req -new -key alice.key -subj "/CN=alice" -out alice.csr
openssl x509 -req -in alice.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 \
  -extfile <(printf "extendedKeyUsage=clientAuth") -out alice.crt
```

Then add `alice` to `ALLOWED_CNS` and redeploy. Hand `alice.key` + `alice.crt`
(+ the CA cert `ca.crt` for `sslrootcert`) to that person over a secure channel.

## Revoking a person

Remove their CN from `ALLOWED_CNS` and redeploy — effective for new connections
immediately. (Existing live sessions should also be dropped; prefer short-lived
certs for time-boxed access.) The allowlist is the fast revocation path; a full
CRL/OCSP is intentionally not required.

## Security notes

- Upstream must be a **read-only** DB role, so even a full gateway compromise
  cannot modify production data.
- CA private key is **not** an env var here; keep it offline.
- Connection audit (CN, timing) is logged to stdout.
