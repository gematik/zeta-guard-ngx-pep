<img align="right" width="250" height="47" src="docs/img/Gematik_Logo_Flag.png"/> <br/>

# Release Notes ZETA PEP

## Release 1.2.5

### fixed

- ASL: an OCSP response is stapled only if its signature and validity period verify; it was
  cached and stapled unchecked, so one substituted response broke the handshakes of verifying
  clients for up to `pep_asl_ocsp_ttl`. The responder must sign with the CA from
  `pep_asl_ca_cert` or a certificate that CA issued for OCSP signing; any other responder
  certificate must be listed in the new directive `pep_asl_ocsp_signer_cert` (CWE-347).
- A WebSocket location forwarded every `Upgrade` request, not only `websocket`. With an upstream
  that accepts another protocol (for example `h2c` on Jetty or Undertow), a client with a valid
  token got a tunnel to the upstream on which the PEP checks nothing.
  - The `$connection_upgrade` map in `common.conf` yields `upgrade` only for
    `Upgrade: websocket`, so no other upgrade is offered to the upstream.
  - `proxy_headers.conf` no longer forwards `HTTP2-Settings`.
  - Configurations with their own WebSocket locations should also reject other protocols there,
    see the example in `misc/docker/nginx.conf`:
    `if ($http_upgrade !~* "^(websocket)?$") { return 400; }`
- Log lines on stdout and in the nginx error log escape control characters and Unicode line
  separators (`\n`, `\r`, `\u{1b}`, `\u{2028}` …). A client could put a line break into a value
  that reaches an error text, such as the unsigned `kid` of an access token, and so add log
  lines of its own wording (CWE-117).

### changed

- bumps
  - nginx to 1.31.11
  - nginx-ingress 5.8.2

## Release 1.2.4

### fixed

- DPoP: a `Forwarded` or `Host` value with a path and `#:<port>` made the PEP compare the proof's
  `htu` with another address than the request's, so a proof for one path was accepted for others.
  The address is built from its parts now; a host or scheme that cannot be part of an address is
  refused (nginx's 500 page), and paths written differently (`|` or `%7C`) compare equal.

## Release 1.2.3

### fixed

- ASL (hardening, CWE-444, HTTP request smuggling): `/CertData.*` and non-`POST` requests to
  `/ASL` discard an unread request body instead of leaving it on the connection for nginx to
  parse as the next request. The PEP's own connections to nginx are not pooled on this branch,
  so a client cannot reach another client's requests through the ASL relay. The change matters
  when a front proxy or load balancer reuses its connections to the PEP for several clients.
- OpenSSL prefers the default provider for software keys; with a newer OpenSSL in the base image
  the ASL signer key could end up in the HSM provider and the PEP failed to start with
  `asl init: failed to sign ASL keys`

### changed

- Bumps:
  - rust 1.100.0
  - nginx 1.31.9 (NOTE: image ref changes from nginxinc/nginx-unprivileged to
    nginx/nginx-unprivileged due to an upstream naming scheme change)
  - nginx-ingress 5.8.0
  - headers-more-nginx-module v0.42

## Release 1.2.2

### fixed

- ASL: the inner request's `Host` header is no longer forwarded on the loopback hop; the outer
  request's `Host` is used instead. The loopback hop targets `127.0.0.1`, never follows
  redirects and never uses a proxy (with thanks to Machine Spirits UG)
- ASL: inner request targets are only accepted in origin-form (`/path?query`) and always stay on
  the PEP's own listener; a path like `/http://host/…` no longer redirects the inner request to
  that host (with thanks to Machine Spirits UG)

## Release 1.2.1

### fixed

- harden ASL subrequest target URL handling
  (with thanks to Machine Spirits UG)

## Release 1.2.0

### added

- zeta-cause: proxy handling

### changed

- Invalid access token headers (unparseable JWT) now return HTTP 401 instead of HTTP 500 (ZETAP-1003)
- Missing or unsupported `kid`/`alg` in access token header now consistently return HTTP 401
- Bumps nginx version to 1.31.1
- Bumps nginx-ingress version to 5.5
- Bumps rust version to 1.95

### fixed

- PEP now strips all client-supplied ZETA-* request headers it controls (`ZETA-User-Info`, `ZETA-Client-Data`,
  `ZETA-PoPP-Token-Content`, `ZETA-API-Version`) and overwrites them with its own values, instead of aborting with
  HTTP 500 on a conflicting value (A_25669-01)
- PEP now updates the `Forwarded` header (RFC 7239) on the upstream request with its own element
  (`by=_zetapep`/`for`/`host`/`proto`; `host` and `for` emitted as quoted-strings as required). On the plain
  proxy path any existing value is preserved and the element appended; on the ASL path a fresh element is set
  (the inner request's untrusted `Forwarded`/`X-Forwarded-*` are dropped). `for` carries the observed client IP
  (A_28440). (A_28439)

## Release 1.0.1

### added

- pep_forward_client_data config to set, default off. "zeta-client-data" upstream
  header was always set previously (A_26492-02)

### fixed

- rare deadlock and u-a-f under load-test conditions (ngx-tickle 0.2.4)

### changed

- low-level performance optimizations regarding ASL session locks, client body reading,
  tickle coaslescing (ngx-tickle)
- increased max. ASL session cache size to 100MiB

### removed

- pipelining and keep-alive in the internal http client. This hurt performance because
  it introduced locking overhead; it is faster to establish new connections in the
  ASL→internal use-case, and JWK cache didn't need it

## Release 1.0.0

### added:

- nginx-ingress build that has ossl_hsm and can use it to externalize TLS to an HSM
- popp:
    - validate actorId == access_token.sub
    - quarter-based validity can now be configured, relative validity now also takes
      duration strings like "10d"
- hsm_sim:
    - Enable brainpool curves, and remove p521. supported now:
        - Nid::X9_62_PRIME256V1 (key id suffix .p256)
        - Nid::SECP384R1 (.p384)
        - Nid::BRAINPOOL_P256R1 (.bp256)
        - Nid::BRAINPOOL_P384R1 (.bp384)
        - Nid::BRAINPOOL_P512R1 (.bp512)
- ossl_hsm:
    - support all aforementioned curves
- asl:
    - switch to openssl in ASL key generation, to enable HSM signatures via ossl_hsm
- jwk_cache:
    - can do conditional requests when the JWKS server responds with etag or
      last-modified, and respects cache-control max-age to postpone the next refresh
    - will retry once when JWKS refresh fails before removing the JWKS from the cache

### fixed

- hsm_sim:
    - shutdown hang with dead clients
- ossl_hsm:
    - reconnection issue on gRPC connection reset
- popp:
    - missing PoPP token (when required) now returns 400 Bad Request

### changed:

- dependency upgrades:
    - nginx: 1.29.8
    - ngx-tickle: 0.2.1
- jwk_cache:
    - now sets x-forwarded-for to the client IP when JWKS refreshes are triggered by
      unknown kids, to enable ip-based rate-limiting in the remote server

## Release 0.5.1

### added:

- ossl_hsm — an openssl provider that can do TLS on a HSM

## Release 0.5.0

### added:

- provide OCSP stapling for ASL
- implement no-travel enforcement
- support entity statement and signed JWKS for PoPP

### changed:

- updated to latest libcrux version for ASL crypto
- slimmed down the container image some more to decrease attack surface

### fixed:

- case-independent handling of authorization schemes

## Release 0.4.0

### added:

- openvex-based CVE management
- structured errors:
    - ZETA/high-level errors as application/json (schema: zeta-error.yaml)
    - embedded html error pages for long-form descriptions
    - pass errors on the ASL channel as application/cbor to the caller (type: ErrorResponse)
- ASL
    - certificate config (`pep_asl_*` options)
    - /CertData endpoint

### changed:

- switch to custom nginx build to not be constrained by ngx/vendored and to allow usage
  of nginxinc/nginx-unprivileged base images
- dependency upgrades, notable:
    - Rust 1.94.0
    - nginx 1.29.5
    - ngx-tickle 0.2.0
- sync JSON schemas from gematik/zeta for VSDM2-interop
    - client-data.yaml: ZETA-Client-Data upstream header
    - zeta-user-info.yaml: ZETA-User-Info upstream header
- trim unneeded dependencies from prod. images as part of ongoing CVE mitigations

## Release 0.3.0

### added:

- Implement integration test harness with code coverage measurements
  This re-uses client functionality of the purl utility, which has been extracted to the
  new client module. purl is now a subpackage in the workspace due to crate type
  requirements.

### changed:

- Ensure ZETA-API-Version header is set early, so it is always emitted in error cases
- Added default ports for ws (80) and wss (443) for url normalization (relevant for DPoP
  token verification)
- Compile against nginx 1.28.1, upgrade rust to 1.92, and use trixie-based nginx image
  (from bookworm)
- Update client code to extract AdmissionSyntax from SMC-B certificate, pass telematik-id
  to token exchange and provide client-self-assessment, client_statement, and attestation
  challenge (IT, purl)

## Release 0.2.5

### changed:

- full implementation of ASL test mode (see A_26942 and A_26943)

## Release 0.2.4

### added:

- url normalization for htu verification
- added htu verification again
- extracting userdata and clientdata from access token and passing it on to the Fachdienst

### changed:

- minor build and CI changes

## Release 0.2.3

### changed:

- removed htu verification due to problems with the test setup

## Release 0.2.2

### added:

- PoPP token verification

## Release 0.2.1

### added:

- DPoP Verification and enforcement

## Release 0.2.0

### added:

- token verification as per spec
- Passing user and client information onto the Fachdienst via headers
    - **warning** still contains some mock data
- ASL implementation
    - **warning** not ready for production use yet

## Release 0.1.3

### added:

- Prototype of the ZETA PEP added
