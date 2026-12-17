<img align="right" width="250" height="47" src="docs/img/Gematik_Logo_Flag.png"/> <br/>

# Release Notes ZETA PEP

<!--
Conventions for release notes:
- Each release is a `## Release x.y.z` section; unreleased changes go under `## Release TODO`.
- Breaking changes are listed under `### Breaking Changes`, the first subsection of a release,
  followed by `### fixed`, `### added`, `### changed`, `### removed` as needed.
- A change is breaking when a deployment or a client must act on it: configuration that is no
  longer accepted or behaves differently, changed defaults, removed directives, changed status
  codes, error codes, headers or metrics, new requirements on the HSM proxy, upstreams or
  clients. Say what breaks and what has to be done.
- A breaking change is listed only under `### Breaking Changes`, not again under fixed/added/
  changed, and without a `**BREAKING**` marker.
- This applies to releases after 2.0.1. Released notes are not migrated; older releases mark
  breaking changes inline with `**BREAKING**`.
-->

## Release 2.0.3

### Breaking Changes

- ASL: an inner request is refused if it announces a body other than the one it carries. With
  a `Transfer-Encoding` header the answer is status 501 with the new ASL error code 105
  ("not implemented"); the PEP does not decode inner bodies, and such a body used to reach
  the upstream still encoded. With a `Content-Length` that is not the length of the bytes
  after the inner head, the answer is status 400 with ASL error code 101 ("bad request");
  the header used to be dropped and the request forwarded. Clients must send the inner body
  unencoded and either state its exact length or omit `Content-Length`.
- PoPP: the `signed_jwks_uri` of the entity statement must be on the origin (scheme, host,
  port) of `pep_popp_issuer`, otherwise the key set is not fetched and a PoPP token is
  answered with status 403. Move the key set to the issuer's host or point `pep_popp_issuer`
  at its host. Redirects are no longer followed for the entity statement and the key set, so
  `pep_popp_issuer` must be the final address. (CWE-918)

### fixed

- ASL: an OCSP response is stapled only if its signature and validity period verify; it was
  cached and stapled unchecked, so one substituted response broke the handshakes of verifying
  clients for up to `pep_asl_ocsp_ttl`. The responder must sign with the CA from
  `pep_asl_ca_cert` or a certificate that CA issued for OCSP signing; any other responder
  certificate must be listed in the new directive `pep_asl_ocsp_signer_cert` (CWE-347).
- PoPP: an error for an entity statement or key set that is not a signed document no longer
  contains the response body, only its size, and neither do the `kid` of a key set nor the
  message of a header that cannot be parsed. An empty `signed_jwks_uri` is refused.
- An empty PoPP response, and a PoPP or PDP key set with a key without `kid`, are errors now
  instead of crashing the worker.
- PoPP: the cached entity statement and signed JWKS are no longer used past their signed `exp`
  (previously up to `pep_jwks_max_lifetime` plus grace).
- The ASL handshake no longer draws its server-side randomness (ephemeral ECDH key, ML-KEM
  encapsulation randomness, handshake IV) from a generator whose state nginx workers inherited
  from the master. All workers, including those restarted after a crash or reload, previously
  replayed the same random stream; the randomness now comes from the operating system.
- A PoPP token whose `actorId` differs from the `sub` of the access token no longer writes
  either value (Telematik-ID or KVNR) to the logs, traces, error response and attack-detection
  event. (A_25744, A_28960)
- The security event `zeta.attack_detected` was also recorded as a span event of the request span
  `pep::request` (`attackDetection.*`, with client IP and error text). It is now exported as an
  OTLP log record only; log record and metrics are unchanged. Other events of the request remain
  part of the trace. (A_28960, A_28964)
- ASL: the inner response no longer carries the framing of the PEP-internal hop it was read
  from. A response of unknown length (e.g. a chunked answer of the upstream) was returned with
  `Transfer-Encoding: chunked` and `Connection: keep-alive` although its body is not
  chunk-encoded, so clients that honour the header failed to read it. The inner response now
  states its body length in exactly one `Content-Length` and omits the hop-by-hop headers
  `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding` and
  `Upgrade`. Responses without a body (HEAD, 1xx, 204, 304) keep the length they came with.
- ASL: the hop-by-hop headers `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
  `Upgrade` and `Expect` of an inner request are no longer forwarded. An inner
  `Connection: close` made the PEP open a new internal connection for every request.
- The legacy WebSocket headers `Sec-WebSocket-Key1` and `Sec-WebSocket-Key2` (Hixie-76) are
  no longer forwarded to upstreams, neither from direct nor from ASL inner requests. An upstream
  on Netty read an 8-byte body for them that the request did not have and took it from the next
  client's request on the pooled connection, which then failed (CWE-444).
- `ossl_hsm`: a signature from the HSM proxy is used only if it is exactly two components of
  the key's field size, each below the curve order, and fits the buffer OpenSSL provided.
  An oversized signature was copied past that buffer and corrupted the nginx worker's memory.
- A WebSocket location forwarded every `Upgrade` request, not only `websocket`. With an upstream
  that accepts another protocol (for example `h2c` on Jetty or Undertow), a client with a valid
  token got a tunnel to the upstream on which the PEP checks nothing.
  - The `$connection_upgrade` map in `http_common.conf` yields `upgrade` only for
    `Upgrade: websocket`, so no other upgrade is offered to the upstream.
  - `proxy_headers.conf` no longer forwards `HTTP2-Settings`.
  - Configurations with their own WebSocket locations should also reject other protocols there,
    see the example in `misc/docker/nginx.conf`:
    `if ($http_upgrade !~* "^(websocket)?$") { return 400; }`
- Log records on stdout and the `attackDetection.detail` of the security event escape control
  characters and Unicode line separators (`\n`, `\r`, `\u{1b}`, `\u{2028}` …). A client could put
  a line break into a value that reaches an error text, such as the unsigned `kid` of an access
  token, and so add log records of its own wording (CWE-117).

### changed

- bumps
  - nginx to 1.31.11
  - nginx-ingress to 5.8.2

## Release 2.0.2

### NOTE
- The image must be rolled out before, or together with, a chart that uses `$log_access`

### Breaking Changes

- Attack-detection logs are OpenTelemetry log records with the event name
  `zeta.attack_detected` and are exported over OTLP to the telemetry gateway only;
  they are no longer written to the console (stdout). Without `OTEL_EXPORTER_OTLP_ENDPOINT`, or
  when the OTLP exporters fail to initialise, they are not logged at all. Their instrumentation
  scope is now `ngx_pep::security_event` (previously `ngx_pep::pep` or `ngx_pep::asl`); body and
  attributes are unchanged. Deployments that collect them from the container log, or select them
  by scope, must take them from the telemetry gateway and select them by event name instead. All
  other logs still go to stdout. See `docs/reference/Telemetry.md`. (A_25746)
- The 500 errors of the PEP (`Proxy`, `ProxyHeadersMissing`, `Internal`) no longer carry the
  header `zeta-error-origin: pep`, which is reserved for PEP errors with status 401 or 403
  (A_29851). Clients that took the header as the sign of any PEP error must use the status
  as well, or the `error` field of the JSON body.

### fixed

- DPoP: a `Forwarded` or `Host` value with a path and `#:<port>` made the PEP compare the proof's
  `htu` with another address than the request's, so a proof for one path was accepted for others.
  The address is built from its parts now; a host or scheme that cannot be part of an address is
  refused (nginx's 500 page), and paths written differently (`|` or `%7C`) compare equal.
- ASL (CWE-444, HTTP request smuggling):
  `/CertData.*` and non-`POST` requests to `/ASL` discard an unread request body instead of
  leaving it on the connection for nginx to parse as the next request — on the connections the
  PEP pools between ASL clients, that let one client plant a request ahead of another's.
- ASL (CWE-444, HTTP request smuggling): the relay no longer copies the
  `Content-Length` and `Transfer-Encoding` of an inner request to the loopback hop but frames it
  from the body it sends. An inner request announcing a body it doesn't carry used to go out
  with a length and no body, and nginx took the announced bytes from the next request on the
  pooled connection.
- Privacy-compliant logging (A_25744): the block list no longer logs session ids (log
  messages and span fields), an unparsable `birthdate` claim is no longer logged
- ASL: the path and query of a decrypted inner request no longer appear in telemetry (A_27260).
  The `inner_request` span and the errors of a failed inner request name only scheme, host and
  port, and the loopback hop is not written to the access log: the PEP marks it with
  `zeta-asl-inner: 1`, `$log_access` (`http_common.conf`) is `0` for it, and `access_log` skips
  it. Own `access_log` directives need `if=$log_access`. The marker is not forwarded upstream.
- ASL: responses that did not fit the socket send buffer in one write were cut off and the
  connection closed; they are sent completely now (ANFTI2-1105)
- JWKS: the `Host` and `X-Forwarded-*` headers of the public issuer are sent only with a JWKS
  request to a URI under `pep_pdp_url`, no longer to a `jwks_uri` on another host
- `htu invalid` (DPoP) and the inner-target checks no longer name the path in their errors, which
  end up in attack-detection logs. nginx's `error_log` still names the full target; the Helm
  chart masks it before export

### changed

- Traces: the PEP's function-level spans are debug level now and no longer exported by default.
  Their attributes are the function arguments, which include client IP addresses and token
  subjects. Still exported: the request spans (`pep::request`, `asl::request`),
  `upstream`, `zeta_cause::header_filter` and the outbound client spans. The default of
  `RUST_TRACE` changed from `info,ngx_pep=debug` to `info`; set `RUST_TRACE=info,ngx_pep=debug`
  to get the previous spans back for troubleshooting.
- A PoPP token without `actorId` is answered with 403 instead of 500
- Bumps (CVE-2026-123633, CVE-2026-123007):
  - rust 1.100.0
  - nginx 1.31.9 (NOTE: image ref changes from nginxinc/nginx-unprivileged to
    nginx/nginx-unprivileged due to an upstream naming scheme change)
  - nginx-ingress 5.8.0
  - headers-more-nginx-module v0.42
- ASL: `asl.conf` no longer sets `client_max_body_size 1m`; `/ASL` takes the limit from the
  http/server level (nginx default: 1m; ANFTI2-1103)

## Release 2.0.1

### fixed

- ASL: a full session cache no longer answers new handshakes with HTTP 500 (`ngx_slab_alloc()
  failed: no memory`). Unfinished handshakes now expire (`pep_asl_handshake_ttl`, default 5m,
  previously never), expired entries are cleaned up at least every 10s without holding the
  write lock for a full scan, and a failing insert drops expired entries, tops up with the
  oldest live ones (handshakes before sessions) and retries. The scan for that runs under the
  read lock, removal happens in small chunks.

- ASL: a request for a cid that is not (or no longer) in the session cache, e.g. after cleanup
  or eviction, is answered with `403`/error code 9 `unknown CID` (gemSpec_Krypt A_26924)
  instead of `500`/102 `internal error: missing`, so clients know to run a new handshake. This
  applies to established sessions as well as to the handshake (M3); an expired handshake is
  answered the same way. Clients matching on error code 102 for this case need to be adapted.

- ASL: an M3 carrying the cid of an established session no longer deletes that session.

- DSA-6572-1: the compromised emSign (eMudhra) root CAs are now explicitly
  distrusted in the `pep` and `nginx-ingress` runtime images (ca-certificates is
  upgraded and the emSign roots are removed from the system trust store)
- ASL: the inner request's `Host` header is no longer forwarded on the loopback hop; the outer
  request's `Host` is used instead. The loopback hop targets `127.0.0.1` and never uses a
  proxy (with thanks to Machine Spirits UG)
- ASL: inner request targets are only accepted in origin-form (`/path?query`) and always stay on
  the PEP's own listener; a path like `/http://host/…` no longer redirects the inner request to
  that host (with thanks to Machine Spirits UG)
- PDP/PoPP key cache: fetched keys and discovery documents are used for at most
  `pep_jwks_max_lifetime` (default `24h`) before they are fetched again in full, without
  `If-None-Match`/`If-Modified-Since`. Previously the response's `Cache-Control: max-age`
  alone decided, and every `304` renewed it, so a key set accepted once with a long `max-age`
  and the server's current `ETag` stayed in use until the next restart. Cached keys are also
  dropped when discovery names a different `jwks_uri` than the one they were fetched from, a
  `304` to an unconditional request is treated as a failed fetch, and an oversized `max-age`
  can no longer overflow the grace-period calculation. The cache is held per worker
  process; `nginx -s reload` replaces the workers and thereby purges it

- DSA-6572-1: the compromised emSign (eMudhra) root CAs are now explicitly
distrusted in the `pep` and `nginx-ingress` runtime images (ca-certificates is
upgraded and the emSign roots are removed from the system trust store)
- ASL: the inner request's `Host` header is no longer forwarded on the loopback hop; the outer
  request's `Host` is used instead. The loopback hop targets `127.0.0.1` and never uses a
  proxy (with thanks to Machine Spirits UG)
- ASL: inner request targets are only accepted in origin-form (`/path?query`) and always stay on
  the PEP's own listener; a path like `/http://host/…` no longer redirects the inner request to
  that host (with thanks to Machine Spirits UG)
- **BREAKING** `ossl_hsm`: the provider honours the scheme of `HSM_PROXY_ADDR`. Previously
  every address was dialed in plaintext, `https://` included. `https://` now connects with
  TLS and verifies the proxy's certificate against the configured host name, using the system
  trust store or the CA file named by the new `HSM_PROXY_CA`. `http://` (or no scheme) is only
  accepted for a loopback address; for any other address the provider fails to initialise and
  nginx, when configured with a `store:hsm:` key, does not start.
  `HSM_PROXY_ALLOW_PLAINTEXT=1` restores plaintext to a remote address, for local testing or
  when the link is secured by other means such as a service mesh, and logs a warning at every
  start. A `SignResponse` whose `key_id` is empty or differs from the requested one is
  rejected; HSM proxy implementations must return the `key_id` they signed with. Deployments that configured `https://` need a proxy that
  actually serves TLS; deployments that configured `http://host` must switch to `https://`
  (with thanks to Machine Spirits UG)


### added

- `hsm_sim`: optional TLS. `--tls-cert`/`--tls-key` serve TLS on `--listen`,
  `--tls-client-ca` additionally demands a client certificate (mTLS), and `--plaintext-listen`
  opens a second, plaintext listener for clients without TLS support. All four can be set
  through `HSM_SIM_TLS_CERT`, `HSM_SIM_TLS_KEY`, `HSM_SIM_TLS_CLIENT_CA` and
  `HSM_SIM_PLAINTEXT_LISTEN`. Without them the simulator serves plaintext as before.
- `ossl_hsm`: the provider can authenticate to the HSM proxy with a client certificate
  (mTLS, A_28830). `HSM_PROXY_CLIENT_CERT` and `HSM_PROXY_CLIENT_KEY` name PEM files with the
  certificate (chain) and its private key; they are read once at start and require an
  `https://` address.
- Security KPI for impossible travel (A_25484-03): the "possible attack detected"
  log of an impossible-travel rejection now carries `attackDetection.type="impossible_travel"`
  (CAPEC 560 is shared with other errors), next to `user.roles` (see below) as the breakdown by
  user role. The metric `zeta.impossible_travel_count` gets the attribute `user.roles` with the
  same values. Country and location data are not part of this change.
- A_25484-03: attack-detection logs (`possible attack detected: …`, carrying
  `attackDetection.capecId`) have the new attribute `user.roles` with the value
  `Versicherter`, `Leistungserbringer` or `Unbekannt`, so the security KPIs can be
  broken down by user role. The role is derived from the professionOID of the validated access
  token according to gemSpec_OID: `oid_versicherter` → `Versicherter`; the Berufsgruppen of
  Tab_PKI_402 and the care-providing institutions of Tab_PKI_403 (Praxen, Krankenhäuser,
  Apotheken, Rettungsdienst, Pflege, Heil- und Hilfsmittel, …) → `Leistungserbringer`; any
  other professionOID (e.g. Kostenträger, Leistungserbringerorganisationen, gematik, technical
  roles) → `Unbekannt`. Without a token, or when its validation failed, it is `Unbekannt`
  as well. The professionOID itself is not logged.
- directives `pep_asl_session_cache_size` (default 100m, min 1m, max 16g), `pep_asl_session_ttl`
  (default 24h, capped at the 24h of the ASL protocol) and `pep_asl_handshake_ttl` (default 5m).
  The cache is per pod. TTL changes apply on reload. The ASL certificates, roots and testing
  flag are read when the zone is created: a reload keeps the zone, its sessions and these
  settings, unless the size changed, in which case it starts over with an empty cache.
- metrics `zeta.asl.sessions.handshaking` (part of `sessions.active`),
  `zeta.asl.session_cache.used`/`.size` (bytes), `zeta.asl.session_cache.alloc_failures` and
  `.evictions`; alert on any increase of `alloc_failures`.

### changed

- metric `zeta.asl.sessions.active` keeps its meaning (handshakes + sessions), but is an O(1)
  counter now.
- Helm chart (separate repo): pass the new directives through as values.
- Before performance runs, restart the PEP pod to start with an empty session cache.

## Release 2.0.0

### fixed

- **BREAKING** `ZETA-User-Info.birthdate` is taken from the access token's `birthdate` claim
  (A_26973-03), which the authorization server forwards from the sectoral IDP's id_token when
  the insured person consented. Without the claim the field is absent; a value that is no
  `YYYY-MM-DD` date is dropped with a warning. The interim fixed date (ANFTI2-922) and its
  directive `pep_user_info_birthdate` are removed — nginx no longer starts with a
  configuration that still sets it.
- ASL: don't panic on short M3
- purl and load_dispenser add nonce in dpop-token for token exchange
- in `pep_require_popp off` locations, `popp` headers are now also verfied and forwaded
  as `ZETA-PoPP-Token-Content` if present, given a `pep_popp_issuer` is configured.
- `pep_forward_client_data` set at `http`/`server` level is now inherited by locations
- ASL: session requests shorter than the session overhead are rejected (`BadFormat`)
  instead of underflowing
- ASL: redirects on inner responses are never followed

### changed

- A_25669-01: sensitive headers (authorization, dpop, popp) are no longer forwarded to
  upstreams. This can be disabled, by setting corresponding variables either globally in
  the server block, or on a per-location basis (before `include proxy_headers.conf;`):
  before :
  ```nginx.conf
    http {
        server {
            set $zeta_strip_authorization 0;
            set $zeta_strip_dpop 0;
            set $zeta_strip_popp 0;

            location / {
                set $zeta_strip_authorization 0;
                set $zeta_strip_dpop 0;
                set $zeta_strip_popp 0;

                include proxy_headers.conf;

                proxy_pass "http://…/";
            }
        }
    }
  ```

- A_29850: PoPP errors (`PoPPMissing` 400, `PoPP` and `PoPPInvalidActor` 403) no longer carry
  the header `zeta-error-origin: pep`. They are addressed to the caller, who supplies the PoPP
  token, so the ZETA-Client hands them on instead of re-authenticating.
- ASL: an expired session returns the distinct error `AslSessionExpired`, so the client can
  re-handshake and retry
- Bumps nginx version to 1.31.7
- Bumps nginx-ingress version to 5.7.0
- Bumps rust version to 1.99.1

### added

- A_25669-01: optional `ZETA-Access-Token-Content` upstream header with the full,
  Base64-URL encoded JSON payload of the validated access token
  (`pep_forward_access_token_content on|off`, default off).
- `pep_pdp_url`: optional internal base URL for OIDC discovery and the JWKS fetch.
  `pep_pdp_issuer` stays the trust identity (the expected `iss`), so the PDP can be
  reached over an in-cluster address while tokens keep carrying the public issuer.
  The `jwks_uri` advertised by discovery is rewritten from the issuer prefix onto
  `pep_pdp_url`; a `jwks_uri` outside the issuer is fetched as advertised and logged.
  Unset (default) keeps the previous behaviour.

## Release 1.3.7

### fixed

- DPoP: a `Forwarded` or `Host` value with a path and `#:<port>` made the PEP compare the proof's
  `htu` with another address than the request's, so a proof for one path was accepted for others.
  The address is built from its parts now; a host or scheme that cannot be part of an address is
  refused (nginx's 500 page), and paths written differently (`|` or `%7C`) compare equal.

## Release 1.3.6

### fixed

- ASL (CWE-444, HTTP request smuggling):
  `/CertData.*` and non-`POST` requests to `/ASL` discard an unread request body instead of
  leaving it on the connection for nginx to parse as the next request — on the connections the
  PEP pools between ASL clients, that let one client plant a request ahead of another's.
- ASL (CWE-444, HTTP request smuggling): the relay no longer copies the
  `Content-Length` and `Transfer-Encoding` of an inner request to the loopback hop but frames it
  from the body it sends. An inner request announcing a body it doesn't carry used to go out
  with a length and no body, and nginx took the announced bytes from the next request on the
  pooled connection.
- Bumps:
  - rust 1.100.0
  - nginx 1.31.9 (NOTE: image ref changes from nginxinc/nginx-unprivileged to
    nginx/nginx-unprivileged due to an upstream naming scheme change)
  - nginx-ingress 5.8.0
  - headers-more-nginx-module v0.42

## Release 1.3.5

### fixed

- ASL: don't panic on short M3
- ASL: session requests shorter than the session overhead are rejected (`BadFormat`)
  instead of underflowing. Resolves ANFTI2-968
- response with 403 instead of 500 on requests with missing actorId
- ASL: a full session cache no longer answers new handshakes with HTTP 500 (`ngx_slab_alloc()
  failed: no memory`). Unfinished handshakes now expire (`pep_asl_handshake_ttl`, default 5m,
  previously never), expired entries are cleaned up at least every 10s without holding the
  write lock for a full scan, and a failing insert drops expired entries, tops up with the
  oldest live ones (handshakes before sessions) and retries. The scan for that runs under the
  read lock, removal happens in small chunks.
- ASL: an M3 carrying the cid of an established session no longer deletes that session.
- DSA-6572-1: the compromised emSign (eMudhra) root CAs are now explicitly
  distrusted in the `pep` and `nginx-ingress` runtime images (ca-certificates is
  upgraded and the emSign roots are removed from the system trust store)
- **BREAKING** `ossl_hsm`: the provider honours the scheme of `HSM_PROXY_ADDR`. Previously
  every address was dialed in plaintext, `https://` included. `https://` now connects with
  TLS and verifies the proxy's certificate against the configured host name, using the system
  trust store or the CA file named by the new `HSM_PROXY_CA`. `http://` (or no scheme) is only
  accepted for a loopback address; for any other address the provider fails to initialise and
  nginx, when configured with a `store:hsm:` key, does not start.
  `HSM_PROXY_ALLOW_PLAINTEXT=1` restores plaintext to a remote address, for local testing or
  when the link is secured by other means such as a service mesh, and logs a warning at every
  start. A `SignResponse` whose `key_id` is empty or differs from the requested one is
  rejected; HSM proxy implementations must return the `key_id` they signed with. Deployments that configured `https://` need a proxy that
  actually serves TLS; deployments that configured `http://host` must switch to `https://`
  (with thanks to Machine Spirits UG)
- PDP/PoPP key cache: fetched keys and discovery documents are used for at most
  `pep_jwks_max_lifetime` (default `24h`) before they are fetched again in full, without
  `If-None-Match`/`If-Modified-Since`. Previously the response's `Cache-Control: max-age`
  alone decided, and every `304` renewed it, so a key set accepted once with a long `max-age`
  and the server's current `ETag` stayed in use until the next restart. Cached keys are also
  dropped when discovery names a different `jwks_uri` than the one they were fetched from, a
  `304` to an unconditional request is treated as a failed fetch, and an oversized `max-age`
  can no longer overflow the grace-period calculation. The cache is held per worker
  process; `nginx -s reload` replaces the workers and thereby purges it

### added

- `pep_pdp_url`: optional internal base URL for OIDC discovery and the JWKS fetch.
  `pep_pdp_issuer` stays the trust identity (the expected `iss`), so the PDP can be
  reached over an in-cluster address while tokens keep carrying the public issuer.
  The `jwks_uri` advertised by discovery is rewritten from the issuer prefix onto
  `pep_pdp_url`; a `jwks_uri` outside the issuer is fetched as advertised and logged.
  Unset (default) keeps the previous behaviour. Resolves ANFTI2-477
- directives `pep_asl_session_cache_size` (default 100m, min 1m, max 16g), `pep_asl_session_ttl`
  (default 24h, capped at the 24h of the ASL protocol) and `pep_asl_handshake_ttl` (default 5m).
  The cache is per pod. TTL changes apply on reload. The ASL certificates, roots and testing
  flag are read when the zone is created: a reload keeps the zone, its sessions and these
  settings, unless the size changed, in which case it starts over with an empty cache.
- metrics `zeta.asl.sessions.handshaking` (part of `sessions.active`),
  `zeta.asl.session_cache.used`/`.size` (bytes), `zeta.asl.session_cache.alloc_failures` and
  `.evictions`; alert on any increase of `alloc_failures`.

### changed

- A_29850: PoPP errors (`PoPPMissing` 400, `PoPP` and `PoPPInvalidActor` 403) no longer carry
  the header `zeta-error-origin: pep`. They are addressed to the caller, who supplies the PoPP
  token, so the ZETA-Client hands them on instead of re-authenticating. Resolves ANFTI2-891
- ASL: a request for a cid that is not (or no longer) in the session cache, e.g. after cleanup
  or eviction, is answered with `403`/error code 9 `unknown CID` (gemSpec_Krypt A_26924)
  instead of `500`/102 `internal error: missing`, so clients know to run a new handshake. This
  applies to established sessions as well as to the handshake (M3); an expired handshake is
  answered the same way. Clients matching on error code 102 for this case need to be adapted.
- metric `zeta.asl.sessions.active` keeps its meaning (handshakes + sessions), but is an O(1)
  counter now.
- Before performance runs, restart the PEP pod to start with an empty session cache.
- Bumps nginx version to 1.31.7
- Bumps nginx-ingress version to 5.7.0
- Bumps rust version to 1.99.1
- `hsm_sim`: optional TLS. `--tls-cert`/`--tls-key` serve TLS on `--listen`,
  `--tls-client-ca` additionally demands a client certificate (mTLS), and `--plaintext-listen`
  opens a second, plaintext listener for clients without TLS support. All four can be set
  through `HSM_SIM_TLS_CERT`, `HSM_SIM_TLS_KEY`, `HSM_SIM_TLS_CLIENT_CA` and
  `HSM_SIM_PLAINTEXT_LISTEN`. Without them the simulator serves plaintext as before.
- `ossl_hsm`: the provider can authenticate to the HSM proxy with a client certificate
  (mTLS, A_28830). `HSM_PROXY_CLIENT_CERT` and `HSM_PROXY_CLIENT_KEY` name PEM files with the
  certificate (chain) and its private key; they are read once at start and require an
  `https://` address.

## Release 1.3.4

### fixed

- ASL: redirects on inner responses are never followed, but passed to the client as-is
- ASL: the inner request's `Host` header is no longer forwarded on the loopback hop; the outer
  request's `Host` is used instead (with thanks to Machine Spirits UG)
- ASL: inner request targets are only accepted in origin-form (`/path?query`) and always stay on
  the PEP's own listener; a path like `/http://host/…` no longer redirects the inner request to
  that host (with thanks to Machine Spirits UG)

## Release 1.3.3

### fixed

- harden ASL subrequest target URL handling
  (with thanks to Machine Spirits UG)

## Release 1.3.2

### added

- `ZETA-User-Info` carries a `birthdate` field for insurant tokens (ANFTI2-922 / A_27558):
  DiPag rejects insurant requests without it, but no PDP claim carries a birthdate yet.
  **Interim solution** — for tokens with professionOID `1.2.276.0.76.4.49` (Versicherte) the
  PEP emits the fixed date `1900-01-01`, overridable per environment with
  `pep_user_info_birthdate <YYYY-MM-DD>;` (http level); other client types (SMC-B/LEI) get
  no `birthdate`. An invalid value aborts the nginx start. To be replaced by the real claim
  once the authorization server forwards the sectoral IDP's `birthdate`.

### changed

- Configuration errors now name the offending directive: `conf_handler!` printed the literal
  `` `$name` `` instead of substituting it, so every misconfiguration logged
  ``nginx: [emerg] `$name`: …``. The handler messages lost the directive name they used to
  repeat, and the `on`/`off` and seconds-valued directives now report a consistent
  ``expected `on` or `off`, got "maybe"`` / `invalid seconds value "abc"`.
- `pep_asl_ocsp` with an unparseable responder URL used to panic (`unparseable pep_asl_ocsp`)
  and abort the nginx start; it now fails as a regular `[emerg]` naming the directive.

## Release 1.3.0

### fixed

- DPoP proofs whose embedded `jwk` omits the optional `alg`/`kid`/`use` members are now accepted;
  previously a missing `jwk` `alg` was rejected with HTTP 401. An explicit `jwk` `alg` other than
  `ES256` is still rejected.
- ASL subrequest now sets `Forwarded.for`; the client ip is determined by the same
  mechanism as elsewhere (forwarded → x-forwarded-for → x-real-ip → socket addr)

### added

- Session revocation: with `pep_revocation_url` set, the PEP reports the
  offending access token to the PDP when it detects an impossible-travel violation
  (`ip_address` claim != client ip), and subscribes to the PDP's block list as
  server-sent events — the connect delivers a snapshot, so a reconnect is also the
  reconciliation. Blocked session ids live in a shared memory zone, so every worker
  enforces what one of them learned; requests presenting a blocked `sid` are rejected
  with `401` / `RevokedSession`.
- Metrics for the above: `zeta.session.blocked_count` (sessions added to the block
  list — **replicated across pods, query with `max`, never `sum`**),
  `zeta.blocked_request_count` and `zeta.impossible_travel_count` (both per-request,
  so `sum` is correct).
- Implement otel traces,logs,metrics.
  W3C context is used to re-parent inner ASL requests, and forward tracecontext upstream.
  Metrics only cover items that could not be determined from spanmetrics already (e.g.
  upstream time histogram, /ASL→inner timings, etc.).
- if the validation fails, then a header zeta-error-origin: pep is returned.
  A missing header does not imply an error in the service (Fachdienst).
- logging indications of possible attacks. This logs are enriched with capec categorization. (A_25404)

### changed

- Bumps nginx version to 1.31.3
- Bumps nginx-ingress version to 5.5.4
- Bumps rust version to 1.97.1
- Bumps headers more to 0.40
- To fulfill A_25669-01 the authorization, dpop and popp headers are forwarded 
  to the upstream and not overridden by PEP. In future versions this will be configurable.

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

- Invalid access token headers (unparseable JWT) now return HTTP 401 instead of HTTP 500
- Missing or unsupported `kid`/`alg` in access token header now consistently return HTTP 401
- Bumps nginx version to 1.31.2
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
