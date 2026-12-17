# Telemetry Reference

## Logs and Events

Security events are OpenTelemetry log records that the PEP emits when it detects something
security-relevant. A security event is identified by its **event name** (the `EventName` field
of the OTLP log record); the telemetry gateway selects and counts security events by that name.

| Event name             | Emitted when                                                    |
|------------------------|-----------------------------------------------------------------|
| `zeta.attack_detected` | a request is rejected with an error that indicates an attack    |

### Delivery

- Security events are exported **only** over OTLP (`OTEL_EXPORTER_OTLP_ENDPOINT`) to the
  telemetry gateway. They are never written to the console (nginx stdout / container log),
  since they carry client IP addresses and error details.
- They are not recorded as span events either: the trace layer does not attach them to the
  request span (`pep::request`). Other events of the request, such as the error event of a failed
  handler, still are, with their own error text.
- Without `OTEL_EXPORTER_OTLP_ENDPOINT`, or when the OTLP exporters fail to initialize, security
  events are not logged anywhere.
- All security events use the tracing target `ngx_pep::security_event`, which the OTLP exporter
  sends as the instrumentation scope name.
- The OTLP log export honors `RUST_LOG` (default `info`). Security events have severity
  `ERROR`, so they pass any filter that does not switch the PEP's logs off entirely; a directive
  such as `ngx_pep::security_event=off` suppresses them.

### Event `zeta.attack_detected`

A_25404 (attack detection, CAPEC classification) and A_25484-03 (security KPIs). Emitted once
per request that the PEP rejects with an error that maps to a CAPEC attack pattern (see below).
Errors without a mapping are not reported.

| Field                        | Value                                                                  |
|------------------------------|------------------------------------------------------------------------|
| event name                   | `zeta.attack_detected`                                                 |
| scope name                   | `ngx_pep::security_event`                                              |
| severity                     | `ERROR` (severity number 17)                                           |
| body                         | `possible attack detected: <error>`                                    |

Attributes (all strings):

| Attribute                    | Value                                                                  |
|------------------------------|------------------------------------------------------------------------|
| `attackDetection.capecId`    | CAPEC ID, e.g. `115`                                                   |
| `attackDetection.capecName`  | CAPEC name, e.g. `Authentication Bypass`                               |
| `attackDetection.detail`     | the error, same text as in the body after the prefix                   |
| `attackDetection.origin`     | always `pep`                                                           |
| `attackDetection.clientIP`   | client IP (`Forwarded` → `X-Forwarded-For` → `X-Real-IP` → socket); absent if none can be determined |
| `attackDetection.type`       | `impossible_travel` for impossible-travel rejections, absent otherwise |
| `user.roles`                 | `Versicherter`, `Leistungserbringer` or `Unbekannt`                    |

`attackDetection.type` exists because CAPEC 560 is shared by several errors: the
impossible-travel KPI counts by `type`, not by CAPEC ID. The metric
`zeta.impossible_travel_count` counts the same rejections, also split by `user.roles`.

`user.roles` is derived from the professionOID of the validated access token according to
gemSpec_OID: `oid_versicherter` → `Versicherter`; the Berufsgruppen of Tab_PKI_402 and the
care-providing institutions of Tab_PKI_403 → `Leistungserbringer`; any other professionOID,
no token, or a token whose validation failed → `Unbekannt`. The professionOID itself is not
part of the event.

The error text (`detail`, body) does not contain the request path or query; errors that
concern the request target name only the mismatching parts (A_27260).

#### Errors and their CAPEC mapping

Access phase (`pep on`), see the [error reference](../book/src/errors/index.md) for the errors
themselves:

| Error               | CAPEC | Name                               |
|---------------------|-------|------------------------------------|
| `AccessToken`       | 115   | Authentication Bypass              |
| `AccessTokenInvalid`| 115   | Authentication Bypass              |
| `PoPPMissing`       | 115   | Authentication Bypass              |
| `DPoP`              | 560   | Use of Known Domain Credentials    |
| `ImpossibleTravel`  | 560   | Use of Known Domain Credentials    |
| `RevokedSession`    | 560   | Use of Known Domain Credentials    |
| `PoPP`              | 233   | Privilege Escalation               |
| `PoPPInvalidActor`  | 21    | Exploitation of Trusted Identifiers|

`DPoP` also covers a request from whose `Forwarded`, `X-Forwarded-*` or `Host` values no URI can be
built: the host is not a host name or IP address (a path, `?`, `#`, `@`, a quote, ...), or the scheme
is not valid or unknown without a port. Any other failure to determine the request URI is an
`Internal` error.

Not reported: `Proxy`, `ProxyHeadersMissing`, `AslSessionExpired`, `Internal`.

ASL (`pep_asl on`): `DecodingError`, `BadFormat`, `DecryptionFailure`, `TranscriptError`,
`WrongEnvironment`, `NotRequest`, `UnknownKeyID`, `IllegalTracing` and `BadRequest` map to
CAPEC 272 (Protocol Manipulation). `BadRequest` also covers a request whose `Forwarded`,
`X-Forwarded-*` or `Host` values cannot form a URI (the same case as `DPoP` above). Not reported:
`MissingParameters`, `UnknownCID`, `VerificationError`, `SessionExpired`, `InternalError`.

The mapping is defined in `src/capec.rs`.

### Adding a security event

1. Add its event name as a constant in `src/security_event.rs` (prefix `zeta.`) and add it to
   `SECURITY_EVENTS`, which keeps it off the console.
2. Emit it from a function in `src/security_event.rs` with `name:` and `target: TARGET`.
3. Document it here and add an entry to `ReleaseNotes.md`.
