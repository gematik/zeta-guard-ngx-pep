/*-
 * #%L
 * ngx_pep
 * %%
 * (C) tech@Spree GmbH, 2026, licensed for gematik GmbH
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 * #L%
 */

use std::collections::HashMap;
use std::sync::{LazyLock, OnceLock};

use anyhow::{Context, Result, anyhow, bail};
use asl::{
    AslError, Environment, SESSION_OVERHEAD, decrypt_request, encrypt_response, finish_handshake,
    initiate_handshake,
};
use async_compat::CompatExt;
use http::header::{CONNECTION, CONTENT_LENGTH};
use http::{Method, StatusCode};
use nginx_sys::ngx_cycle;
use ngx::core::Status;
use ngx::http::{HTTPStatus, HttpModuleLocationConf, HttpModuleMainConf, Request};
use ngx_tickle::RequestSpawn;
use reqwest::{Client, Url};
use tracing::{Instrument, debug, error, instrument};

use crate::capec::asl_capec;
use crate::conf::MainConfig;
use crate::error::{ToHttpResponse, ZetaAslResult};
use crate::headers::pep_forwarded_element;
use crate::ocsp_cache::ocsp_cache;
use crate::otel::{origin_only, request_span, traced_outbound, traced_request};
use crate::request_body::read_request_body;
use crate::request_ops::{InvalidRequestAddress, RequestOps};
use crate::response::{Body, Response};
use crate::security_event;
use crate::session_cache::ShmSessionCache;
use crate::{Module, ModuleCtx, SELF_URL_CV};

/// see also: https://github.com/http-rs/async-h1/blob/main/src/lib.rs#L100
static MAX_HEADERS: usize = 128;

pub(crate) static SESSION_CACHE: LazyLock<ShmSessionCache> = LazyLock::new(|| {
    let main_conf: &mut MainConfig =
        unsafe { Module::main_conf_mut(&*ngx_cycle).expect("main_conf") };
    ShmSessionCache::new(unsafe { main_conf.session_cache_zone.as_mut().expect("as_mut") })
        .expect("ShmSessionCache")
});

// we can't format the error as application/cbor when that is not acceptable → text/plain
static UNACCEPTABLE: LazyLock<Response> = LazyLock::new(|| {
    Response::new_with_body(
        HTTPStatus(406),
        "text/plain",
        "Not Acceptable: application/cbor".as_bytes().to_vec(),
    )
});

#[instrument(level = "debug", skip(request), fields(body=body.len()), err)]
async fn handle_m1(request: &mut Request, body: &[u8]) -> ZetaAslResult<Response> {
    ModuleCtx::set_is_asl(request, "handle_m1");

    if !request.acceptable("application/cbor")? {
        return Ok(UNACCEPTABLE.clone());
    }

    let ocsp_response = ocsp_cache().get_ocsp().await;

    let (handshake_state, m2) = initiate_handshake(
        SESSION_CACHE.server_config(),
        body,
        ocsp_response.as_deref(),
    )?;
    let cid: String = SESSION_CACHE.init_handshake(handshake_state).await?;

    request.ensure_header_out("ZETA-ASL-CID", &cid)?;
    debug!(cid, "new cid=\"{cid}\"");

    Ok(Response::new_with_body(
        HTTPStatus::OK,
        "application/cbor",
        m2,
    ))
}

#[instrument(level = "debug", skip(request), fields(body=body.len()), err)]
async fn handle_m3(request: &mut Request, cid: String, body: &[u8]) -> ZetaAslResult<Response> {
    ModuleCtx::set_is_asl(request, "handle_m3");

    if !request.acceptable("application/cbor")? {
        return Ok(UNACCEPTABLE.clone());
    }

    let handshake_state = SESSION_CACHE.finish_handshake(&cid).await?;

    let (session, m4) = finish_handshake(SESSION_CACHE.server_config(), handshake_state, body)?;

    SESSION_CACHE.start_session(&cid, session).await?;

    Ok(Response::new_with_body(
        HTTPStatus::OK,
        "application/cbor",
        m4,
    ))
}

// Resolve an inner request target against this PEP's own listener (base).
// Only origin-form (RFC 9112 §3.2.1: absolute-path [ "?" query ]) is accepted, and the resolved
// URL must keep the base's scheme, userinfo, host and port. The resolved URL is used as-is: it is
// never turned back into a relative reference and re-parsed — that round trip let a target like
// "/http://internal:9090/secret" resolve to http://internal:9090/secret.
fn join_path(base: Url, target: &str) -> Result<Url> {
    if !target.starts_with('/') || target.starts_with("//") {
        // the target is client-chosen (decrypted inner request): keep it out of the error (A_27260)
        bail!("inner request target is not in origin-form");
    }
    let url = base.join(target).context("parse error")?;
    // WHATWG parsing treats e.g. "/\host" or "/\t/host" as scheme-relative for http(s), which the
    // prefix check above can't see; the resolved authority must still be the base's.
    if url.scheme() != base.scheme()
        || url.username() != base.username()
        || url.password() != base.password()
        || url.host() != base.host()
        || url.port_or_known_default() != base.port_or_known_default()
    {
        bail!(
            "inner request target is not relative to {}",
            origin_only(&base)
        );
    }
    Ok(url)
}

// initialized in ngx_http_pep_init_worker, after fork
pub static ASL_CLIENT: OnceLock<Client> = OnceLock::new();

/// A host or scheme that the forwarding headers name and that cannot be part of an address is a
/// bad request of the client (CAPEC 272), as it is a DPoP error on a `pep on` location. Any other
/// failure to determine the address is an internal error.
fn address_error(err: anyhow::Error) -> AslError {
    if err.is::<InvalidRequestAddress>() {
        AslError::BadRequest(err)
    } else {
        AslError::InternalError(err)
    }
}

#[instrument(level = "debug", skip(request), fields(body=body.len()), err)]
async fn handle_subrequest(
    request: &mut Request,
    cid: String,
    body: &[u8],
) -> ZetaAslResult<Response> {
    ModuleCtx::set_is_asl(request, "handle_subrequest");

    if !request.acceptable("application/octet-stream")? {
        return Ok(UNACCEPTABLE.clone());
    }

    let asl_config = SESSION_CACHE.server_config();

    if asl_config.env == Environment::Production
        && request.get_header_in("ZETA-ASL-nonPU-Tracing").is_some()
    {
        return Err(AslError::IllegalTracing);
    }

    let session = SESSION_CACHE.continue_session(&cid).await?;
    // Check before sizing the buffer: a body shorter than the overhead would underflow here,
    // long before decrypt_request gets to reject it.
    let inner_len = body
        .len()
        .checked_sub(SESSION_OVERHEAD)
        .ok_or(AslError::BadFormat)?;
    let mut inner = ngx::collections::Vec::with_capacity_in(inner_len, request.pool());
    inner.resize(inner_len, 0u8);
    let ctr = decrypt_request(asl_config, &session, body, &mut inner)?;

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut inner_request = httparse::Request::new(&mut headers);
    let status = inner_request
        .parse(&inner)
        .context("unparseable inner request")?;
    if status.is_partial() {
        return Err(AslError::BadRequest(anyhow!("partial request")));
    }
    let header_len = status.unwrap();
    let body: Vec<u8> = inner[header_len..].into();

    let method = inner_request
        .method
        .ok_or_else(|| AslError::BadRequest(anyhow!("missing method")))?;
    let path = inner_request
        .path
        .ok_or_else(|| AslError::BadRequest(anyhow!("missing path")))?;

    let method = Method::from_bytes(method.as_bytes())
        .context("unparseable method")
        .map_err(AslError::BadRequest)?;
    // The body is relayed as the bytes after the inner head: not decoded, and framed by their
    // actual length. An inner request that announces anything else is refused. Forwarded, a
    // length the body does not have would move the point where nginx sees the next request
    // begin on the pooled loopback connection: HTTP request smuggling (CWE-444).
    for header in inner_request.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(AslError::NotImplemented(anyhow!(
                "inner request with Transfer-Encoding"
            )));
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let announced = str::from_utf8(header.value)
                .ok()
                .and_then(|value| value.trim().parse::<usize>().ok());
            if announced != Some(body.len()) {
                return Err(AslError::BadRequest(anyhow!(
                    "inner request Content-Length does not match its body"
                )));
            }
        }
    }

    let client = ASL_CLIENT
        .get()
        .ok_or_else(|| anyhow!("ASL_CLIENT not initialized"))?;

    let url = request
        .get_complex_value(unsafe { (&raw const SELF_URL_CV).as_ref().unwrap() })
        .context("SELF_URL_CV as_ref")?
        .to_str()
        .context("SELF_URL_CV: invalid utf-8")?;
    let url = join_path(Url::parse(url).context("unparseable base url")?, path)
        .map_err(|err| AslError::BadRequest(anyhow!("error resolving request target: {err}")))?;

    let is_head = method == Method::HEAD;
    let (mut subrequest, span) =
        traced_outbound!(client, method, url, "inner_request", redact_path);

    for header in inner_request.headers.iter() {
        match header.name.to_lowercase().as_str() {
            "forwarded" | "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host"
            | "x-forwarded-port" => {}
            // A_25669-01: never forward client-supplied ZETA-* headers that the PEP controls; the
            // PEP is their sole source.
            "zeta-user-info"
            | "zeta-client-data"
            | "zeta-popp-token-content"
            | "zeta-access-token-content"
            | "zeta-api-version" => {}
            // Strip any traceparent/tracestate the client baked into the
            // encrypted inner request — we want our handle_subrequest span to
            // be the parent on the loopback hop, not whatever the client set.
            "traceparent" | "tracestate" => {}
            // Marks the loopback hop for the access-log filter (misc/config/http_common.conf);
            // only the PEP may set it.
            "zeta-asl-inner" => {}
            // The client-chosen inner Host must not steer the loopback hop (e.g. nginx builds a
            // directory redirect's Location from it); it is pinned to the outer Host below.
            "host" => {}
            // stated by the HTTP client, from the body it sends
            "content-length" => {}
            // Hop-by-hop: these describe the client's connection, not the loopback one. A copied
            // `Connection: close` would discard the pooled connection after every request.
            "connection" | "keep-alive" | "proxy-connection" | "te" | "trailer" | "upgrade"
            | "expect" => {}
            _ => subrequest = subrequest.header(header.name, header.value),
        };
    }

    // The outer Host already selected this server block, so the inner request lands on the same
    // one. Without an outer Host, reqwest derives it from the loopback URL.
    if let Some(host) = request.get_header_in("host") {
        subrequest = subrequest.header("host", host);
    }

    // A_28439: emit this PEP's RFC 7239 Forwarded element.
    let forwarded = {
        let (scheme, host, port) = request.eigenurl_parts().map_err(address_error)?;
        let authority = match port {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let client_ip = request.get_client_ip().map(str::to_string);
        pep_forwarded_element(scheme, &authority, client_ip.as_deref())
    };

    subrequest = subrequest.header("forwarded", forwarded);
    subrequest = subrequest.header("zeta-asl-inner", "1");
    subrequest = subrequest.body(body);

    // reqwest's error text names the full URL, i.e. the inner path and query (A_27260)
    let (status, headers, bytes) = traced_request(subrequest, span)
        .await
        .map_err(reqwest::Error::without_url)
        .context("inner request failed")?;

    let mut response_bytes = ngx::collections::Vec::new_in(request.pool());
    let status_code = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("Unknown");

    // The loopback hop's framing ends here: the body below is complete and already decoded, so
    // its length is stated anew and hop-by-hop headers (RFC 9110 §7.6.1) are not passed on.
    let nominated: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    // RFC 9110 §8.6: no body follows, and a Content-Length is the one a body would have had
    let bodiless = is_head
        || status == StatusCode::NOT_MODIFIED
        || status == StatusCode::NO_CONTENT
        || status.is_informational();

    // status
    response_bytes.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status_code, reason).as_bytes());
    // headers
    for (name, value) in headers.iter() {
        let hop_by_hop = matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) || nominated.iter().any(|nominee| nominee == name.as_str());
        if hop_by_hop || (name == CONTENT_LENGTH && !bodiless) {
            continue;
        }
        // bytes; not necessarily utf-8
        response_bytes.extend_from_slice(name.as_str().as_bytes());
        response_bytes.extend_from_slice(b": ");
        response_bytes.extend_from_slice(value.as_bytes());
        response_bytes.extend_from_slice(b"\r\n");
    }
    if !bodiless {
        response_bytes.extend_from_slice(format!("content-length: {}\r\n", bytes.len()).as_bytes());
    }
    // end of headers
    response_bytes.extend_from_slice(b"\r\n");

    // body
    response_bytes.extend_from_slice(&bytes);

    let enc_len = response_bytes.len() + SESSION_OVERHEAD;
    let enc_ptr = request.pool().calloc(enc_len) as *mut u8;
    if enc_ptr.is_null() {
        return Err(AslError::InternalError(anyhow!("pool alloc failed")));
    }
    let enc_buf = unsafe { std::slice::from_raw_parts_mut(enc_ptr, enc_len) };
    encrypt_response(
        SESSION_CACHE.server_config(),
        &session,
        ctr,
        &response_bytes,
        enc_buf,
    )?;

    Ok(Response {
        status: HTTPStatus::OK,
        content_type: Some("application/octet-stream".to_string()),
        body: unsafe { Body::from_pool(enc_ptr, enc_len) },
        extra_headers: HashMap::new(),
    })
}

#[instrument(level = "debug", skip(request), err)]
fn handle_cert_data(request: &mut Request, path: String) -> ZetaAslResult<Response> {
    if request.method() != "GET" {
        return Ok(Response::new(HTTPStatus::NOT_ALLOWED));
    }

    let config = SESSION_CACHE.server_config();
    if !path.ends_with(&config.signed_keys.version()) {
        return Ok(Response::new(HTTPStatus::NOT_FOUND));
    }

    let cert_data = config.cert_data.to_vec()?;

    Ok(Response {
        status: HTTPStatus::OK,
        content_type: Some("application/cbor".to_string()),
        body: Body::Heap(cert_data),
        extra_headers: HashMap::new(),
    })
}

#[instrument(level = "debug", skip(request), err)]
async fn asl_handler(request: &mut Request) -> ZetaAslResult<Response> {
    let path = request.path().to_string();
    let path = path.strip_suffix("/").unwrap_or(&path);

    let is_cert_data = path.starts_with("/CertData.");
    if is_cert_data {
        return handle_cert_data(request, path.to_string());
    }
    if request.method() != "POST" {
        return Ok(Response::new(HTTPStatus::NOT_ALLOWED));
    }

    let body = match read_request_body(request).await? {
        Ok(body) => body,
        Err(status) => {
            error!(status=%status.0, "client body read failed");
            return Ok(Response::new(status));
        }
    };
    if body.is_empty() {
        return Err(AslError::BadRequest(anyhow!("empty body")));
    }

    if path == "/ASL" {
        if request
            .get_header_in("content-type")
            .filter(|ct| *ct == "application/cbor")
            .is_none()
        {
            Ok(Response::new(HTTPStatus::UNSUPPORTED_MEDIA_TYPE))
        } else {
            handle_m1(request, &body).await
        }
    } else {
        match request.get_header_in("content-type") {
            Some("application/cbor") => handle_m3(request, path.to_string(), &body).await,
            Some("application/octet-stream") => {
                handle_subrequest(request, path.to_string(), &body).await
            }
            _ => Ok(Response::new(HTTPStatus::UNSUPPORTED_MEDIA_TYPE)),
        }
    }
}

pub fn handler(request: &mut Request) -> Status {
    let config = Module::location_conf(request).expect("location_config");

    if config.asl != Some(true) {
        return Status::NGX_DECLINED;
    }

    // Content phase: when the access phase opened an upstream span for this
    // request, nest under it — that unifies pep- and asl-side spans into one
    // trace even without nginx-otel or an inbound traceparent. Otherwise
    // resolve the inbound parent as usual (request_span! also picks kind).
    let span = match ModuleCtx::upstream_otel_context(request) {
        Some(parent) => {
            let _attached = opentelemetry::Context::attach(parent);
            tracing::info_span!("asl::request", otel.kind = "internal",)
        }
        None => request_span!("asl::request", request),
    };

    if let Err(err) = request.spawn(async move |request| {
        async move {
            let response = asl_handler(request).await.inspect_err(|err| {
                if let Some(capec) = asl_capec(err) {
                    security_event::attack_detected(request, capec, err, None);
                }
            });

            match response {
                Ok(response) => {
                    response.finalize(request, Status::NGX_OK);
                    Status::NGX_OK
                }
                Err(err) => {
                    match request
                        .eigenurl_normalized()
                        .and_then(|base| Ok(err.to_http_response(base)?))
                    {
                        Ok(error_response) => {
                            error_response.finalize(request, Status::NGX_ERROR);
                            Status::NGX_ERROR
                        }
                        Err(err) => {
                            error!(%err, "error building error response");
                            HTTPStatus::INTERNAL_SERVER_ERROR.into()
                        }
                    }
                }
            }
        }
        .compat()
        .instrument(span)
        .await;
    }) {
        error!(%err, "spawn error");
        return Status::NGX_ERROR;
    }

    Status::NGX_AGAIN
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, anyhow};
    use asl::AslError;
    use reqwest::Url;

    use crate::asl::{address_error, join_path};
    use crate::capec::{Capec, asl_capec};
    use crate::request_ops::normalized_uri;

    // same shape as SELF_URL_CV
    fn base() -> Url {
        Url::parse("http://127.0.0.1:8003").expect("base url")
    }

    // A host that is no host name is the client's doing: a bad request, reported with a CAPEC.
    #[test]
    fn host_without_an_address_is_a_bad_request() {
        let err = normalized_uri("http", "pep@evil.example", Some(80), "/").expect_err("refused");
        let err = address_error(err);
        assert!(matches!(err, AslError::BadRequest(_)), "{err:?}");
        assert_eq!(Some(Capec::ProtocolManipulation), asl_capec(&err));
    }

    // Any other failure to determine the address is an internal error, not reported.
    #[test]
    fn other_address_errors_are_internal() {
        let err = address_error(anyhow!("unable to determine eigenurl from Request"));
        assert!(matches!(err, AslError::InternalError(_)), "{err:?}");
        assert_eq!(None, asl_capec(&err));
    }

    #[test]
    fn join_path_accepts_origin_form() -> Result<()> {
        for (target, want) in [
            ("/", "http://127.0.0.1:8003/"),
            ("/abs", "http://127.0.0.1:8003/abs"),
            ("/abs?q=1&r=/x", "http://127.0.0.1:8003/abs?q=1&r=/x"),
            ("/a/../b", "http://127.0.0.1:8003/b"),
        ] {
            assert_eq!(join_path(base(), target)?.as_str(), want, "{target}");
        }
        Ok(())
    }

    /// A target whose path looks like an absolute URL must stay on the base: it used to be
    /// resolved, made relative again ("http://internal:9090/secret") and re-joined into an
    /// absolute URL pointing at the host named in the path.
    #[test]
    fn join_path_absolute_url_in_path_stays_local() -> Result<()> {
        for (target, want) in [
            (
                "/http://internal:9090/secret",
                "http://127.0.0.1:8003/http://internal:9090/secret",
            ),
            (
                "/https://internal:9090/secret",
                "http://127.0.0.1:8003/https://internal:9090/secret",
            ),
            (
                "/https:evil.example/",
                "http://127.0.0.1:8003/https:evil.example/",
            ),
            (
                "/http:/internal/x",
                "http://127.0.0.1:8003/http:/internal/x",
            ),
            (
                "/file:///etc/passwd",
                "http://127.0.0.1:8003/file:///etc/passwd",
            ),
        ] {
            let url = join_path(base(), target)?;
            assert_eq!(url.as_str(), want, "{target}");
            assert_eq!(url.host_str(), Some("127.0.0.1"), "{target}");
            assert_eq!(url.port(), Some(8003), "{target}");
        }
        Ok(())
    }

    #[test]
    fn join_path_rejects_non_origin_form() {
        for target in [
            "",
            "rel",
            "*",
            "https://example.com",
            "http://127.0.0.1:8003/",
            "//example.com",
            "//127.0.0.1:8003/",
            "\\\\unc\\le",
            "file://localhost:8003/file",
            "unix:/tmp",
            // WHATWG: a backslash counts as a slash for http(s), tab/newline are stripped
            "/\\evil.example/",
            "/\t/evil.example/",
            "/\n/evil.example/",
            // same host and port, but userinfo
            "/\\user:pass@127.0.0.1:8003/",
        ] {
            assert!(
                join_path(base(), target).is_err(),
                "{target:?} → {:?}",
                join_path(base(), target)
            );
        }
    }

    #[test]
    fn join_path_errors_do_not_echo_the_target() {
        // A_27260: the error ends up in logs; the target is client-chosen
        for target in [
            "http://evil.example/secret-path?q=secret-query",
            "//evil.example/secret-path",
            "/\\evil.example/secret-path?q=secret-query",
        ] {
            let err = join_path(base(), target).unwrap_err().to_string();
            assert!(
                !err.contains("secret-path") && !err.contains("secret-query"),
                "{target:?} → {err}"
            );
        }
    }
}
