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
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::header::{AUTHORIZATION, FORWARDED, HOST, UPGRADE};
use http::{HeaderValue, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Bytes, Frame};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ngx_pep::client::token_dispenser::Tokens;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, lookup_host};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Echo {
    pub method: String,
    pub uri: String,
    pub headers: HashMap<String, String>,
}

fn echo_response(req: &Request<hyper::body::Incoming>) -> Result<Echo> {
    let mut headers = HashMap::new();
    for (h, v) in req.headers() {
        // repeated headers are joined (RFC 9110 5.3), so tests see every value
        headers
            .entry(h.to_string())
            .and_modify(|joined: &mut String| {
                joined.push_str(", ");
                joined.push_str(v.to_str().unwrap_or_default());
            })
            .or_insert(v.to_str()?.to_string());
    }
    Ok(Echo {
        method: req.method().to_string(),
        uri: req.uri().to_string(),
        headers,
    })
}

// echo protocol (server-side): rx 1 u8 → tx 1 u8 → close
async fn echo_ws_io(upgraded: Upgraded) -> Result<()> {
    let mut upgraded = TokioIo::new(upgraded);
    let mut buf = vec![0; 1];
    upgraded.read_exact(&mut buf).await?;

    upgraded.write_all(&buf).await?;
    Ok(())
}

// tunnel echo (server-side): rx HTTP/1.1 request → tx Echo JSON as HTTP response
async fn tunnel_http_echo_io(upgraded: Upgraded) -> Result<()> {
    let io = TokioIo::new(upgraded);
    let mut reader = BufReader::new(io);

    let mut request_line = String::new();
    reader.read_line(&mut request_line).await?;
    let mut parts = request_line.trim().splitn(3, ' ');
    let method = parts.next().unwrap_or("").to_string();
    let uri = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let trimmed = line.trim_end_matches('\n').trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers
                .entry(name.trim().to_lowercase())
                .and_modify(|joined: &mut String| {
                    joined.push_str(", ");
                    joined.push_str(value.trim());
                })
                .or_insert(value.trim().to_string());
        }
    }

    let echo = Echo {
        method,
        uri,
        headers,
    };
    let body = serde_json::to_string(&echo)?;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    reader.get_mut().write_all(response.as_bytes()).await?;
    Ok(())
}

// echo protocol (client-side): tx 1 u8 → rx 1 u8 → close
async fn echo_ws_client_io(upgraded: Upgraded, msg: u8) -> Result<u8> {
    let buf = msg.to_le_bytes();
    let mut upgraded = TokioIo::new(upgraded);
    upgraded.write_all(&buf).await?;

    let mut buf = Vec::new();
    upgraded.read_to_end(&mut buf).await?;
    assert!(buf.len() == 1);
    let response: u8 = u8::from_le(buf[0]);

    Ok(response)
}

// TCP connect, HTTP/1.1 handshake, send upgrade request
async fn send_upgrade_request(
    tokens: &Tokens,
    uri: &Uri,
    upgrade_token: &str,
    extra_headers: &[(&str, &str)],
) -> Result<Response<hyper::body::Incoming>> {
    let host = uri.host().context("host")?;
    let port = uri.port_u16().context("port")?;
    let hostport = format!("{host}:{port}");
    let paq = uri.path_and_query().map(|paq| paq.as_str()).unwrap_or("/");

    let mut builder = Request::builder()
        .header(HOST, &hostport)
        .uri(paq)
        .header(
            FORWARDED,
            format!("for=\"{}\"", tokens.access_token_data.claims.ip_address),
        )
        .header(UPGRADE, upgrade_token)
        .header(AUTHORIZATION, format!("DPoP {}", tokens.access_token))
        .header("dpop", tokens.valid_dpop_proof("GET", &uri.to_string())?);

    for &(name, value) in extra_headers {
        builder = builder.header(name, value);
    }

    let req = builder.body(Empty::<Bytes>::new())?;

    let addr = lookup_host(&hostport)
        .await?
        .take(1)
        .last()
        .context("lookup_host addr")?;

    let stream = TcpStream::connect(addr).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;

    tokio::task::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            eprintln!("with_upgrades: {:?}", err);
        }
    });

    Ok(sender.send_request(req).await?)
}

// handshake → exchange msg → close
pub async fn ws_request(tokens: Tokens, uri: Uri, msg: u8) -> Result<u8> {
    let res = send_upgrade_request(&tokens, &uri, "websocket", &[]).await?;

    if res.status() != StatusCode::SWITCHING_PROTOCOLS {
        panic!("server didn't upgrade: {}", res.status());
    }

    tokio::time::timeout(Duration::from_secs(5), async move {
        match hyper::upgrade::on(res).await {
            Ok(upgraded) => echo_ws_client_io(upgraded, msg).await,
            Err(e) => bail!("client: {e:?}"),
        }
    })
    .await
    .context("ws client error or timeout")?
}

// send upgrade request, return the response status code
pub async fn upgrade_request_status(
    tokens: &Tokens,
    uri: Uri,
    upgrade_token: &str,
    extra_headers: &[(&str, &str)],
) -> Result<StatusCode> {
    let res = send_upgrade_request(tokens, &uri, upgrade_token, extra_headers).await?;
    Ok(res.status())
}

// upgrade, then send a raw HTTP/1.1 request through the tunnel and return the Echo
pub async fn tunnel_upgrade_then_request(
    tokens: &Tokens,
    uri: Uri,
    upgrade_token: &str,
    extra_headers: &[(&str, &str)],
    tunnelled_method: &str,
    tunnelled_path: &str,
    tunnelled_headers: &[(&str, &str)],
) -> Result<Echo> {
    let res = send_upgrade_request(tokens, &uri, upgrade_token, extra_headers).await?;
    if res.status() != StatusCode::SWITCHING_PROTOCOLS {
        bail!("expected 101 Switching Protocols, got {}", res.status());
    }

    tokio::time::timeout(Duration::from_secs(5), async move {
        let upgraded = hyper::upgrade::on(res).await.context("upgrade")?;
        let mut io = TokioIo::new(upgraded);

        let mut raw_request = format!("{tunnelled_method} {tunnelled_path} HTTP/1.1\r\n");
        for &(name, value) in tunnelled_headers {
            raw_request.push_str(&format!("{name}: {value}\r\n"));
        }
        raw_request.push_str("\r\n");
        io.write_all(raw_request.as_bytes()).await?;

        let mut response_bytes = Vec::new();
        io.read_to_end(&mut response_bytes).await?;
        let response_str = String::from_utf8(response_bytes)?;

        let body = response_str
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or(&response_str);
        let echo: Echo = serde_json::from_str(body).context("parse tunnel echo response")?;
        Ok(echo)
    })
    .await
    .context("tunnel request timed out")?
}

pub static GOTO_FAIL_CALLED: AtomicBool = AtomicBool::new(false);

// 101 + spawn upgrade handler if Upgrade header present, else 200 empty
fn upgrade_response<F, Fut>(
    mut req: Request<hyper::body::Incoming>,
    handler: F,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>>
where
    F: FnOnce(Upgraded) -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let has_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.is_empty());
    if !has_upgrade {
        return Ok(Response::new(empty()));
    }
    tokio::task::spawn(async move {
        match hyper::upgrade::on(&mut req).await {
            Ok(upgraded) => {
                if let Err(e) = handler(upgraded).await {
                    eprintln!("upgrade handler error: {e:?}")
                };
            }
            Err(e) => eprintln!("upgrade error: {e:?}"),
        }
    });
    let mut response = Response::new(empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    response
        .headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    Ok(response)
}

async fn echo_service(
    mut req: Request<hyper::body::Incoming>,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/ready/") => {
            let mut response = Response::new(empty());
            *response.status_mut() = StatusCode::OK;
            Ok(response)
        }
        // POST too, to see the framing headers of a request that carries a body
        (&Method::GET | &Method::POST, "/") => {
            let response = echo_response(&req)?;
            let response = serde_json::to_string_pretty(&response)?;
            Ok(Response::new(full(response)))
        }
        // a body of unknown length, which HTTP/1.1 sends chunked
        (&Method::GET, "/chunked") => {
            let chunks = ["chunk one, ", "chunk two"]
                .map(|chunk| Ok::<_, hyper::Error>(Frame::data(Bytes::from(chunk))));
            Ok(Response::new(
                StreamBody::new(tokio_stream::iter(chunks)).boxed(),
            ))
        }
        (&Method::POST, "/body") => {
            let body = req.body_mut().collect().await?.to_bytes();
            Ok(Response::new(full(body)))
        }
        (&Method::GET, "/301") => {
            let mut redirect = Response::new(empty());
            *redirect.status_mut() = StatusCode::MOVED_PERMANENTLY;
            redirect
                .headers_mut()
                .insert("location", HeaderValue::from_static("/echo/gotofail"));
            Ok(redirect)
        }
        (&Method::GET, "/302") => {
            let mut redirect = Response::new(empty());
            *redirect.status_mut() = StatusCode::FOUND;
            redirect
                .headers_mut()
                .insert("location", HeaderValue::from_static("/echo/gotofail"));
            Ok(redirect)
        }
        (&Method::GET, "/308") => {
            let mut redirect = Response::new(empty());
            *redirect.status_mut() = StatusCode::PERMANENT_REDIRECT;
            redirect
                .headers_mut()
                .insert("location", HeaderValue::from_static("/echo/gotofail"));
            Ok(redirect)
        }
        (&Method::GET, "/gotofail") => {
            GOTO_FAIL_CALLED.store(true, Ordering::Relaxed);
            Ok(Response::new(empty()))
        }
        // Used by the integration test for the zeta-cause: proxy interceptor. The body and
        // status are intentionally non-error-shaped so the test can verify that pep did not
        // pass the upstream response through.
        (&Method::GET, "/proxy_error") => {
            let mut response = Response::new(full("SECRET_UPSTREAM_BODY"));
            *response.status_mut() = StatusCode::OK;
            response
                .headers_mut()
                .insert("zeta-cause", HeaderValue::from_static("proxy"));
            Ok(response)
        }
        (&Method::GET, "/ws/tunnel/") => upgrade_response(req, tunnel_http_echo_io),
        (&Method::GET, "/ws/") => upgrade_response(req, echo_ws_io),
        _ => {
            let mut not_found = Response::new(empty());
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            Ok(not_found)
        }
    }
}

fn empty() -> BoxBody<Bytes, hyper::Error> {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    Full::new(chunk.into())
        .map_err(|never| match never {})
        .boxed()
}

pub async fn echo_server(port: u16) -> Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let listener = TcpListener::bind(addr).await?;

    loop {
        let (stream, _) = listener.accept().await?;

        let io = TokioIo::new(stream);

        tokio::spawn(async move {
            let conn = http1::Builder::new()
                .serve_connection(io, service_fn(echo_service))
                .with_upgrades();

            if let Err(err) = conn.await {
                eprintln!("serve_connection: {err:?}");
            }
        });
    }
}
