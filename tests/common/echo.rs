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
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::header::{AUTHORIZATION, FORWARDED, HOST, UPGRADE};
use http::{HeaderValue, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ngx_pep::client::token_dispenser::Tokens;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

// handshake → exchange msg → close
pub async fn ws_request(tokens: Tokens, uri: Uri, msg: u8) -> Result<u8> {
    let host = uri.host().context("host")?;
    let port = uri.port_u16().context("port")?;
    let hostport = format!("{host}:{port}");
    let paq = uri.path_and_query().map(|paq| paq.as_str()).unwrap_or("/");

    let req = Request::builder()
        .header(HOST, &hostport)
        .uri(paq)
        .header(
            FORWARDED,
            format!("for=\"{}\"", tokens.access_token_data.claims.ip_address),
        )
        .header(UPGRADE, "echo")
        .header(AUTHORIZATION, format!("DPoP {}", tokens.access_token))
        .header("dpop", tokens.valid_dpop_proof("GET", &uri.to_string())?)
        .body(Empty::<Bytes>::new())?;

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

    let res = sender.send_request(req).await?;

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

pub static GOTO_FAIL_CALLED: AtomicBool = AtomicBool::new(false);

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
        (&Method::GET, "/ws/") => {
            tokio::task::spawn(async move {
                match hyper::upgrade::on(&mut req).await {
                    Ok(upgraded) => {
                        if let Err(e) = echo_ws_io(upgraded).await {
                            eprintln!("echo_ws_io error: {e:?}")
                        };
                    }
                    Err(e) => eprintln!("upgrade error: {e:?}"),
                }
            });
            let mut response = Response::new(empty());
            *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            response
                .headers_mut()
                // willing to upgrade to the "echo" protocol, defined above
                .insert(UPGRADE, HeaderValue::from_static("echo"));
            Ok(response)
        }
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
