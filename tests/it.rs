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

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use http::header::ACCEPT;
use http::{HeaderMap, HeaderValue, Method, Uri};
use jsonwebtoken::dangerous::insecure_decode;
use jsonwebtoken::{TokenData, get_current_timestamp};
use ngx_pep::client::asl::{
    AslResponse, asl_handshake, asl_handshake_with_ocsp, asl_request, asl_request_raw,
    encode_http_request, encode_valid_http_request, valid_asl_request,
};
use reqwest::Url;
use reqwest::cookie::{CookieStore, Jar};
use rstest::rstest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use ngx_pep::client::token_dispenser::{Tokens, create_dpop_proof, create_popp_token};
use ngx_pep::client::{SHARED_CLIENT, admission_from_x509, send_retry_stale, test_client_builder};
use ngx_pep::revocation::parse_event;
mod common;
use common::{NginxLease, TestContext, context, nginx};
use tokio::sync::Mutex;
use tokio_stream::StreamExt;

use crate::common::echo::{
    Echo, GOTO_FAIL_CALLED, tunnel_upgrade_then_request, upgrade_request_status, ws_request,
};
use crate::common::typify::{ClientData, HttpZetaErrorResponse, ZetaUserInfo};

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn access_tokens_and_dpop(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?.join("empty.json")?;

    // valid access token and dpop proof
    let tokens = context.tokens().await?;

    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;

    assert!(resp.status() == 200);

    assert!(
        resp.headers()
            .get("zeta-api-version")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == env!("CARGO_PKG_VERSION"))
    );

    let result: Value = resp.json().await?;
    // empty.json is {}
    assert!(result == json!({}));

    // missing dpop and access token
    let resp = SHARED_CLIENT.get(target.clone()).send().await?;
    assert!(resp.status() == 401);
    assert!(
        resp.headers()
            .get("zeta-error-origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "pep"),
        "missing credentials error must carry zeta-error-origin: pep"
    );

    // zeta-api-version also for 401s
    assert!(
        resp.headers()
            .get("zeta-api-version")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == env!("CARGO_PKG_VERSION"))
    );

    // missing access token
    let dpop = tokens.valid_dpop_proof("GET", target.as_str())?;
    let resp = SHARED_CLIENT
        .get(target.clone())
        .header("dpop", &dpop)
        .send()
        .await?;
    assert!(resp.status() == 401);
    assert!(
        resp.headers()
            .get("zeta-error-origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "pep"),
        "missing access token error must carry zeta-error-origin: pep"
    );

    // missing dpop proof
    let resp = SHARED_CLIENT
        .get(target.clone())
        .bearer_auth(&tokens.access_token)
        .send()
        .await?;
    assert!(resp.status() == 401);
    assert!(
        resp.headers()
            .get("zeta-error-origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "pep"),
        "missing DPoP error must carry zeta-error-origin: pep"
    );

    // incorrect dpop proof
    let incorrect_dpop = create_dpop_proof(
        &context.registration,
        "POST",
        target.as_str(),
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            &tokens.access_token,
        ))),
        None,
    )?;
    let resp = SHARED_CLIENT
        .get(target.clone())
        .bearer_auth(&tokens.access_token)
        .header("dpop", &incorrect_dpop)
        .send()
        .await?;
    assert!(resp.status() == 401);
    assert!(
        resp.headers()
            .get("zeta-error-origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "pep"),
        "incorrect DPoP error must carry zeta-error-origin: pep"
    );

    let incorrect_dpop_ath = create_dpop_proof(
        &context.registration,
        "GET",
        target.as_str(),
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            "invalid_ath",
        ))),
        None,
    )?;
    let resp = SHARED_CLIENT
        .get(target.clone())
        .bearer_auth(&tokens.access_token)
        .header("dpop", &incorrect_dpop_ath)
        .send()
        .await?;
    assert!(resp.status() == 401);
    assert!(
        resp.headers()
            .get("zeta-error-origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "pep"),
        "incorrect DPoP ath error must carry zeta-error-origin: pep"
    );

    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn popp_and_upstream_headers(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    // start a server that responds with Echo objects containing request method, uri, headers.
    // It's configured as upstream (see nginx.conf.tpl and build.rs) and allows the test to assert
    // that the pep module sets upstream headers correctly.

    let echo_sever = nginx.start_echo_server().await;
    let target = nginx.url().await?.join("echo-with-popp/")?;

    let tokens = context.tokens().await?;

    // missing popp header
    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;

    assert!(resp.status() == 400);
    // A_29850: PoPP errors are addressed to the caller, not the ZETA-Client.
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "PoPPMissing error must not carry zeta-error-origin"
    );

    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "PoPPMissing");

    // invalid popp header
    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .header("popp", "garbage")
        .send()
        .await?;

    assert!(resp.status() == 403);
    // A_29850: an invalid PoPP token must not be flagged as a PEP error.
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "invalid PoPP error must not carry zeta-error-origin"
    );
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "PoPP");

    // valid

    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .header("popp", &tokens.popp)
        // A_25669-01: client-supplied ZETA-* headers must be overwritten by the PEP, not
        // cause a 500 (conflict) nor leak upstream. The decode/parse + cert/client_id assertions below
        // would fail if any FAKE value survived.
        .header("zeta-user-info", "FAKE_USER_INFO")
        .header("zeta-client-data", "FAKE_CLIENT_DATA")
        .header("zeta-popp-token-content", "FAKE_POPP_CONTENT")
        .send()
        .await?;

    assert!(resp.status() == 200);

    let echo: Echo = resp.json().await?;

    // A_28439: the PEP updates the Forwarded header (RFC 7239) — the client's element is kept and
    // the PEP appends its own (by=_zetapep …).
    let forwarded = &echo.headers["forwarded"];
    assert!(
        // A_28439: an existing Forwarded element must be preserved and the PEP's own element appended.
        // NOTE: the test setup always prepends an element now: for="{token_ip}", so it is not
        // blocked due to no-travel restriction, assert that this element is preserved
        forwarded.starts_with(&format!(
            "for=\"{}\"",
            tokens.access_token_data.claims.ip_address
        )),
        "existing Forwarded element not preserved: {forwarded}"
    );
    assert!(
        forwarded.contains("by=_zetapep"),
        "PEP did not append its own Forwarded element: {forwarded}"
    );

    // test headers passed to upstream
    let user_info: String = Base64::decode_vec(&echo.headers["zeta-user-info"])?.try_into()?;
    let user_info: ZetaUserInfo = serde_json::from_str(&user_info)?;

    let admission = admission_from_x509(&context.smcb_key.cert)?;
    let profession_info = admission.single_profession_info()?;
    assert!(Some(user_info.identifier.clone()) == profession_info.registration_number()?);

    // A_26973-03: `birthdate` comes only from the access token's claim, which the SMC-B
    // token exchange used here never issues — the field must be absent.
    assert_eq!(
        user_info.birthdate, None,
        "zeta-user-info must not carry a birthdate for SMC-B/LEI tokens"
    );

    let cert_profession_oids: Option<Vec<String>> = profession_info
        .profession_oids
        .as_ref()
        .map(|oids| oids.iter().map(|oid| oid.to_string()).collect());
    assert!(Some(vec![user_info.profession_oid.clone()]) == cert_profession_oids);

    let client_data: String = Base64::decode_vec(&echo.headers["zeta-client-data"])?.try_into()?;
    let client_data: ClientData = serde_json::from_str(&client_data)?;

    // fields are mostly just copied from our client data, just check that the client_id matches
    // for now
    assert!(client_data.client_id == context.registration.client_id);

    let popp_token: String =
        Base64::decode_vec(&echo.headers["zeta-popp-token-content"])?.try_into()?;
    let popp_token_content: Value = serde_json::from_str(&popp_token)?;
    let expected_popp_token: TokenData<Value> = insecure_decode(&tokens.popp)?;
    assert!(popp_token_content == expected_popp_token.claims);

    // A_25669-01: by default neither the client's credentials nor the access token content are
    // forwarded upstream
    for name in ["authorization", "dpop", "popp", "zeta-access-token-content"] {
        assert!(
            !echo.headers.contains_key(name),
            "{name} forwarded upstream although not configured"
        );
    }

    // don't pass on zeta-client-data unless configured, A_26492-02
    let target_without_client_data = nginx.url().await?.join("echo/")?;

    let resp = tokens
        .valid_get(&context.jar, target_without_client_data.clone())?
        .send()
        .await?;

    assert!(resp.status() == 200);

    let echo: Echo = resp.json().await?;
    assert!(
        !echo.headers.contains_key("zeta-client-data"),
        "zeta-client-data present when it shouldn't"
    );

    // A_25669-01: client-supplied ZETA-* headers must never reach the upstream
    // unmodified, even on a location that does not set them itself: here PoPP is not required and
    // client-data forwarding is off, so the PEP adds neither — both fake headers must be stripped,
    // and the always-set zeta-user-info must be overwritten (not the fake value).
    let resp = tokens
        .valid_get(&context.jar, target_without_client_data.clone())?
        .header("zeta-user-info", "FAKE_USER_INFO")
        .header("zeta-client-data", "FAKE_CLIENT_DATA")
        .header("zeta-popp-token-content", "FAKE_POPP_CONTENT")
        .send()
        .await?;

    assert!(resp.status() == 200);

    let echo: Echo = resp.json().await?;
    assert!(
        !echo.headers.contains_key("zeta-popp-token-content"),
        "client-supplied zeta-popp-token-content leaked to upstream"
    );
    assert!(
        !echo.headers.contains_key("zeta-client-data"),
        "client-supplied zeta-client-data leaked to upstream (forwarding is off)"
    );
    assert!(
        echo.headers
            .get("zeta-user-info")
            .is_some_and(|v| v != "FAKE_USER_INFO"),
        "zeta-user-info not overwritten by PEP"
    );

    // A_25669-01: zeta-popp-token-content is set whenever the request carries a PoPP header,
    // also where PoPP is not required — overwriting a client-supplied copy.
    let resp = tokens
        .valid_get(&context.jar, target_without_client_data.clone())?
        .header("popp", &tokens.popp)
        .header("zeta-popp-token-content", "FAKE_POPP_CONTENT")
        .send()
        .await?;

    assert_eq!(resp.status(), 200);

    let echo: Echo = resp.json().await?;
    let popp_token: String =
        Base64::decode_vec(&echo.headers["zeta-popp-token-content"])?.try_into()?;
    let popp_token_content: Value = serde_json::from_str(&popp_token)?;
    assert_eq!(popp_token_content, expected_popp_token.claims);

    // ... and a present PoPP is verified there too, its content is never forwarded unvalidated
    let resp = tokens
        .valid_get(&context.jar, target_without_client_data.clone())?
        .header("popp", "garbage")
        .send()
        .await?;

    assert_eq!(resp.status(), 403);

    // A_25669-01: with pep_forward_auth_headers / pep_forward_popp the client's original headers
    // reach the upstream unchanged; pep_forward_access_token_content adds the full token payload,
    // overwriting a client-supplied copy.
    let target_forward_all = nginx.url().await?.join("echo-forward-all/")?;
    let (client, request) = tokens
        .valid_get(&context.jar, target_forward_all)?
        .header("popp", &tokens.popp)
        .header("zeta-access-token-content", "FAKE_ACCESS_TOKEN_CONTENT")
        .build_split();
    let request = request?;
    let sent = request.headers().clone();
    let resp = client.execute(request).await?;

    assert_eq!(resp.status(), 200);

    let echo: Echo = resp.json().await?;
    for name in ["authorization", "dpop", "popp"] {
        assert_eq!(
            echo.headers.get(name).map(String::as_str),
            Some(sent[name].to_str()?),
            "original {name} header not forwarded unchanged"
        );
    }

    let access_token_content: String =
        Base64::decode_vec(&echo.headers["zeta-access-token-content"])?.try_into()?;
    let access_token_content: Value = serde_json::from_str(&access_token_content)?;
    let expected_access_token: TokenData<Value> = insecure_decode(&tokens.access_token)?;
    assert_eq!(access_token_content, expected_access_token.claims);

    // invalid actorId
    let now = get_current_timestamp();
    let iat = now;
    let proof_time = now - 10;
    let popp = create_popp_token(&context.popp_key, "invalid", iat, proof_time).await?;

    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .header("popp", &popp)
        .send()
        .await?;

    assert!(resp.status() == 403);
    // A_29850: an invalid PoPP token must not be flagged as a PEP error.
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "PoPPInvalidActor error must not carry zeta-error-origin"
    );
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "PoPPInvalidActor");
    // A_25744: the message names neither the `sub` of the access token nor the `actorId`
    assert_eq!(
        error.error_description.as_deref(),
        Some("PoPP actorId mismatch")
    );
    if let Some(sub) = expected_access_token.claims["sub"].as_str() {
        assert!(
            !error
                .error_description
                .as_deref()
                .unwrap_or("")
                .contains(sub)
        );
    }

    echo_sever.abort();
    let _ = echo_sever.await;

    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn zeta_cause_proxy_intercepted(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;
    let echo_server = nginx.start_echo_server().await;

    let target = nginx.url().await?.join("echo/proxy_error")?;
    let tokens = context.tokens().await?;

    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;

    // Upstream returned 200; pep must have replaced it with a 500 ZetaError::Proxy.
    assert!(resp.status() == 500, "got status {}", resp.status());

    // The upstream header itself must not be propagated.
    assert!(resp.headers().get("zeta-cause").is_none());

    // A_29851: a PEP error with a status other than 401/403 must not carry the header.
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "proxy error (500) must not carry zeta-error-origin"
    );

    // Read the body once, verify it does not leak the upstream body and is the Proxy JSON error.
    let body = resp.bytes().await?;
    assert!(
        !body.windows(20).any(|w| w == b"SECRET_UPSTREAM_BODY"),
        "upstream body leaked: {:?}",
        String::from_utf8_lossy(&body)
    );

    let error: HttpZetaErrorResponse = serde_json::from_slice(&body)?;
    assert!(error.error == "Proxy", "got {:?}", error.error);
    assert!(
        error
            .error_uri
            .as_deref()
            .is_some_and(|u| u.ends_with("/doc/errors/Proxy.html")),
        "got error_uri {:?}",
        error.error_uri
    );

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn websockets(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    // echo_server serves a websocket acceptor at /ws
    let echo_sever = nginx.start_echo_server().await;

    nginx.wait_ready().await?;
    let target = nginx.url().await?.join("echo/ws/")?;
    let target = target.as_str();

    let tokens = context.tokens().await?;

    let resp = ws_request(tokens, target.parse()?, 42u8).await?;
    // echo ws is expected to return the given u8
    assert!(resp == 42u8);

    echo_sever.abort();
    let _ = echo_sever.await;

    Ok(())
}

/// The WebSocket location must only tunnel `Upgrade: websocket`, not arbitrary protocols.
/// `Upgrade: h2c` with `HTTP2-Settings` would let an authenticated client open an HTTP/2 tunnel
/// past the PEP — every stream on that tunnel bypasses token, DPoP, scope and header checks.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_h2c_must_not_tunnel(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target: Uri = nginx.url().await?.join("echo/ws/")?.as_str().parse()?;
    let tokens = context.tokens().await?;

    let status = upgrade_request_status(
        &tokens,
        target,
        "h2c",
        &[
            ("connection", "Upgrade, HTTP2-Settings"),
            ("HTTP2-Settings", "AAMAAABkAAQAAP__"),
        ],
    )
    .await?;

    assert_eq!(http::StatusCode::BAD_REQUEST, status);

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

/// An unknown upgrade protocol must be blocked too — the PEP must allowlist `websocket`,
/// not blacklist individual protocols.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_unknown_protocol_must_not_tunnel(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target: Uri = nginx.url().await?.join("echo/ws/")?.as_str().parse()?;
    let tokens = context.tokens().await?;

    let status = upgrade_request_status(
        &tokens,
        target,
        "x-unknown-protocol",
        &[("connection", "Upgrade")],
    )
    .await?;

    assert_eq!(http::StatusCode::BAD_REQUEST, status);

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

/// A WebSocket location that does not reject other protocols itself still must not offer the
/// upgrade to the upstream: no `Connection: upgrade` and no `HTTP2-Settings`.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_h2c_is_not_offered_to_upstream(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?.join("echo/ws-headers/")?;
    let tokens = context.tokens().await?;

    let resp = tokens
        .valid_get(&context.jar, target)?
        .header("upgrade", "h2c")
        .header("connection", "Upgrade, HTTP2-Settings")
        .header("HTTP2-Settings", "AAMAAABkAAQAAP__")
        .send()
        .await?;
    assert_eq!(200, resp.status());

    let echo: Echo = resp.json().await?;
    let connection = echo.headers.get("connection").map(String::as_str);
    assert!(
        !connection.is_some_and(|c| c.to_ascii_lowercase().contains("upgrade")),
        "{connection:?}"
    );
    assert!(!echo.headers.contains_key("http2-settings"));

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

/// Verifies that an h2c upgrade cannot be used to tunnel requests with forged identity
/// headers past the PEP. The test attempts the attack: upgrade with h2c, then send a
/// request with a forged ZETA-User-Info through the tunnel.
///
/// If the upgrade is blocked (non-101): PASS — the PEP prevented the attack.
/// If the upgrade succeeds and the forged identity reaches the upstream: FAIL.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn h2c_upgrade_must_not_allow_forged_identity(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target: Uri = nginx
        .url()
        .await?
        .join("echo/ws-tunnel/")?
        .as_str()
        .parse()?;
    let tokens = context.tokens().await?;

    let result = tunnel_upgrade_then_request(
        &tokens,
        target,
        "h2c",
        &[
            ("connection", "Upgrade, HTTP2-Settings"),
            ("HTTP2-Settings", "AAMAAABkAAQAAP__"),
        ],
        "GET",
        "/api/insured/X110000001/records",
        &[
            ("ZETA-User-Info", "FORGED_IDENTITY"),
            ("ZETA-PoPP-Token-Content", "FORGED_POPP"),
            ("Host", "fachdienst.example.com"),
        ],
    )
    .await;

    match result {
        Err(_) => {
            // The upgrade was blocked (non-101) — the PEP prevented the tunnel.
        }
        Ok(echo) => {
            assert!(
                echo.headers.get("zeta-user-info").map(String::as_str) != Some("FORGED_IDENTITY"),
                "h2c tunnel allowed a forged ZETA-User-Info to reach the upstream"
            );
            assert!(
                echo.headers
                    .get("zeta-popp-token-content")
                    .map(String::as_str)
                    != Some("FORGED_POPP"),
                "h2c tunnel allowed a forged ZETA-PoPP-Token-Content to reach the upstream"
            );
        }
    }

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl(#[future(awt)] context: &TestContext, #[future(awt)] nginx: NginxLease) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;

    let tokens = context.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let inner = encode_valid_http_request(
        &tokens,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        None,
    )?;

    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            // empty.json is {}
            assert!(result == json!({}));
        }
        response => bail!("unexpected: {response:?}"),
    }

    let inner_invalid = [0u8; 1];
    let response = valid_asl_request(
        &tokens,
        &mut asl_session,
        target.clone(),
        &inner_invalid,
        None,
    )
    .await?;

    match response {
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            assert!(err.error_code == 102);
            assert!(err.error_message == "internal error: unparseable inner request");
        }
        response => bail!("unexpected: {response:?}"),
    }

    let inner_invalid = [0u8; 0];
    let response = valid_asl_request(
        &tokens,
        &mut asl_session,
        target.clone(),
        &inner_invalid,
        None,
    )
    .await?;

    match response {
        AslResponse::Error(err) => {
            // sic, A_26928
            assert!(err.message_type == "Error");
            assert!(err.error_code == 6);
            assert!(err.error_message == "bad format: extended ciphertext");
        }
        response => bail!("unexpected: {response:?}"),
    };

    // access phase errors on /ASL/<cid> lead to application/json errors, not application/cbor

    let inner = encode_valid_http_request(
        &tokens,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        None,
    )?;

    let response = asl_request(
        "invalid",
        &mut asl_session,
        target.clone(),
        &tokens.valid_dpop_proof("POST", target.as_str())?,
        &inner,
        None,
    )
    .await?;

    match response {
        AslResponse::HttpError(err) => {
            assert!(err.error == "AccessToken");
            assert!(
                err.error_description
                    == Some("access token error: while decoding authorization token header".into())
            );
        }
        response => bail!("unexpected: {response:?}"),
    }

    // access phase errors in the inner request lead to error in asl_request helper

    let uri: Uri = target.join("empty.json")?.as_str().parse()?;
    let inner = encode_http_request(
        "invalid",
        &tokens.valid_dpop_proof("GET", &uri.to_string())?,
        Method::GET,
        uri,
        None,
    )?;

    let response = valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await;

    assert!(response.is_err_and(|e| e.to_string() == "inner status: 401 Unauthorized"));

    Ok(())
}

/// Request and response bodies above nginx's 1m default pass the ASL channel when
/// client_max_body_size allows it, see ../misc/nginx.conf.tpl.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_large_body(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let tokens = context.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    // /echo/body returns the request body
    let echo_url = target.join("echo/body")?;
    let body: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut inner =
        encode_valid_http_request(&tokens, Method::POST, echo_url.as_str().parse()?, None)?;
    inner.extend_from_slice(&body);

    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

    match response {
        AslResponse::Body(echoed) => {
            assert_eq!(echoed.len(), body.len());
            assert!(echoed == body, "echoed body differs");
        }
        response => bail!("unexpected: {response:?}"),
    }

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_short_m3_is_rejected_not_fatal(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let tokens = context.tokens().await?;

    let jar = Jar::default();
    let (_state, m1) = asl::client::initiate_handshake(asl::Environment::Testing)?;
    let response = send_retry_stale(
        tokens
            .valid_post(&jar, target.join("ASL/")?)?
            .header("content-type", "application/cbor")
            .body(m1),
    )
    .await?;
    jar.set_cookies(
        &mut response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter(),
        &target,
    );
    let cid = response
        .headers()
        .get("zeta-asl-cid")
        .context("no cid on M1 response")?
        .to_str()?
        .to_string();

    let m3 = serde_cbor::to_vec(&asl::Message3 {
        message_type: asl::MESSAGE_TYPE_3.to_string(),
        aead_ct: vec![0u8; 5],
        aead_ct_key_confirmation: vec![0u8; 5],
    })?;
    let response = send_retry_stale(
        tokens
            .valid_post(&jar, target.join(&cid)?)?
            .header("content-type", "application/cbor")
            .body(m3),
    )
    .await?;

    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/cbor"),
    );
    let body = response.bytes().await?;
    let err: asl::ErrorResponse = serde_cbor::from_slice(&body)?;
    assert_eq!(err.message_type, "Error");
    assert_eq!(
        err.error_code, 3,
        "want DecryptionFailure (3) for short M3, got {err:?}"
    );
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_short_session_request_is_rejected_not_fatal(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let tokens = context.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    // 1 and 70 used to underflow the inner buffer size; 71 (== overhead) has no ciphertext
    for len in [1, 70, 71] {
        let response = send_retry_stale(
            tokens
                .valid_post(&asl_session.jar, target.join(&asl_session.cid)?)?
                .header("content-type", "application/octet-stream")
                .body(vec![0u8; len]),
        )
        .await?;

        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "body of {len} bytes"
        );
        let body = response.bytes().await?;
        let err: asl::ErrorResponse = serde_cbor::from_slice(&body)?;
        assert_eq!(
            err.error_code, 6,
            "want BadFormat (6) for {len} byte body, got {err:?}"
        );
    }

    // the worker survived and the session is still usable
    let inner = encode_valid_http_request(
        &tokens,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        None,
    )?;
    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            assert!(result == json!({}));
        }
        response => bail!("unexpected: {response:?}"),
    }
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_forward_header(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;

    let tokens = context.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    fn encoded_inner(tokens: &Tokens, target_uri: Uri) -> Result<Vec<u8>> {
        let mut inner_headers = HashMap::new();
        // any inner {x-,}forwarded{,-*} header should still be tolerated, but ignored
        inner_headers.insert("X-Forwarded-For", "something".to_string());
        inner_headers.insert("X-Forwarded-Host", "anotherthing".to_string());
        inner_headers.insert("X-Forwarded-Proto", "https".to_string());
        inner_headers.insert("X-Forwarded-Port", "123".to_string());
        inner_headers.insert("Forwarded", "host=somehost;proto=https".to_string());
        encode_valid_http_request(tokens, Method::GET, target_uri, Some(inner_headers))
    }

    let url = target.join("empty.json")?;
    let url = url.as_str();

    // No outer {x-,}forwarded{,-*}
    let inner = encoded_inner(&tokens, url.parse()?)?;

    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            // empty.json is {}
            assert!(result == json!({}));
        }
        response => bail!("unexpected: {response:?}"),
    };

    // outer x-forwarded-*
    let url = "https://forwarded.invalid:4444/empty.json";
    let inner = encoded_inner(&tokens, url.parse()?)?;

    let mut outer_headers = HeaderMap::new();
    outer_headers.insert(
        "x-forwarded-for",
        tokens
            .access_token_data
            .claims
            .ip_address
            .clone()
            .try_into()?,
    );
    outer_headers.insert("x-forwarded-proto", HeaderValue::from_str("https")?);
    outer_headers.insert(
        "x-forwarded-host",
        HeaderValue::from_str("forwarded.invalid")?,
    );
    // header names case insensitive
    outer_headers.insert("X-Forwarded-Port", HeaderValue::from_str("4444")?);
    let outer_dpop = tokens.valid_dpop_proof(
        "POST",
        &format!("https://forwarded.invalid:4444{}", asl_session.cid),
    )?;

    let response = asl_request(
        &tokens.access_token,
        &mut asl_session,
        target.clone(),
        &outer_dpop,
        &inner,
        Some(outer_headers),
    )
    .await?;

    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            // empty.json is {}
            assert!(result == json!({}));
        }
        response => bail!("unexpected: {response:?}"),
    };

    // outer with both forwarded and x-forwarded-* — forwarded takes precedence (see
    // `RequestOps::eigenurl_parts`)
    let url = "https://forwarded.invalid:4444/empty.json";
    let inner = encoded_inner(&tokens, url.parse()?)?;

    let mut outer_headers = HeaderMap::new();

    outer_headers.insert(
        "forwarded",
        format!(
            "by=forwarder;for={};host=forwarded.invalid:4444;proto=https",
            tokens.access_token_data.claims.ip_address
        )
        .try_into()?,
    );
    // these should be ignored due to the presence of forwarded:
    outer_headers.insert("x-forwarded-for", HeaderValue::from_str("x-client")?);
    outer_headers.insert("x-forwarded-proto", HeaderValue::from_str("x-https")?);
    outer_headers.insert(
        "x-forwarded-host",
        HeaderValue::from_str("x-forwarded.invalid")?,
    );
    outer_headers.insert("x-forwarded-port", HeaderValue::from_str("5555")?);

    let response = asl_request(
        &tokens.access_token,
        &mut asl_session,
        target.clone(),
        &outer_dpop,
        &inner,
        Some(outer_headers),
    )
    .await?;

    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            // empty.json is {}
            assert!(result == json!({}));
        }
        response => bail!("unexpected: {response:?}"),
    };

    Ok(())
}

/// A_27260: the decrypted inner request's path and query must not leave the session — neither in
/// the `inner_request` CLIENT span exported over OTLP nor in the access log.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_target_not_in_telemetry(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    // the echo server only serves /echo/, so the secret goes into the query
    let secret = "secret-query-8d3b";
    let htu = target.join("echo/")?;
    let mut inner_url = htu.clone();
    inner_url.set_query(Some(&format!("user={secret}")));
    let inner = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("GET", htu.as_str())?,
        Method::GET,
        inner_url.as_str().parse()?,
        None,
    )?;
    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    assert!(matches!(response, AslResponse::Body(_)), "{response:?}");
    drop(echo_server);

    let span = common::otlp::wait_for_span("inner_request").await?;
    let url_full = common::otlp::attr(&span.attributes, "url.full").context("url.full")?;
    assert_eq!(url_full.matches('/').count(), 3, "origin only: {url_full}");
    assert!(url_full.ends_with('/'), "origin only: {url_full}");

    // the access log gets the outer /ASL request, but not the loopback hop
    assert!(
        access_log_contains("\"POST /ASL")?,
        "outer /ASL request missing from access log"
    );
    assert!(!access_log_contains(secret)?, "{secret} in access log");
    assert!(
        !common::otlp::span_attribute_values()
            .iter()
            .any(|v| v.contains(secret)),
        "{secret} in an exported span"
    );
    Ok(())
}

/// The marker header the PEP sets on the decrypted loopback request. A client must not be able
/// to smuggle its own into the inner request: nginx receives exactly the PEP's `1`. Proxied
/// upstreams never see it (`proxy_headers.conf`).
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_marker_header_is_pep_controlled(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let inner_for = |url: &Url| -> Result<Vec<u8>> {
        let mut inner_headers = HashMap::new();
        inner_headers.insert("zeta-asl-inner", "0".to_string());
        inner_headers.insert("Zeta-Asl-Inner", "evil".to_string());
        encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof("GET", url.as_str())?,
            Method::GET,
            url.as_str().parse()?,
            Some(inner_headers),
        )
    };

    // what nginx itself received: the PEP's value only
    let marker_url = target.join("marker")?;
    let inner = inner_for(&marker_url)?;
    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    match response {
        AslResponse::Body(body) => assert_eq!(
            String::from_utf8(body.to_vec())?,
            "1",
            "client-supplied marker values must not reach nginx"
        ),
        response => bail!("unexpected: {response:?}"),
    };

    // what a proxied upstream receives: no marker at all
    let echo_url = target.join("echo/")?;
    let inner = inner_for(&echo_url)?;
    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    drop(echo_server);
    match response {
        AslResponse::Body(body) => {
            let echo: Echo = serde_json::from_slice(&body)?;
            assert!(
                !echo.headers.contains_key("zeta-asl-inner"),
                "marker reached the upstream: {:?}",
                echo.headers
            );
        }
        response => bail!("unexpected: {response:?}"),
    };
    Ok(())
}

/// CWE-444: an upstream on Netty reads an implicit 8-byte body for a request carrying the legacy
/// Hixie-76 headers `Sec-WebSocket-Key1` and `Sec-WebSocket-Key2`, which takes those bytes from
/// the next client's request on the pooled connection. The PEP never forwards them
/// (`proxy_headers.conf`).
const HIXIE76_KEYS: [&str; 2] = ["sec-websocket-key1", "sec-websocket-key2"];

fn assert_no_hixie76_keys(echo: &Echo) {
    for key in HIXIE76_KEYS {
        assert!(
            !echo.headers.contains_key(key),
            "{key} reached the upstream: {:?}",
            echo.headers
        );
    }
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn hixie76_websocket_keys_not_forwarded(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?.join("echo/")?;
    let tokens = context.tokens().await?;
    let resp = tokens
        .valid_get(&context.jar, target)?
        .header("Sec-WebSocket-Key1", "1")
        .header("Sec-WebSocket-Key2", "2")
        .send()
        .await?;
    drop(echo_server);

    assert_eq!(resp.status(), 200);
    assert_no_hixie76_keys(&resp.json().await?);
    Ok(())
}

/// Same as `hixie76_websocket_keys_not_forwarded`, for an ASL inner request: the relay drops
/// both headers before the loopback hop.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_hixie76_websocket_keys_not_forwarded(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let echo_url = target.join("echo/")?;
    let mut inner_headers = HashMap::new();
    inner_headers.insert("Sec-WebSocket-Key1", "1".to_string());
    inner_headers.insert("Sec-WebSocket-Key2", "2".to_string());
    let inner = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("GET", echo_url.as_str())?,
        Method::GET,
        echo_url.as_str().parse()?,
        Some(inner_headers),
    )?;
    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    drop(echo_server);

    match response {
        AslResponse::Body(body) => assert_no_hixie76_keys(&serde_json::from_slice(&body)?),
        response => bail!("unexpected: {response:?}"),
    };
    Ok(())
}

/// CWE-444: `/CertData.*` answers before its body is read. Left
/// undiscarded, nginx reads that body as the head of the next request on the same connection —
/// HTTP request smuggling (RFC 9112 §9.3). This sends a `/CertData.x` request whose body is
/// itself a complete, well-formed second request, immediately followed by a third request the
/// test sends itself, all on one raw connection: unfixed, nginx answers all three (the smuggled
/// one included); fixed, the body is discarded and only the test's own two requests are
/// answered.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn cert_data_body_is_discarded_not_smuggled(#[future(awt)] nginx: NginxLease) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    nginx.wait_ready().await?;
    let target = nginx.url().await?;
    let addr = format!(
        "{}:{}",
        target.host_str().context("host")?,
        target.port().context("port")?
    );

    let mut stream = TcpStream::connect(&addr).await?;

    // Request 1: /CertData.x, wrong key version, answered 404 without reading its body. The
    // body is itself a full, well-formed request for a location that doesn't exist — if left on
    // the connection, that is exactly what nginx reads as the next request.
    let smuggled = b"GET /smuggled-by-the-test HTTP/1.1\r\nHost: x\r\n\r\n";
    let req1 = format!(
        "GET /CertData.x HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        smuggled.len()
    );
    stream.write_all(req1.as_bytes()).await?;
    stream.write_all(smuggled).await?;

    // Request 2: the next request this test actually sends on the connection.
    let req2 = format!("GET /marker HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req2.as_bytes()).await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let raw = String::from_utf8_lossy(&raw);

    // Request 1's 404 comes first either way. If the body was smuggled as a pipelined request,
    // its answer (to /smuggled-by-the-test, on whatever location matches that path) lands as the
    // *second* response, ahead of the real request 2 — and, depending on how that unplanned
    // request is handled, nginx may close the connection before request 2 is even answered. So
    // the one assertion that distinguishes the two cases either way: the second response must be
    // request 2's own 200 for /marker, not whatever the smuggled request got answered with.
    let responses: Vec<&str> = raw.split("HTTP/1.1 ").skip(1).collect();
    assert!(
        responses.len() >= 2,
        "expected at least 2 responses: {raw:?}"
    );
    assert!(
        responses[0].starts_with("404"),
        "request 1 (/CertData.x, wrong key version): {raw:?}"
    );
    assert!(
        responses[1].starts_with("200"),
        "request 2 (/marker) was not answered as its own request — the body was smuggled as a \
         pipelined request instead of discarded: {raw:?}"
    );
    Ok(())
}

/// CWE-444: an inner request whose `Content-Length` is not the length of its body is refused.
/// The relay used to forward the header with whatever body followed the inner head; a length
/// without a body then made nginx discard that many bytes of the next request on the pooled
/// loopback connection (and read what followed them as requests). The request after a refused
/// one must be answered as usual.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_content_length_mismatch_is_rejected(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let ready_url = target.join("ready/")?;
    let ordinary = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("GET", ready_url.as_str())?,
        Method::GET,
        ready_url.as_str().parse()?,
        None,
    )?;

    // a missing file under /doc/ is answered by nginx itself, without credentials
    let doc_url = target.join("doc/none")?;
    for (announced, body) in [
        ("4096", ""),
        ("5", "hello, relay"),
        ("4096", "hello, relay"),
        ("-1", ""),
        ("twelve", "hello, relay"),
    ] {
        let mut inner = encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof("GET", doc_url.as_str())?,
            Method::GET,
            doc_url.as_str().parse()?,
            Some(HashMap::from([("content-length", announced.to_string())])),
        )?;
        inner.extend_from_slice(body.as_bytes());

        let response =
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
        let AslResponse::Error(err) = response else {
            bail!("{announced} for {body:?}: unexpected: {response:?}");
        };
        assert_eq!(err.error_code, 101, "{err:?}");
        assert_eq!(
            err.error_message, "bad request: inner request Content-Length does not match its body",
            "{err:?}"
        );

        let response = tokio::time::timeout(
            Duration::from_secs(3),
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &ordinary, None),
        )
        .await
        .context("the next inner request was not answered")??;
        assert!(matches!(response, AslResponse::Body(_)), "{response:?}");
    }
    Ok(())
}

/// The relay frames the loopback request from the body it sends instead of copying the inner
/// request's `Content-Length`: an inner request that does carry a body
/// must still arrive with exactly that body's length, whether the client stated it or not.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_request_with_body_arrives_with_its_length(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let echo_url = target.join("echo/")?;
    let payload = b"hello, relay";

    // the client states the length, or leaves it out: nginx must see the real one either way
    for stated in [Some(payload.len().to_string()), None] {
        let headers = stated
            .clone()
            .map(|len| HashMap::from([("content-length", len)]));
        let mut inner = encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof("POST", echo_url.as_str())?,
            Method::POST,
            echo_url.as_str().parse()?,
            headers,
        )?;
        inner.extend_from_slice(payload);

        let response =
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
        let AslResponse::Body(body) = response else {
            bail!("unexpected: {response:?}");
        };
        let echo: Echo = serde_json::from_slice(&body)?;
        assert_eq!(echo.method, "POST");
        assert_eq!(
            echo.headers.get("content-length").map(String::as_str),
            Some(payload.len().to_string().as_str()),
            "client stated {stated:?}: {:?}",
            echo.headers
        );
        assert!(
            !echo.headers.contains_key("transfer-encoding"),
            "{:?}",
            echo.headers
        );
    }
    drop(echo_server);
    Ok(())
}

/// The inner request's hop-by-hop headers stay off the loopback hop: an inner
/// `Connection: close` does not reach nginx, and the relay keeps its pooled connection.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_connection_close_keeps_loopback_connection(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let url = target.join("connection")?;
    let inner = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("GET", url.as_str())?,
        Method::GET,
        url.as_str().parse()?,
        Some(HashMap::from([("connection", "close".to_string())])),
    )?;

    // each nginx worker has its own pool, so the first request per worker opens a connection
    let mut reused = false;
    for round in 0..8 {
        let response =
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
        let AslResponse::Body(body) = response else {
            bail!("round {round}: unexpected: {response:?}");
        };
        let body = String::from_utf8(body)?;
        let (connection, requests) = body.split_once('|').context("connection|requests")?;
        assert_eq!(
            connection, "",
            "round {round}: inner Connection reached nginx"
        );
        reused |= requests.parse::<u32>()? > 1;
    }
    assert!(reused, "every inner request arrived on a new connection");
    Ok(())
}

/// A header name that merely resembles `Content-Length` must not act as one on the loopback hop.
/// With whitespace before the colon (RFC 9112 §5.1) the inner request is rejected outright.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_content_length_with_whitespace_is_rejected(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let url = target.join("ready/")?;
    let mut inner = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("GET", url.as_str())?,
        Method::GET,
        url.as_str().parse()?,
        None,
    )?;
    assert!(inner.ends_with(b"\r\n\r\n"));
    inner.truncate(inner.len() - 2);
    inner.extend_from_slice(b"Content-Length : 4096\r\n\r\n");

    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    assert!(
        matches!(response, AslResponse::Error(_)),
        "unexpected: {response:?}"
    );
    Ok(())
}

/// The relay does not decode inner bodies: an inner request that announces a transfer coding is
/// refused, whether its body is encoded or not.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_transfer_encoding_is_rejected(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let echo_url = target.join("echo/")?;
    for body in ["c\r\nhello, relay\r\n0\r\n\r\n", "hello, relay"] {
        let mut inner = encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof("POST", echo_url.as_str())?,
            Method::POST,
            echo_url.as_str().parse()?,
            Some(HashMap::from([(
                "Transfer-Encoding",
                "chunked".to_string(),
            )])),
        )?;
        inner.extend_from_slice(body.as_bytes());

        let response =
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
        let AslResponse::Error(err) = response else {
            bail!("unexpected: {response:?}");
        };
        assert_eq!(err.error_code, 105, "{err:?}");
        assert_eq!(
            err.error_message, "not implemented: inner request with Transfer-Encoding",
            "{err:?}"
        );
    }
    drop(echo_server);
    Ok(())
}

/// With an underscore the header is not `Content-Length` to anyone: the request arrives framed
/// by its real body.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_content_length_with_underscore_does_not_frame(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let echo_url = target.join("echo/")?;
    let payload = b"hello, relay";
    let mut inner = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("POST", echo_url.as_str())?,
        Method::POST,
        echo_url.as_str().parse()?,
        Some(HashMap::from([("content_length", "4096".to_string())])),
    )?;
    inner.extend_from_slice(payload);

    // nginx would wait for the announced bytes if it took the header for a length
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None),
    )
    .await
    .context("inner request was not answered")??;
    drop(echo_server);
    let AslResponse::Body(body) = response else {
        bail!("unexpected: {response:?}");
    };
    let echo: Echo = serde_json::from_slice(&body)?;
    assert_eq!(
        echo.headers.get("content-length").map(String::as_str),
        Some(payload.len().to_string().as_str()),
        "{:?}",
        echo.headers
    );
    Ok(())
}

/// Status, headers (names lowercased) and body of a serialized inner response.
fn parse_inner_response(raw: &[u8]) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(head_len) = response.parse(raw)? else {
        bail!("partial inner response");
    };
    let headers = response
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_ascii_lowercase(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();
    Ok((
        response.code.context("status")?,
        headers,
        raw[head_len..].to_vec(),
    ))
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// The inner response is a message of its own: the framing of the loopback hop it was read
/// from must not show in it. A chunked upstream answer arrives decoded, with its length stated
/// and without the hop's `Transfer-Encoding` and `Connection`.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_response_is_reframed(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    // chunked by the upstream and by nginx; known length; nginx's own 404
    for (path, want_status, want_body) in [
        ("echo/chunked", 200, Some("chunk one, chunk two")),
        ("empty.json", 200, None),
        ("doc/none", 404, None),
    ] {
        let url = target.join(path)?;
        let inner = encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof("GET", url.as_str())?,
            Method::GET,
            url.as_str().parse()?,
            None,
        )?;
        let raw = asl_request_raw(&tokens, &mut asl_session, target.clone(), &inner).await?;
        let (status, headers, body) = parse_inner_response(&raw)?;

        assert_eq!(status, want_status, "{path}");
        if let Some(want_body) = want_body {
            assert_eq!(String::from_utf8_lossy(&body), want_body, "{path}");
        }
        for hop_by_hop in ["transfer-encoding", "connection", "keep-alive"] {
            assert!(
                header_values(&headers, hop_by_hop).is_empty(),
                "{path}: {hop_by_hop} in {headers:?}"
            );
        }
        assert_eq!(
            header_values(&headers, "content-length"),
            [body.len().to_string()],
            "{path}: {headers:?}"
        );
    }
    drop(echo_server);
    Ok(())
}

/// The answer to an inner HEAD keeps the length the body would have had (RFC 9110 §8.6).
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_head_response_keeps_content_length(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let url = target.join("empty.json")?;
    let mut lengths = Vec::new();
    for method in [Method::GET, Method::HEAD] {
        let inner = encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof(method.as_str(), url.as_str())?,
            method.clone(),
            url.as_str().parse()?,
            None,
        )?;
        let raw = asl_request_raw(&tokens, &mut asl_session, target.clone(), &inner).await?;
        let (status, headers, body) = parse_inner_response(&raw)?;
        assert_eq!(status, 200, "{method}");
        if method == Method::HEAD {
            assert!(body.is_empty(), "{method}: {body:?}");
        } else {
            assert!(!body.is_empty(), "{method}");
        }
        let [length] = header_values(&headers, "content-length")[..] else {
            bail!("{method}: {headers:?}");
        };
        lengths.push(length.to_string());
    }
    assert_eq!(lengths[0], lengths[1]);
    Ok(())
}

/// Access-log line of `GET /doc/<name>` (a 404 here). The shared test log also holds the error
/// log, whose `request: "GET ..."` suffix must not count as an access-log hit.
fn doc_access_line(name: &str) -> String {
    format!("GET /doc/{name} HTTP/1.1\" 404")
}

/// Waits until the shared access log contains `needle`.
async fn wait_for_access_log(needle: &str) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if std::fs::read_to_string("./prefix/test.log").is_ok_and(|log| log.contains(needle)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .with_context(|| format!("{needle} not in access log"))
}

fn access_log_contains(needle: &str) -> Result<bool> {
    Ok(std::fs::read_to_string("./prefix/test.log")?.contains(needle))
}

/// Access-log filter for the ASL loopback hop: only a request from 127.0.0.1 that carries the
/// marker is dropped from the log; plain requests are logged, marked or not.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn access_log_drops_only_marked_loopback_requests(
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;
    let base = nginx.url().await?;
    let client = reqwest::Client::new();
    let get = |path: &str, marked: bool| {
        let mut req = client.get(base.join(path).expect("url"));
        if marked {
            req = req.header("zeta-asl-inner", "1");
        }
        req.send()
    };

    // marked first, plain second: the plain line proves the log was written up to here
    get("doc/log-marked-loopback", true).await?;
    get("doc/log-plain-loopback", false).await?;
    wait_for_access_log(&doc_access_line("log-plain-loopback")).await?;
    assert!(
        !access_log_contains(&doc_access_line("log-marked-loopback"))?,
        "marked loopback request was logged"
    );

    // a different marker value is not the PEP's marker
    get("doc/log-other-marker", false).await?;
    client
        .get(base.join("doc/log-wrong-value")?)
        .header("zeta-asl-inner", "0")
        .send()
        .await?;
    wait_for_access_log(&doc_access_line("log-other-marker")).await?;
    wait_for_access_log(&doc_access_line("log-wrong-value")).await?;
    Ok(())
}

/// A client from outside cannot silence its own access-log line by sending the marker: the
/// filter also requires the peer to be 127.0.0.1. Needs a non-loopback local address.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn access_log_keeps_marked_request_from_non_loopback_peer(
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;
    // address of the default route; connect() on UDP sends nothing
    let local_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|()| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip());
    let Ok(local_ip) = local_ip.map_err(|err| eprintln!("no non-loopback address: {err}")) else {
        return Ok(());
    };
    if local_ip.is_loopback() {
        eprintln!("skipping: no non-loopback address");
        return Ok(());
    }

    let port = nginx.url().await?.port().context("port")?;
    let response = reqwest::Client::new()
        .get(format!("http://{local_ip}:{port}/doc/log-marked-external"))
        .header("zeta-asl-inner", "1")
        .send()
        .await?;
    assert!(response.status().as_u16() > 0);
    wait_for_access_log(&doc_access_line("log-marked-external")).await?;
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_forward_client_ip(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let echo_url = target.join("echo/")?;
    let inner = encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof("GET", echo_url.as_str())?,
        Method::GET,
        echo_url.as_str().parse()?,
        None,
    )?;

    let token_ip = tokens.access_token_data.claims.ip_address.clone();
    let expected = format!("for=\"{}\"", token_ip.clone());
    // X-Real-IP (typical F5 NIC / nginx real_ip_header setting)
    let mut outer_headers = HeaderMap::new();
    outer_headers.insert("x-real-ip", token_ip.clone().try_into()?);

    let response = valid_asl_request(
        &tokens,
        &mut asl_session,
        target.clone(),
        &inner,
        Some(outer_headers),
    )
    .await?;

    match response {
        AslResponse::Body(body) => {
            let echo: Echo = serde_json::from_slice(&body)?;
            let forwarded = echo
                .headers
                .get("forwarded")
                .context("forwarded header missing from echo response")?;
            assert!(
                forwarded.contains(&expected),
                "expected {expected} in forwarded header, got: {forwarded}"
            );
        }
        response => bail!("unexpected: {response:?}"),
    };

    // X-Forwarded-For (typical reverse proxy setting)
    let mut outer_headers = HeaderMap::new();
    outer_headers.insert("x-forwarded-for", token_ip.clone().try_into()?);

    let response = valid_asl_request(
        &tokens,
        &mut asl_session,
        target.clone(),
        &inner,
        Some(outer_headers),
    )
    .await?;

    match response {
        AslResponse::Body(body) => {
            let echo: Echo = serde_json::from_slice(&body)?;
            let forwarded = echo
                .headers
                .get("forwarded")
                .context("forwarded header missing from echo response")?;
            assert!(
                forwarded.contains(&expected),
                "expected {expected} in forwarded header, got: {forwarded}"
            );
        }
        response => bail!("unexpected: {response:?}"),
    };

    // RFC 7239 Forwarded header with for=, host= matching the loopback so eigenurl stays the same
    let host_port = format!(
        "{}:{}",
        target.host_str().context("target host")?,
        target.port().context("target port")?
    );
    let mut outer_headers = HeaderMap::new();
    outer_headers.insert(
        "forwarded",
        HeaderValue::from_str(&format!("for={token_ip};host={host_port};proto=http"))?,
    );

    let response = valid_asl_request(
        &tokens,
        &mut asl_session,
        target.clone(),
        &inner,
        Some(outer_headers),
    )
    .await?;

    match response {
        AslResponse::Body(body) => {
            let echo: Echo = serde_json::from_slice(&body)?;
            let forwarded = echo
                .headers
                .get("forwarded")
                .context("forwarded header missing from echo response")?;
            assert!(
                forwarded.contains(&expected),
                "expected {expected} in forwarded header, got: {forwarded}"
            );
        }
        response => bail!("unexpected: {response:?}"),
    };

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn cid_expiry(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;

    let tokens = context.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let inner = encode_valid_http_request(
        &tokens,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        None,
    )?;

    let control_client = nginx.control_client().await?;

    // NOTE:
    // The removal of expired sessions is immediate, on access.
    //
    // In production, we also probabilistically clean up stale sessions that are not accessed (in 1%
    // of {start,continue}_session calls). This is done in a non-blocking way.
    //
    // During integration tests this auto-cleanup is *not* random — it is either never or always,
    // defaulting to never on startup, and blocking.
    //
    // The observable difference: on access, the error is AslSessionExpired (403, "expired"); after
    // auto-cleanup the cid is simply unknown (403, code 9, A_26924). Both cases are tested here.

    // expire cid and try otherwise valid request
    control_client
        .expire_cid(tarpc::context::current(), asl_session.cid.clone())
        .await??;

    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;
    match response {
        AslResponse::HttpError(err) => {
            assert!(err.error == "AslSessionExpired");
            // @0 as expire_cid sets state.expires=0
            assert!(
                err.error_description
                    == Some(format!("ASL session expired: {} (@0)", asl_session.cid))
            );
        }
        response => bail!("unexpected: {response:?}"),
    };

    // expired cid should be removed now
    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

    match response {
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            // A_26924: unknown CID
            assert!(err.error_code == 9);
            assert!(err.error_message == "unknown CID");
        }
        response => bail!("unexpected: {response:?}"),
    };

    // now toggle always_expire…
    control_client
        .set_always_expire_cid(tarpc::context::current(), true)
        .await??;

    // …and acquire a new cid…
    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    // …that expired.
    control_client
        .expire_cid(tarpc::context::current(), asl_session.cid.clone())
        .await??;

    let response =
        valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

    match response {
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            // should be removed by cleanup_expired, not on access cleanup → we skip the "expired",
            // see above.
            assert!(err.error_code == 9);
            assert!(err.error_message == "unknown CID");
        }
        response => bail!("unexpected: {response:?}"),
    };

    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn sid_expiry(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?.join("empty.json")?;
    let tokens = context.tokens().await?;

    let control_client = nginx.control_client().await?;

    // with a blocked session, request must be rejected

    control_client
        .block_sid(
            tarpc::context::current(),
            tokens.access_token_data.claims.sid.clone(),
            999,
        )
        .await??;

    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;

    assert!(resp.status() == 401);

    control_client
        .unblock_sid(
            tarpc::context::current(),
            tokens.access_token_data.claims.sid.clone(),
        )
        .await??;

    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;

    assert!(resp.status() == 200);

    // Test cleaning up expired blocks: first, block for 0s…
    control_client
        .block_sid(
            tarpc::context::current(),
            tokens.access_token_data.claims.sid.clone(),
            0,
        )
        .await??;

    // …and set always expire
    control_client
        .set_always_expire_sid(tarpc::context::current(), true)
        .await??;

    // This request will always go through (0s block duration)…
    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;
    assert!(resp.status() == 200);

    // …but the map entry should have been cleaned up as well
    let has_sid = control_client
        .has_sid(
            tarpc::context::current(),
            tokens.access_token_data.claims.sid.clone(),
        )
        .await??;
    assert!(!has_sid);

    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn sending_and_receiving_blocks(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?.join("empty.json")?;
    let tokens = context.tokens().await?;

    let blocks = Arc::new(Mutex::new(vec![]));
    let subscriber = {
        let blocks = blocks.clone();
        tokio::spawn(async move {
            let resp = SHARED_CLIENT
                .get(nginx.revocation_url().await.expect("revocation_url"))
                .header(ACCEPT, "text/event-stream")
                .send()
                .await
                .expect("SSE response")
                .error_for_status()
                .expect("SSE stream");

            let mut stream = resp.bytes_stream();
            let mut buf: Vec<u8> = Vec::new();
            while let Some(chunk) = stream.next().await {
                buf.extend_from_slice(&chunk.expect("chunk"));
                while let Some(end) = buf.windows(2).position(|w| w == b"\n\n") {
                    let event: Vec<u8> = buf.drain(..end).collect();
                    buf.drain(..2); // the \n\n event delimiter
                    if let Some(block) = parse_event(&event).expect("block") {
                        blocks.lock().await.push(block);
                    }
                }
            }
        })
    };
    let blocks = blocks.clone();

    // request with expected ip (via forwarded, see valid_get)
    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;
    assert!(resp.status() == 200);
    // there should be no blocks
    assert!(blocks.lock().await.is_empty());

    // request with unexpected ip…
    let resp = tokens
        .request_builder(
            Method::GET,
            &context.jar,
            target.clone(),
            &tokens.valid_dpop_proof("GET", target.as_str())?,
            Some("1.2.3.4"),
        )?
        .send()
        .await?;
    // …triggering no-travel error…
    assert!(resp.status() == 401);
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "ImpossibleTravel");
    // …and broadcasting a new block, which our subscriber should (also) see.
    let sid = tokens.access_token_data.claims.sid.clone();
    tokio::time::timeout(Duration::from_secs(1), async move {
        loop {
            let seen = {
                let blocks = blocks.lock().await;
                (blocks.len() == 1).then(|| blocks.first().is_some_and(|b| b.what == sid))
            };
            match seen {
                Some(matches) => {
                    assert!(matches);
                    break;
                }
                None => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        }
    })
    .await
    .context("timed out waiting for Block")?;

    // Now try to request again with the correct ip, this should trigger a 401,
    // eventually, because the sid has been blocked.

    let last_err = Rc::new(RefCell::new(None));
    let result = {
        let last_err = last_err.clone();

        tokio::time::timeout(Duration::from_secs(1), async move {
            loop {
                let last_err = last_err.clone();
                let tokens = tokens.clone();
                let target = target.clone();
                let assert = async move {
                    let resp = tokens
                        .valid_get(&context.jar, target.clone())?
                        .send()
                        .await?;
                    if resp.status() != 401 {
                        bail!("wrong status; want 401, got {}", resp.status());
                    }
                    let error: HttpZetaErrorResponse = resp.json().await?;
                    if error.error != "RevokedSession" {
                        bail!("wrong error; want RevokedSession, got {}", error.error);
                    }
                    anyhow::Ok(())
                };
                match assert.await {
                    Ok(()) => break,
                    Err(err) => {
                        last_err.borrow_mut().replace(err);
                    }
                }
            }
        })
        .await
    };
    if result.is_err() {
        bail!(
            "timed out waiting for blocked response, last_err={:#?}",
            last_err.borrow()
        );
    }

    subscriber.abort();
    Ok(())
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn error_responses(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let echo_sever = nginx.start_echo_server().await;
    let target = nginx.url().await?.join("echo-with-popp/")?;

    let tokens = context.tokens().await?;

    // missing popp header, to get 400
    let resp = tokens
        .valid_get(&context.jar, target.clone())?
        .send()
        .await?;

    assert!(resp.status() == 400);
    // A_29850: PoPP errors are addressed to the caller, not the ZETA-Client.
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "PoPPMissing error must not carry zeta-error-origin"
    );
    assert!(
        resp.headers()
            .iter()
            .any(|(name, value)| *name == "content-type" && *value == "application/json")
    );
    let response_json: HttpZetaErrorResponse = resp.json().await?;
    assert!(response_json.error == "PoPPMissing");
    assert!(response_json.error_description == Some("PoPP header missing".to_string()));
    assert!(
        response_json.error_uri
            == Some(
                nginx
                    .url()
                    .await?
                    .join("/doc/errors/PoPPMissing.html")?
                    .into()
            )
    );

    // forwarded header must include "for": no-travel enforcement
    let forwarded = format!(
        "for=\"{}\";host=example.invalid",
        tokens.access_token_data.claims.ip_address
    );

    // uses Forwarded, X-Forwarded, or Host for error base uri
    for (header, value) in [
        ("forwarded", forwarded.as_str()),
        ("x-forwarded-host", "example.invalid"),
        ("host", "example.invalid"),
    ] {
        // need to crate dpop manually because of overriden host
        let dpop = create_dpop_proof(
            &context.registration,
            "GET",
            "http://example.invalid/echo-with-popp/",
            Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
                &tokens.access_token,
            ))),
            None,
        )?;
        let mut req = SHARED_CLIENT
            .get(target.clone())
            .bearer_auth(&tokens.access_token)
            .header("dpop", &dpop)
            .header(header, value);
        if header != "forwarded" {
            req = req.header(
                "forwarded",
                format!(
                    "for=\"{}\"",
                    tokens.access_token_data.claims.ip_address.clone()
                ),
            );
        }
        let resp = req.send().await?;

        let response_json: HttpZetaErrorResponse = resp.json().await?;
        assert!(
            response_json.error_uri
                == Some("http://example.invalid/doc/errors/PoPPMissing.html".parse()?)
        );
    }

    echo_sever.abort();
    let _ = echo_sever.await;

    Ok(())
}

/// Verify that nginx serves a TLS certificate obtained via the HSM proxy provider.
/// Connects to nginx over TLS, extracts the peer certificate, then fetches the same
/// key_id's certificate directly from hsm_sim and compares SPKI.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn hsm_proxy_tls(#[future(awt)] nginx: NginxLease) -> Result<()> {
    nginx.wait_ready().await?;

    // Build a client with tls_info enabled so we can extract the peer certificate
    let client = test_client_builder(true).tls_info(true).build()?;

    let tls_url = nginx.tls_url().await?.join("ready/")?;
    let resp = client.get(tls_url).send().await?;
    assert!(resp.status() == 200);

    let tls_info = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .expect("tls_info missing — was .tls_info(true) set on the client?");

    let peer_cert_der = tls_info
        .peer_certificate()
        .expect("no peer certificate from TLS connection");
    let peer_cert = openssl::x509::X509::from_der(peer_cert_der)?;

    // Compare the SPKI (public key) from the TLS cert against what hsm_sim derives.
    // We can't compare full certs because ECDSA signatures are non-deterministic.
    let mut hsm_client = nginx.hsm_sim_client().await?;

    let pub_resp = hsm_client
        .get_public_key(hsm_sim::proto::GetPublicKeyRequest {
            key_id: "tls.p256".to_string(),
        })
        .await?
        .into_inner();

    let peer_pubkey_der = peer_cert.public_key()?.public_key_to_der()?;
    assert!(
        peer_pubkey_der == pub_resp.public_key_der,
        "TLS peer cert SPKI does not match hsm_sim key for tls.p256"
    );

    Ok(())
}

/// Verify that the ASL handshake includes a valid OCSP response when the OCSP responder is running.
/// Starts the OCSP responder, performs an ASL handshake, and checks that M2's
/// SignedAslKeys contains a non-empty ocsp_response that decodes as a valid OCSP response.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_ocsp_stapling(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let tokens = context.tokens().await?;

    // Handshake with OCSP capture — the verify callback extracts the OCSP response from M2
    let jar = Jar::default();
    let (_cid, _state, ocsp_response) = asl_handshake_with_ocsp(&tokens, jar, target).await?;

    assert!(
        ocsp_response.is_some(),
        "M2 SignedAslKeys did not contain an OCSP response — is the OCSP responder running?"
    );

    // Verify the OCSP response is well-formed
    let ocsp_bytes = ocsp_response.unwrap();
    let ocsp: x509_ocsp::OcspResponse =
        der::Decode::from_der(&ocsp_bytes).context("decode OCSP response from M2")?;
    assert!(
        ocsp.response_status == x509_ocsp::OcspResponseStatus::Successful,
        "OCSP response status: {:?}",
        ocsp.response_status
    );

    Ok(())
}

/// A_29851: a 404 of the PEP itself (here nginx's own, for a missing file) carries no
/// `zeta-error-origin`.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn error_origin_absent_on_pep_404(#[future(awt)] nginx: NginxLease) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?.join("doc/nonexistent")?;
    let resp = SHARED_CLIENT.get(target).send().await?;

    assert_eq!(resp.status().as_u16(), 404);
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "PEP 404 must not carry zeta-error-origin"
    );
    Ok(())
}

/// Verify that nginx does not expose its version in the Server header on error responses.
/// `server_tokens off` must be set in the http block.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn server_tokens_hidden(#[future(awt)] nginx: NginxLease) -> Result<()> {
    nginx.wait_ready().await?;

    // /doc/ has pep off and serves static files — requesting a non-existent path triggers a
    // native nginx 404 response whose Server header we can inspect.
    let target = nginx.url().await?.join("doc/nonexistent")?;
    let resp = SHARED_CLIENT.get(target).send().await?;
    assert!(resp.status() == 404);

    assert!(
        resp.headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "nginx"),
        "Server header must be 'nginx' without version (server_tokens off), got: {:?}",
        resp.headers().get("server")
    );

    Ok(())
}

/// A pep-protected proxy_pass location that omits `include proxy_headers.conf;` must be rejected
/// with 500 (ProxyHeadersMissing) instead of forwarding the client's credentials unstripped.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn proxy_headers_enforcement(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;
    let _echo_server = nginx.start_echo_server().await;
    let target = nginx.url().await?.join("echo-no-headers/")?;

    let tokens = context.tokens().await?;
    let resp = tokens.valid_get(&context.jar, target)?.send().await?;

    assert!(resp.status() == 500, "want 500, got {}", resp.status());
    // A_29851: a PEP error with a status other than 401/403 must not carry the header.
    assert!(
        resp.headers().get("zeta-error-origin").is_none(),
        "ProxyHeadersMissing error (500) must not carry zeta-error-origin"
    );
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(
        error.error == "ProxyHeadersMissing",
        "want ProxyHeadersMissing, got {}",
        error.error
    );

    Ok(())
}

/// ASL handler must not forward absolute inner requests (e.g. https://example.com or //example.com)
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_no_absolute_inner(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;

    let tokens = context.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    for inner_url in [
        "https://example.com/",
        "https://example.com/path",
        "https://example.com/path/",
        "//example.com",
        "unix:/tmp",
        &target.as_str().replacen("http:", "file:/", 1),
        "http://127.0.0.1:1/",
        "http://localhost:1/",
    ] {
        let inner_dpop = tokens.valid_dpop_proof("GET", inner_url)?;

        // locally parse the test url to construct the host header
        let inner_url = Url::options().base_url(Some(&target)).parse(inner_url)?;
        let host_port = format!(
            "{}:{}",
            target.host_str().context("host_str")?,
            target
                .port_or_known_default()
                .context("port_or_known_default")?
        );
        let inner =
            format!("GET {inner_url} HTTP/1.1\r\nhost: {host_port}\r\ndpop: {inner_dpop}\r\n\r\n")
                .into_bytes();

        let response =
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

        match response {
            AslResponse::Error(err) => {
                assert!(err.error_code == 101);
                // "… is not in origin-form" or "… is not relative to …"; the target itself stays
                // out of the message, which is logged too (A_27260)
                assert!(
                    err.error_message.starts_with(
                        "bad request: error resolving request target: inner request target is not "
                    ),
                    "{}",
                    err.error_message
                );
                assert!(
                    !err.error_message.contains(inner_url.as_str()),
                    "{}",
                    err.error_message
                );
            }
            response => bail!("unexpected: {response:?}"),
        }
    }

    Ok(())
}

/// ASL handler should not follow redirects returned by upstreams itself.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_no_redirects(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    // echoserver sends redirections for these codes that pep should not follow
    for code in [301, 302, 308] {
        // /echo/* is forwarded to http://echo_server/* by proxy_pass, see ../misc/nginx.conf.tpl
        let echo_url = target.join(&format!("echo/{code}"))?;
        let inner = encode_http_request(
            &tokens.access_token,
            &tokens.valid_dpop_proof("GET", echo_url.as_str())?,
            Method::GET,
            echo_url.as_str().parse()?,
            None,
        )?;

        let response =
            valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await?;

        match response {
            AslResponse::Redirection((status, location)) => {
                assert_eq!(code, status);
                assert_eq!(location, "/echo/gotofail");
            }
            response => bail!("unexpected: {response:?}"),
        };
        assert!(
            !GOTO_FAIL_CALLED.load(Ordering::Relaxed),
            "{} was unexpectedly called; pep should not follow redirections, but pass them as-is (code={code})",
            target.join("/echo/gotofail").unwrap(),
        )
    }

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

/// The client-chosen inner Host must not reach the loopback hop (it feeds e.g. nginx's directory
/// redirect Location); the outer request's Host is used instead.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_host_pinned(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let outer_host = format!(
        "{}:{}",
        target.host_str().context("host_str")?,
        target
            .port_or_known_default()
            .context("port_or_known_default")?
    );

    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    let url = target.join("host")?;
    let dpop = tokens.valid_dpop_proof("GET", url.as_str())?;
    let inner = format!(
        "GET {} HTTP/1.1\r\nhost: attacker.invalid\r\nauthorization: DPoP {}\r\ndpop: {dpop}\r\n\r\n",
        url.path(),
        tokens.access_token
    )
    .into_bytes();

    match valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await? {
        AslResponse::Body(body) => assert_eq!(String::from_utf8(body)?, outer_host),
        response => bail!("want body, got {response:?}"),
    }

    Ok(())
}

/// An origin-form inner target whose path looks like an absolute URL must still be sent to this
/// PEP's own listener, never to the host named in the path. The echo server is reachable at
/// http://127.0.0.1:{echo_port}/ directly; if the PEP resolved "/http://127.0.0.1:{echo_port}/"
/// to that URL, the echo JSON would come back through the tunnel.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl_inner_target_stays_local(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;
    nginx.wait_ready().await?;

    let target = nginx.url().await?;
    let port = target.port_or_known_default().context("port")?;
    let echo_port = port + 100; // see NginxLease::start_echo_server
    let host_port = format!("{}:{port}", target.host_str().context("host_str")?);

    let token_dispenser = context.token_dispenser().await?;
    let tokens = token_dispenser.tokens().await?;

    let mut asl_session = asl_handshake(&tokens, target.clone()).await?;

    for path in [
        format!("/http://127.0.0.1:{echo_port}/"),
        format!("/http:127.0.0.1:{echo_port}/"),
    ] {
        // nginx merges slashes in $uri (merge_slashes), and the PEP checks the DPoP htu against
        // that normalized URI — sign what it will compare, so the request passes the PEP and
        // reaches nginx's own (non-matching) location handling.
        let htu = target.join(&path.replace("//", "/"))?;
        let dpop = tokens.valid_dpop_proof("GET", htu.as_str())?;
        let inner = format!(
            "GET {path} HTTP/1.1\r\nhost: {host_port}\r\nauthorization: DPoP {}\r\ndpop: {dpop}\r\n\r\n",
            tokens.access_token
        )
        .into_bytes();

        match valid_asl_request(&tokens, &mut asl_session, target.clone(), &inner, None).await {
            Ok(AslResponse::Body(body)) => bail!(
                "{path}: inner request escaped the PEP's own listener: {}",
                String::from_utf8_lossy(&body)
            ),
            // no location matches the path on the own listener
            Err(err) => assert!(
                err.to_string().contains("inner status: 404"),
                "{path}: want inner 404, got {err:#}"
            ),
            Ok(response) => bail!("{path}: want inner 404, got {response:?}"),
        }
    }

    echo_server.abort();
    let _ = echo_server.await;
    Ok(())
}

/// Sends a request whose client IP differs from the token's and expects the no-travel rejection.
async fn trigger_impossible_travel(
    nginx: &NginxLease,
    jar: &Jar,
    tokens: &Tokens,
    client_ip: &str,
) -> Result<()> {
    nginx.wait_ready().await?;
    let target = nginx.url().await?.join("empty.json")?;

    let resp = tokens
        .request_builder(
            Method::GET,
            jar,
            target.clone(),
            &tokens.valid_dpop_proof("GET", target.as_str())?,
            Some(client_ip),
        )?
        .send()
        .await?;
    assert!(resp.status() == 401);
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "ImpossibleTravel");
    Ok(())
}

/// A_25484-03: what the PEP *exports* over OTLP (received by the in-process receiver in
/// `common::otlp`): the attack log record carries `attackDetection.type` and `user.roles`, and the
/// `zeta.impossible_travel_count` counter is split by `user.roles`. The attack log is exported
/// only, it is not written to the console (nginx stdout).
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn impossible_travel_exported_via_otlp_only(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let client_ip = "198.51.100.3";
    let tokens = context.tokens().await?;
    trigger_impossible_travel(&nginx, &context.jar, &tokens, client_ip).await?;

    let record = common::otlp::wait_for_attack_log(client_ip).await?;
    assert_eq!(
        common::otlp::attr(&record.attributes, "attackDetection.type"),
        Some("impossible_travel")
    );
    assert_eq!(
        common::otlp::attr(&record.attributes, "user.roles"),
        Some("Leistungserbringer")
    );
    // Written to stdout synchronously, before the batched OTLP export, so it would be there by now.
    assert!(
        !common::attack_log_on_console(client_ip)?,
        "attack log for {client_ip} written to the console"
    );

    let count = common::otlp::wait_for_counter(
        "zeta.impossible_travel_count",
        "user.roles",
        "Leistungserbringer",
    )
    .await?;
    assert!(count >= 1, "count {count}");
    Ok(())
}

/// The `pep::request` span that was active when `record` was emitted.
async fn request_span_of(
    record: &opentelemetry_proto::tonic::logs::v1::LogRecord,
) -> Result<opentelemetry_proto::tonic::trace::v1::Span> {
    let at = if record.time_unix_nano != 0 {
        record.time_unix_nano
    } else {
        record.observed_time_unix_nano
    };
    common::otlp::wait_for_span_where("pep::request around the attack log", |s| {
        s.name == "pep::request" && s.start_time_unix_nano <= at && at <= s.end_time_unix_nano
    })
    .await
}

/// With the default `RUST_TRACE`, the exported trace keeps the request span but none of the
/// debug-level spans below it, whose attributes are the captured function arguments (client IP,
/// token subject, …).
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn debug_spans_not_exported_by_default(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let client_ip = "198.51.100.4";
    let tokens = context.tokens().await?;
    trigger_impossible_travel(&nginx, &context.jar, &tokens, client_ip).await?;

    let record = common::otlp::wait_for_attack_log(client_ip).await?;
    // Spans are exported in the order they end, so once the request span has arrived, its
    // descendants would have, too.
    let request_span = request_span_of(&record).await?;

    let spans = common::otlp::spans();
    let in_trace: Vec<_> = spans
        .iter()
        .filter(|s| s.trace_id == request_span.trace_id)
        .collect();
    for name in ["pep_handler", "verify_access_token", "verify_client_ip"] {
        assert!(
            !in_trace.iter().any(|s| s.name == name),
            "debug span {name} exported"
        );
    }
    for span in &in_trace {
        assert!(
            !format!("{:?}", span.attributes).contains(client_ip),
            "{}: {:?}",
            span.name,
            span.attributes
        );
    }
    Ok(())
}

/// A security event is exported as a log record only. The trace layer must not attach it to the
/// request span as a span event: that would carry the client IP and the error text to the
/// operator's trace backend.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn security_event_not_exported_as_span_event(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let client_ip = "198.51.100.5";
    let tokens = context.tokens().await?;
    trigger_impossible_travel(&nginx, &context.jar, &tokens, client_ip).await?;

    let record = common::otlp::wait_for_attack_log(client_ip).await?;
    // Spans are exported in the order they end: with the request span there, the span events of
    // the request have been exported, too.
    request_span_of(&record).await?;

    for span in common::otlp::spans() {
        assert!(
            !format!("{:?}", span.events).contains("attackDetection")
                && !format!("{:?}", span.events).contains(client_ip),
            "{}: {:?}",
            span.name,
            span.events
        );
    }
    Ok(())
}

/// The address a proof's `htu` is compared with comes from the forwarding headers and the request
/// path. A `Forwarded` host carrying a path and `#:<port>` used to end that address at the `#`
/// (the parser drops the fragment), so a proof issued for one path was accepted for a request to
/// another: here a proof for `other.json` opens `empty.json`.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn dpop_htu_is_not_taken_from_a_forwarded_host_with_a_path(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let base = nginx.url().await?;
    let real = base.join("empty.json")?; // where the request is routed to
    let other = base.join("other.json")?; // what the proof is issued for
    let port = base.port().context("port")?;
    let authority = format!("{}:{port}", base.host_str().context("host")?);

    let tokens = context.tokens().await?;
    // the token is bound to the client address the PEP is told about
    let client = &tokens.access_token_data.claims.ip_address;

    // control: with the plain forwarded host the proof does not fit the request. (Every request
    // needs a proof of its own; the PEP remembers the `jti`s.)
    let dpop = tokens.valid_dpop_proof("GET", other.as_str())?;
    let resp = SHARED_CLIENT
        .get(real.clone())
        .bearer_auth(&tokens.access_token)
        .header("dpop", &dpop)
        .header(
            "forwarded",
            format!("for=\"{client}\";host=\"{authority}\";proto=http"),
        )
        .send()
        .await?;
    assert_eq!(resp.status(), 401, "control: proof for another path");
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert_eq!(error.error, "DPoP", "control: {error:?}");

    // the host names the path of the proof and ends in `#:<port>`
    let dpop = tokens.valid_dpop_proof("GET", other.as_str())?;
    let resp = SHARED_CLIENT
        .get(real.clone())
        .bearer_auth(&tokens.access_token)
        .header("dpop", &dpop)
        .header(
            "forwarded",
            format!(
                "for=\"{client}\";host=\"{authority}{}#:{port}\";proto=http",
                other.path()
            ),
        )
        .send()
        .await?;
    // refused: no address can be built from such a host (nginx's own 500, not a ZETA error)
    let status = resp.status();
    let body = resp.text().await?;
    assert_eq!(
        status, 500,
        "the proof for another path was accepted? {body:?}"
    );

    // a host that is no host name, or a scheme that is none, is refused the same way, whichever
    // header carries it
    for (name, value) in [
        (
            "forwarded",
            format!("for=\"{client}\";host=\"pep@evil.example\";proto=http"),
        ),
        (
            "forwarded",
            format!("for=\"{client}\";host=\"{authority}\";proto=\"x y\""),
        ),
        ("x-forwarded-host", "pep;x".to_string()),
    ] {
        let dpop = tokens.valid_dpop_proof("GET", real.as_str())?;
        let resp = SHARED_CLIENT
            .get(real.clone())
            .bearer_auth(&tokens.access_token)
            .header("dpop", &dpop)
            .header(name, &value)
            .send()
            .await?;
        assert_eq!(resp.status(), 500, "{name}: {value}");
    }
    Ok(())
}

/// The request path arrives decoded from nginx and is escaped again, and the `htu` path is
/// converted to the same normal form, before the two are compared. A proof for a path with an
/// escaped `#`, `?`, `%` or space, or with a `|`, `^` or `:` that the client leaves raw (as
/// `reqwest` does) or escapes (as Python or JavaScript encoders do), fits a request for that path,
/// however the path is written (answered 404 by nginx, as the file does not exist). It does not
/// fit another path that decodes to something similar. An escaped `/` or `;` is not equal to the
/// raw one.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn dpop_htu_matches_a_request_path_with_encoded_characters(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    nginx.wait_ready().await?;

    let base = nginx.url().await?;
    let port = base.port().context("port")?;
    let authority = format!("{}:{port}", base.host_str().context("host")?);
    let tokens = context.tokens().await?;
    let client = &tokens.access_token_data.claims.ip_address;
    let forwarded = format!("for=\"{client}\";host=\"{authority}\";proto=http");

    // `./`, as `empty.json:x` would else be read as a URL with the scheme `empty.json`
    let url = |path: &str| base.join(&format!("./{path}"));
    let request = |proof_for: &str, request_path: &str| -> Result<reqwest::RequestBuilder> {
        let dpop = tokens.valid_dpop_proof("GET", url(proof_for)?.as_str())?;
        Ok(SHARED_CLIENT
            .get(url(request_path)?)
            .bearer_auth(&tokens.access_token)
            .header("dpop", dpop)
            .header("forwarded", &forwarded))
    };

    for path in [
        "empty.json%23x",
        "empty.json%3Fx",
        "empty.json%2523x",
        "empty.json%20x",
        // left raw by `url`, so by reqwest clients
        "empty.json|x",
        "empty.json^x",
        "empty.json:x",
        "empty.json@x",
        "empty.json+x",
        "empty.json;x",
        // escaped, as Python's `quote` or JavaScript's `encodeURIComponent` write them
        "empty.json%3Ax",
        "empty.json%40x",
        "empty.json%2Bx",
        "empty.json%2Cx",
    ] {
        let resp = request(path, path)?.send().await?;
        assert_eq!(resp.status(), 404, "{path}: proof for the same path");
    }

    // the same path, written differently in the proof and in the request line
    for (proof_for, request_path) in [
        ("empty.json%7Cx", "empty.json|x"),
        ("empty.json|x", "empty.json%7Cx"),
        ("empty.json%7cx", "empty.json|x"),
        ("empty.json%5Ex", "empty.json^x"),
        ("empty.json%65x", "empty.jsonex"), // `%65` is `e`: an unreserved byte
        ("empty.json%3Ax", "empty.json:x"),
        ("empty.json:x", "empty.json%3Ax"),
        ("empty.json%3ax", "empty.json%3Ax"),
        ("empty.json%40x", "empty.json@x"),
    ] {
        let resp = request(proof_for, request_path)?.send().await?;
        assert_eq!(
            resp.status(),
            404,
            "proof for {proof_for}, request for {request_path}"
        );
    }

    // `%2523` decodes to `%23`, `%23` to `#`: different paths, so the proof does not carry over
    let resp = request("empty.json%23x", "empty.json%2523x")?
        .send()
        .await?;
    assert_eq!(resp.status(), 401, "proof for another path");

    // An escaped `/` or `;` in the proof is not equal to the raw one, and nginx hands over the
    // decoded `/` or `;`: a proof for the escaped form never fits, so a client that escapes them
    // is refused. The other direction is open: nginx hands over the same path for `/x%2Fy` and
    // `/x/y`, so a proof for the raw one also fits a request that carried `%2F`. That is a limit
    // of comparing with the decoded path.
    for path in ["empty.json%2Fx", "empty.json%3Bx"] {
        let resp = request(path, path)?.send().await?;
        assert_eq!(resp.status(), 401, "{path}: escaped structure character");
    }
    Ok(())
}
