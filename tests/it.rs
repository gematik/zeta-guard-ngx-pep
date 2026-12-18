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

use anyhow::{Context, Result, bail};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use http::{HeaderMap, HeaderValue, Method, Uri};
use jsonwebtoken::get_current_timestamp;
use ngx_pep::client::asl::{
    AslResponse, asl_handshake, asl_handshake_with_ocsp, asl_request, asl_request_with_dpop,
    encode_http_request, encode_http_request_with_dpop,
};
use rstest::rstest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use ngx_pep::client::{
    admission_from_x509, create_dpop_proof, create_popp_token, get_with_dpop,
    insecure_access_token_sub, read_smcb_p12, test_popp_token_payload,
};
mod common;
use common::{NginxLease, TestContext, context, nginx};

use crate::common::echo::{Echo, upgrade_request_status, ws_request};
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
    let access_token = context.access_token().await?;

    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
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
    let resp = context.client.get(target.clone()).send().await?;
    assert!(resp.status() == 401);

    // zeta-api-version also for 401s
    assert!(
        resp.headers()
            .get("zeta-api-version")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == env!("CARGO_PKG_VERSION"))
    );

    // missing access token
    let dpop = create_dpop_proof(
        &context.registration,
        "GET",
        target.as_str(),
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            &access_token,
        ))),
        None,
    )?;
    let resp = context
        .client
        .get(target.clone())
        .header("dpop", &dpop)
        .send()
        .await?;
    assert!(resp.status() == 401);

    // missing dpop proof
    let resp = context
        .client
        .get(target.clone())
        .bearer_auth(&access_token)
        .send()
        .await?;
    assert!(resp.status() == 401);

    // incorrect dpop proof
    let incorrect_dpop = create_dpop_proof(
        &context.registration,
        "POST",
        target.as_str(),
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            &access_token,
        ))),
        None,
    )?;
    let resp = context
        .client
        .get(target.clone())
        .bearer_auth(&access_token)
        .header("dpop", &incorrect_dpop)
        .send()
        .await?;
    assert!(resp.status() == 401);

    let incorrect_dpop_ath = create_dpop_proof(
        &context.registration,
        "GET",
        target.as_str(),
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            "invalid_ath",
        ))),
        None,
    )?;
    let resp = context
        .client
        .get(target.clone())
        .bearer_auth(&access_token)
        .header("dpop", &incorrect_dpop_ath)
        .send()
        .await?;
    assert!(resp.status() == 401);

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

    let access_token = context.access_token().await?;

    // missing popp header
    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
    .send()
    .await?;

    assert!(resp.status() == 400);

    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "PoPPMissing");

    // invalid popp header
    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
    .header("popp", "garbage")
    .send()
    .await?;

    assert!(resp.status() == 403);

    // valid

    let popp_p12 = context.popp_p12()?;
    let popp_p12_pass = context.popp_p12_pass()?;
    let popp_p12_alias = context.popp_p12_alias()?;
    let now = get_current_timestamp();
    let iat = now;
    let proof_time = now - 10;
    let popp = create_popp_token(
        &insecure_access_token_sub(&access_token)?,
        &popp_p12,
        &popp_p12_pass,
        &popp_p12_alias,
        iat,
        proof_time,
    )
    .await?;

    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
    .header("popp", &popp)
    // A_25669-01 (ZETAP-992): client-supplied ZETA-* headers must be overwritten by the PEP, not
    // cause a 500 (conflict) nor leak upstream. The decode/parse + cert/client_id assertions below
    // would fail if any FAKE value survived.
    .header("zeta-user-info", "FAKE_USER_INFO")
    .header("zeta-client-data", "FAKE_CLIENT_DATA")
    .header("zeta-popp-token-content", "FAKE_POPP_CONTENT")
    // A_28439: an existing Forwarded element must be preserved and the PEP's own element appended.
    .header("forwarded", "for=testclient;proto=https")
    .send()
    .await?;

    assert!(resp.status() == 200);

    let echo: Echo = resp.json().await?;

    // A_28439: the PEP updates the Forwarded header (RFC 7239) — the client's element is kept and
    // the PEP appends its own (by=_zetapep …).
    let forwarded = &echo.headers["forwarded"];
    assert!(
        forwarded.starts_with("for=testclient;proto=https"),
        "existing Forwarded element not preserved: {forwarded}"
    );
    assert!(
        forwarded.contains("by=_zetapep"),
        "PEP did not append its own Forwarded element: {forwarded}"
    );

    // test headers passed to upstream
    let user_info: String = Base64::decode_vec(&echo.headers["zeta-user-info"])?.try_into()?;
    let user_info: ZetaUserInfo = serde_json::from_str(&user_info)?;

    let (cert, _key) = read_smcb_p12(&context.it_p12(), &context.it_p12_pass()).await?;
    let admission = admission_from_x509(&cert)?;
    let profession_info = admission.single_profession_info()?;
    assert!(Some(user_info.identifier.clone()) == profession_info.registration_number()?);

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
    let popp_token: Value = serde_json::from_str(&popp_token)?;
    let expected_popp_token =
        test_popp_token_payload(&insecure_access_token_sub(&access_token)?, iat, proof_time);
    assert!(popp_token == expected_popp_token);

    // don't pass on zeta-client-data unless configured, A_26492-02
    let target_without_client_data = nginx.url().await?.join("echo/")?;

    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target_without_client_data.clone(),
    )?
    .send()
    .await?;

    assert!(resp.status() == 200);

    let echo: Echo = resp.json().await?;
    assert!(
        !echo.headers.contains_key("zeta-client-data"),
        "zeta-client-data present when it shouldn't"
    );

    // A_25669-01 (ZETAP-992): client-supplied ZETA-* headers must never reach the upstream
    // unmodified, even on a location that does not set them itself: here PoPP is not required and
    // client-data forwarding is off, so the PEP adds neither — both fake headers must be stripped,
    // and the always-set zeta-user-info must be overwritten (not the fake value).
    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target_without_client_data.clone(),
    )?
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

    // invalid actorId
    let now = get_current_timestamp();
    let iat = now;
    let proof_time = now - 10;
    let popp = create_popp_token(
        "invalid",
        &popp_p12,
        &popp_p12_pass,
        &popp_p12_alias,
        iat,
        proof_time,
    )
    .await?;

    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
    .header("popp", &popp)
    .send()
    .await?;

    assert!(resp.status() == 403);
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert!(error.error == "PoPPInvalidActor");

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
    let access_token = context.access_token().await?;

    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
    .send()
    .await?;

    // Upstream returned 200; pep must have replaced it with a 500 ZetaError::Proxy.
    assert!(resp.status() == 500, "got status {}", resp.status());

    // The upstream header itself must not be propagated.
    assert!(resp.headers().get("zeta-cause").is_none());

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

    let access_token = context.access_token().await?;
    let dpop = create_dpop_proof(
        &context.registration,
        "GET",
        target,
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            &access_token,
        ))),
        None,
    )?;

    let resp = ws_request(target.parse()?, &access_token, &dpop, 42u8).await?;
    // echo ws is expected to return the given u8
    assert!(resp == 42u8);

    echo_sever.abort();
    let _ = echo_sever.await;

    Ok(())
}

/// A WebSocket location must only upgrade to `websocket`. With any other protocol that the
/// upstream accepts (e.g. `h2c`), the client would get a tunnel past the PEP.
#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_to_other_protocol_is_rejected(
    #[future(awt)] context: &TestContext,
    #[future(awt)] nginx: NginxLease,
) -> Result<()> {
    let echo_server = nginx.start_echo_server().await;

    nginx.wait_ready().await?;
    let target = nginx.url().await?.join("echo/ws/")?;
    let target = target.as_str();

    let access_token = context.access_token().await?;
    let dpop = create_dpop_proof(
        &context.registration,
        "GET",
        target,
        Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
            &access_token,
        ))),
        None,
    )?;

    for protocol in ["h2c", "x-unknown-protocol"] {
        let status =
            upgrade_request_status(target.parse()?, &access_token, &dpop, protocol).await?;
        assert_eq!(http::StatusCode::BAD_REQUEST, status, "{protocol}");
    }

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

    let access_token = context.access_token().await?;
    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target,
    )?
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

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn asl(#[future(awt)] context: &TestContext, #[future(awt)] nginx: NginxLease) -> Result<()> {
    nginx.wait_ready().await?;

    let target = nginx.url().await?;

    let access_token = context.access_token().await?;

    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

    let inner = encode_http_request(
        &context.registration,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        &access_token,
        None,
    )?;

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;
    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            // empty.json is {}
            assert!(result == json!({}));
        }
        AslResponse::Error(err) => bail!("want body, got asl error {err:?}"),
        AslResponse::HttpError(err) => bail!("want body, got http error {err:?}"),
    }

    let inner_invalid = [0u8; 1];
    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        1,
        &inner_invalid,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(_) => {
            bail!("want error, got body");
        }
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            assert!(err.error_code == 102);
            assert!(err.error_message == "internal error: unparseable inner request");
        }
        AslResponse::HttpError(err) => bail!("want asl error, got http error {err:?}"),
    }

    let inner_invalid = [0u8; 0];
    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        1,
        &inner_invalid,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(_) => {
            bail!("want error, got body");
        }
        AslResponse::Error(err) => {
            // sic, A_26928
            assert!(err.message_type == "Error");
            assert!(err.error_code == 6);
            assert!(err.error_message == "bad format: extended ciphertext");
        }
        AslResponse::HttpError(err) => bail!("want asl error, got http error {err:?}"),
    };

    // access phase errors on /ASL/<cid> lead to application/json errors, not application/cbor

    let inner = encode_http_request(
        &context.registration,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        &access_token,
        None,
    )?;

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        "invalid",
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(_) => bail!("want error, got body"),
        AslResponse::Error(err) => bail!("want body, got asl error {err:?}"),
        AslResponse::HttpError(err) => {
            assert!(err.error == "AccessToken");
            assert!(
                err.error_description
                    == Some("access token error: while decoding authorization token header".into())
            );
        }
    }

    // access phase errors in the inner request lead to error in asl_request helper

    let inner = encode_http_request(
        &context.registration,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        "invalid",
        None,
    )?;

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await;
    assert!(response.is_err_and(|e| e.to_string() == "inner status: 401 Unauthorized"));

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

    let access_token = context.access_token().await?;

    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

    fn encoded_inner(target_uri: Uri, access_token: &str, dpop: String) -> Result<Vec<u8>> {
        let mut inner_headers = HashMap::new();
        // any inner {x-,}forwarded{,-*} header should still be tolerated, but ignored
        inner_headers.insert("X-Forwarded-For", "something");
        inner_headers.insert("X-Forwarded-Host", "anotherthing");
        inner_headers.insert("X-Forwarded-Proto", "https");
        inner_headers.insert("X-Forwarded-Port", "123");
        inner_headers.insert("Forwarded", "host=somehost;proto=https");
        encode_http_request_with_dpop(target_uri, access_token, dpop, Some(inner_headers))
    }

    let url = target.join("empty.json")?;
    let url = url.as_str();
    let ath = Base64UrlUnpadded::encode_string(&Sha256::digest(&access_token));

    // No outer {x-,}forwarded{,-*}
    let dpop = create_dpop_proof(&context.registration, "GET", url, Some(&ath), None)?;
    let inner = encoded_inner(url.parse()?, &access_token, dpop)?;

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(body) => {
            let result: Value = serde_json::from_slice(&body)?;
            // empty.json is {}
            assert!(result == json!({}));
        }
        AslResponse::Error(err) => bail!("want body, got asl error {err:?}"),
        AslResponse::HttpError(err) => bail!("want body, got http error {err:?}"),
    };

    // outer x-forwarded-*
    let url = "https://forwarded.invalid:4444/empty.json";
    let inner_dpop = create_dpop_proof(&context.registration, "GET", url, Some(&ath), None)?;
    let inner = encoded_inner(url.parse()?, &access_token, inner_dpop)?;

    let mut outer_headers = HeaderMap::new();
    // ignored for the purposes of eigenurl, but is commonly set by proxies
    outer_headers.insert("x-forwarded-for", HeaderValue::from_str("client")?);
    outer_headers.insert("x-forwarded-proto", HeaderValue::from_str("https")?);
    outer_headers.insert(
        "x-forwarded-host",
        HeaderValue::from_str("forwarded.invalid")?,
    );
    // header names case insensitive
    outer_headers.insert("X-Forwarded-Port", HeaderValue::from_str("4444")?);
    let outer_dpop = create_dpop_proof(
        &context.registration,
        "POST",
        &format!("https://forwarded.invalid:4444{cid}"),
        Some(&ath),
        None,
    )?;

    let response = asl_request_with_dpop(
        &outer_dpop,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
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
        AslResponse::Error(err) => bail!("want body, got asl error {err:?}"),
        AslResponse::HttpError(err) => bail!("want body, got http error {err:?}"),
    };

    // outer with both forwarded and x-forwarded-* — forwarded takes precedence (see
    // `RequestOps::eigenurl_parts`)
    let url = "https://forwarded.invalid:4444/empty.json";
    let inner_dpop = create_dpop_proof(&context.registration, "GET", url, Some(&ath), None)?;
    let inner = encoded_inner(url.parse()?, &access_token, inner_dpop)?;

    let mut outer_headers = HeaderMap::new();

    outer_headers.insert(
        "forwarded",
        HeaderValue::from_str("by=forwarder;for=client;host=forwarded.invalid:4444;proto=https")?,
    );
    // these should be ignored due to the presence of forwarded:
    outer_headers.insert("x-forwarded-for", HeaderValue::from_str("x-client")?);
    outer_headers.insert("x-forwarded-proto", HeaderValue::from_str("x-https")?);
    outer_headers.insert(
        "x-forwarded-host",
        HeaderValue::from_str("x-forwarded.invalid")?,
    );
    outer_headers.insert("x-forwarded-port", HeaderValue::from_str("5555")?);

    let outer_dpop = create_dpop_proof(
        &context.registration,
        "POST",
        &format!("https://forwarded.invalid:4444{cid}"),
        Some(&ath),
        None,
    )?;

    let response = asl_request_with_dpop(
        &outer_dpop,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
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
        AslResponse::Error(err) => bail!("want body, asl error {err:?}"),
        AslResponse::HttpError(err) => bail!("want body, got http error {err:?}"),
    };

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

    let access_token = context.access_token().await?;

    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

    let inner = encode_http_request(
        &context.registration,
        Method::GET,
        target.join("empty.json")?.as_str().parse()?,
        &access_token,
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
    // The observable difference is subtle — the error message mentions "expired" in the on access
    // case, and "missing" in the auto-cleanup case, but it is enough to test both cases here.

    // expire cid and try otherwise valid request
    control_client
        .expire_cid(tarpc::context::current(), cid.clone())
        .await??;

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;
    match response {
        AslResponse::Body(_) => {
            bail!("want Error, got Body");
        }
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            assert!(err.error_code == 102);
            // removal on access — clue "expired" in the message
            assert!(err.error_message == format!("internal error: expired — {cid}"));
        }
        AslResponse::HttpError(err) => bail!("want asl error, got http error {err:?}"),
    };

    // expired cid should be removed now
    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(_) => {
            bail!("want error, got body");
        }
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            assert!(err.error_code == 102);
            assert!(err.error_message == format!("internal error: missing — {cid}"));
        }
        AslResponse::HttpError(err) => bail!("want asl error, got http error {err:?}"),
    };

    // now toggle always_expire…
    control_client
        .set_always_expire(tarpc::context::current(), true)
        .await??;

    // …and acquire a new cid…
    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

    // …that expired.
    control_client
        .expire_cid(tarpc::context::current(), cid.clone())
        .await??;

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(_) => {
            bail!("want error, got body");
        }
        AslResponse::Error(err) => {
            assert!(err.message_type == "Error");
            assert!(err.error_code == 102);
            // should be removed by cleanup_expired, not on access cleanup → we skip the "expired",
            // see above.
            assert!(err.error_message == format!("internal error: missing — {cid}"));
        }
        AslResponse::HttpError(err) => bail!("want asl error, got http error {err:?}"),
    };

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

    let access_token = context.access_token().await?;

    // missing popp header, to get 400
    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
    )?
    .send()
    .await?;

    assert!(resp.status() == 400);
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

    // uses Forwarded, X-Forwarded, or Host for error base uri
    for (header, value) in [
        ("forwarded", "host=example.invalid"),
        ("x-forwarded-host", "example.invalid"),
        ("host", "example.invalid"),
    ] {
        // need to crate dpop manually because of overriden host
        let dpop = create_dpop_proof(
            &context.registration,
            "GET",
            "http://example.invalid/echo-with-popp/",
            Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
                &access_token,
            ))),
            None,
        )?;
        let resp = context
            .client
            .clone()
            .get(target.clone())
            .bearer_auth(&access_token)
            .header("dpop", &dpop)
            .header(header, value)
            .send()
            .await?;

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
    let client = reqwest::ClientBuilder::new()
        .use_rustls_tls()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .build()?;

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
    let hsm_url = nginx.hsm_sim_url().await?;
    let mut hsm_client =
        hsm_sim::proto::hsm_proxy_service_client::HsmProxyServiceClient::connect(hsm_url).await?;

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

    // Request 2: the next request this test actually sends on the connection. /ready/ has
    // `pep off` and needs no token.
    let req2 = format!("GET /ready/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req2.as_bytes()).await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let raw = String::from_utf8_lossy(&raw);

    // Request 1's 404 comes first either way. If the body was smuggled as a pipelined request,
    // its answer (to /smuggled-by-the-test, on whatever location matches that path) lands as the
    // *second* response, ahead of the real request 2 — and, depending on how that unplanned
    // request is handled, nginx may close the connection before request 2 is even answered. So
    // the one assertion that distinguishes the two cases either way: the second response must be
    // request 2's own 200 for /ready/, not whatever the smuggled request got answered with.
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
        "request 2 (/ready/) was not answered as its own request — the body was smuggled as a \
         pipelined request instead of discarded: {raw:?}"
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
    let access_token = context.access_token().await?;

    // Handshake with OCSP capture — the verify callback extracts the OCSP response from M2
    let (_cid, _state, ocsp_response) = asl_handshake_with_ocsp(
        context.client.clone(),
        &context.registration,
        target,
        &access_token,
    )
    .await?;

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

    let access_token = context.access_token().await?;
    let resp = get_with_dpop(
        &context.registration,
        context.client.clone(),
        &access_token,
        target,
    )?
    .send()
    .await?;

    assert!(resp.status() == 500, "want 500, got {}", resp.status());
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

    let access_token = context.access_token().await?;

    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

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
        let inner_dpop = create_dpop_proof(
            &context.registration,
            "GET",
            inner_url,
            Some(&Base64UrlUnpadded::encode_string(&Sha256::digest(
                &access_token,
            ))),
            None,
        )?;

        // locally parse the test url to construct the host header
        let inner_url = reqwest::Url::options()
            .base_url(Some(&target))
            .parse(inner_url)?;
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

        let response = asl_request(
            &context.registration,
            context.client.clone(),
            &access_token,
            target.clone(),
            &cid,
            &mut state,
            0,
            &inner,
            None,
        )
        .await?;

        match response {
            AslResponse::Body(_) => {
                bail!("want asl error, got body")
            }
            AslResponse::Error(err) => {
                assert!(err.error_code == 101);
                // "… is not in origin-form" or "… is not relative to …"
                assert!(
                    err.error_message.starts_with(&format!(
                        "bad request: error resolving request target: {inner_url} is not "
                    )),
                    "{}",
                    err.error_message
                );
            }
            AslResponse::HttpError(err) => bail!("want asl error, got http error {err:?}"),
        }
    }

    Ok(())
}

/// ZF-0034: the client-chosen inner Host must not steer the loopback hop (nginx would otherwise
/// build e.g. a directory-redirect Location from it); the PEP pins it to the outer request's Host.
/// `/host` reflects the Host header the loopback hop arrived with (see ../misc/nginx.conf.tpl).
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

    let access_token = context.access_token().await?;

    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

    let url = target.join("host")?;
    let ath = Base64UrlUnpadded::encode_string(&Sha256::digest(&access_token));
    let inner_dpop =
        create_dpop_proof(&context.registration, "GET", url.as_str(), Some(&ath), None)?;
    // The client sets a bogus inner Host; the PEP must ignore it and pin the loopback hop to the
    // outer Host. Built by hand (not encode_http_request_with_dpop) so there is exactly one,
    // attacker-controlled, host header.
    let inner = format!(
        "GET {} HTTP/1.1\r\nhost: attacker.invalid\r\nauthorization: DPoP {access_token}\r\ndpop: {inner_dpop}\r\n\r\n",
        url.path(),
    )
    .into_bytes();

    let response = asl_request(
        &context.registration,
        context.client.clone(),
        &access_token,
        target.clone(),
        &cid,
        &mut state,
        0,
        &inner,
        None,
    )
    .await?;

    match response {
        AslResponse::Body(body) => assert_eq!(String::from_utf8(body)?, outer_host),
        response => bail!("want body (the outer host), got {response:?}"),
    }

    Ok(())
}

/// An origin-form inner target whose path looks like an absolute URL must still be sent to this
/// PEP's own listener, never to the host named in the path. The echo server is reachable at
/// http://127.1.33.7:{echo_port}/ directly; if the PEP resolved "/http://127.1.33.7:{echo_port}/"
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

    let access_token = context.access_token().await?;
    let ath = Base64UrlUnpadded::encode_string(&Sha256::digest(&access_token));

    let (cid, mut state) = asl_handshake(
        context.client.clone(),
        &context.registration,
        target.clone(),
        &access_token,
    )
    .await?;

    for (req_ctr, path) in [
        format!("/http://127.1.33.7:{echo_port}/"),
        format!("/http:127.1.33.7:{echo_port}/"),
    ]
    .into_iter()
    .enumerate()
    {
        // nginx merges slashes in $uri (merge_slashes), and the PEP checks the DPoP htu against
        // that normalized URI — sign what it will compare, so the request passes the PEP and
        // reaches nginx's own (non-matching) location handling.
        let htu = target.join(&path.replace("//", "/"))?;
        let dpop = create_dpop_proof(&context.registration, "GET", htu.as_str(), Some(&ath), None)?;
        let inner = format!(
            "GET {path} HTTP/1.1\r\nhost: {host_port}\r\nauthorization: DPoP {access_token}\r\ndpop: {dpop}\r\n\r\n",
        )
        .into_bytes();

        match asl_request(
            &context.registration,
            context.client.clone(),
            &access_token,
            target.clone(),
            &cid,
            &mut state,
            req_ctr as u64,
            &inner,
            None,
        )
        .await
        {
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

    let access_token = context.access_token().await?;
    let ath = Base64UrlUnpadded::encode_string(&Sha256::digest(&access_token));
    // every request needs a proof of its own; the PEP remembers the `jti`s
    let proof = || {
        create_dpop_proof(
            &context.registration,
            "GET",
            other.as_str(),
            Some(&ath),
            None,
        )
    };

    // control: with the plain forwarded host the proof does not fit the request
    let resp = context
        .client
        .get(real.clone())
        .bearer_auth(&access_token)
        .header("dpop", proof()?)
        .header("forwarded", format!("host=\"{authority}\";proto=http"))
        .send()
        .await?;
    assert_eq!(resp.status(), 401, "control: proof for another path");
    let error: HttpZetaErrorResponse = resp.json().await?;
    assert_eq!(error.error, "DPoP", "control: {error:?}");

    // the host names the path of the proof and ends in `#:<port>`
    let resp = context
        .client
        .get(real.clone())
        .bearer_auth(&access_token)
        .header("dpop", proof()?)
        .header(
            "forwarded",
            format!("host=\"{authority}{}#:{port}\";proto=http", other.path()),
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
            "host=\"pep@evil.example\";proto=http".to_string(),
        ),
        ("forwarded", format!("host=\"{authority}\";proto=\"x y\"")),
        ("x-forwarded-host", "pep;x".to_string()),
    ] {
        let dpop = create_dpop_proof(
            &context.registration,
            "GET",
            real.as_str(),
            Some(&ath),
            None,
        )?;
        let resp = context
            .client
            .get(real.clone())
            .bearer_auth(&access_token)
            .header("dpop", dpop)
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
    let forwarded = format!("host=\"{authority}\";proto=http");
    let access_token = context.access_token().await?;
    let ath = Base64UrlUnpadded::encode_string(&Sha256::digest(&access_token));

    // `./`, as `empty.json:x` would else be read as a URL with the scheme `empty.json`
    let url = |path: &str| base.join(&format!("./{path}"));
    let request = |proof_for: &str, request_path: &str| -> Result<reqwest::RequestBuilder> {
        let dpop = create_dpop_proof(
            &context.registration,
            "GET",
            url(proof_for)?.as_str(),
            Some(&ath),
            None,
        )?;
        Ok(context
            .client
            .get(url(request_path)?)
            .bearer_auth(&access_token)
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
