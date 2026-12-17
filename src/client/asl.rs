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
use std::io::Write;

use anyhow::{Context, Result, bail};
use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use jsonwebtoken::get_current_timestamp;
use reqwest::Url;
use reqwest::cookie::{CookieStore, Jar};

use asl::client::{
    HandshakeKeys, SessionState, continue_handshake, finish_handshake,
    initiate_handshake_with_keys, raw_keys_from_bytes,
};
use asl::client::{decrypt_response, encrypt_request};
use asl::{EXPIRES_AFTER_SECONDS, Environment, ErrorResponse, SESSION_OVERHEAD};

use crate::client::token_dispenser::{AslSession, Tokens};
use crate::client::{SHARED_CLIENT, send_retry_stale};
use crate::typify::HttpZetaErrorResponse;

const CLIENT_ECDH_SK_HEX: &str = "3bdbaa604b9f5be68d938b543464f1515d24535974e0cbeb2c7779b35e9a6a93";
const CLIENT_ECDH_PK_HEX: &str = "be58f717ff585fd57a21ceaa17f9153180e379048947ad22820e1f359b52019fb9a8dfce2b054f426db806387f3e918a8daa9d286caf54e8ff37e1165ead5cd8";
const CLIENT_PQC_SK_HEX: &str = "fba750a955261d6b62972c4dcbd06182c7a355b946bfc0b44988337a15bcbd800b8a6a908b71437b5a8ca1e95b81288c8e2922078021d48a17e31247386352b5c99eed537b9560504a450dc2c6613b21a9567c3a8c9430099bcdbc9721ae8c82529ba05b6c349218bc96a9100ec59bd8e939b6116065a28ac3781db28ab366a47eb133c1b559310ec542ed6498eea99d28489090da001979c126439689f82da13ca711a5a9d1e36d77521b7bcb89e630035b7817d650c2d7f9a0d218bd2b570934f0618ae0ccc6c4cddd49cb15e214bb48483ee23d2089b81a377f24e21b63615825dc2789284149736c95e6b2c7c189c2733bf751c2abfa87d142b680091d0bc577161843a1573f47d70909f84ce0db3b0c670a55886b40955bb9fa408a433871432210666ffba6a0594937725626077222555681075c7c877251664a6ab2050a4417aa81d41edbc4585a8700501468f9c1adad39a0ca3b072a7b050048cc858385014ab4d5029bebc629a5a06092f2019920b1f019cddae12f49b796bab9b4d28bac89161b3180567efcca575a397775b76a591596446719a4384fa510cea861524b938d02b532d29cf803995db21847655cf03a3465a956d3d709f746c78ce91a2e628d4938abb9c332d1e49e132a93f9362b8b734e386ab5db3a7e2109c5ada23354317852aa7f03b13b6cb2b00480b1ad589e2f007292f9054af86ba13a9d627497930210bdf5479ce339f6008def86637893581a1abd31f01b9dc630f905caae7113421816a547c97a42632ba67581685ff6777c993ac781d151555b6806d1b2b47ccd4c971e4c75a4e1b9112c9163ccb4a9a5d6734c113ea4e8ba73384c7572cb9d3b1c97a0be3f4b037fc28b248cce5ae2017c57c2b9d61dce206c939204adec1555a186194067bde76248eb1f57855a070c1118a327a850bbf201648eac02ee8b7367355b48964168f81150ca64fc709033a8ae93d111930927f54bb75764c5e353cd7114b14a42cbda6c42daa0471b975618ac9e0e07b794d01a28301037b90553ba045c264cd5f2a264e98cf6ea34ed55498bd26b57a88b2ba7629751aa34f8c6d7e6c04c583bdfa41d2eab0636f7bd67e709268821110a2633470d4abcad59c1693873b8442301d9a09ea3870bcfb68bbbb44bb1dc66ff26c392495f475010759c3940a71af401c731f6a5d85cabb0597c9cf6b265e28a20c81d6ac83cb0babbcab4779f267cd53928d7faa7f3736ce96958bbc75d4215b2691370ffc35565135726202a7859485af1ce08bcc8aef0729cbb3de590ccaf3622a5e333f8b06e551b26980a9e26b5ae4de65f2fe14456603236c5585d7ccb0696936ab9c09cf73465b0b7ddf05df170421e5828f48aa993734363cb8d03b13ef173659d2767bdf5a1dbc87101117c4a04159cec3cbb64c9866c4b54431658d00a182c355616c6980511574c959815657099b5c1bb7222680aa610bdd5e5241df32ce03406df20588c582da9452c43a97a76d51bc25185773c327e327f64db9e7d640bfab7c6de17660744727da764e2a02d710190f827a6fdd950ad0674af5723eee50b7343653138aa858a69643a5975b314cce6826ba03ca21a8ca3356f6f5b12d9e5be87854b4b4b41efa89a84698f9d968dd9ac40d818c7853aaa19a7c29a30667f5a6a158b69293bad8fe388825b829348ce171a8a2768a37fac97f36b7320493a74b9cf032abd3460bc00a4cac0715f1813878328123ae537ebfb1ce278b9bd5a09c36a90ada07b40c818be86c039fc7dcdfaa5d2373726a153cc901a8d8b3906988370d731c83c923d094028329617a103b28122d0962b5847a5d4ebb12e5951f5891d31696d5ff2a2bd5a1ff6c101c55971f7b31b0ef7c0f71814289b97c6670a3d173dd61cb399a61fc94142340421274cb40f450f5881096979826be463aca1a5e8eca073b1cc44bacea6ec9b6896cf7f8b50c86647e6f2b2f43a83d316b079237901424db9441e7ee6cb0e5a29c0595d63602e3e5b062ad35ff936b071d00b93733c51d0a966cc141d715f21d8b61209adee3362cb08ca570361ae138ba3291d5bc22030e369dd47c4309c39e8e64111f446bfb585e82b6ea2627c00fd4e8625a19c82af60bb945cd11530149eb2f44075f98ddd893b0a81686f8847d95749a8daa2e2ccb6909b99e73001f1115c65491c66865cb47ab53c9435655780caa8026040452c52595a72794b426422cc3798358dd2470e91f69a7bc601d3956c437b4c32f602b6437adc229583554c69644d359a461a2b60b22734544963c927705bd1900ad30f4b749e8d0322e9708069e550700587565837d1c15adaa1ca2df43c580cb12bcb531137065a509a5901c606a6734af8cf5b5aa7b6a66332b4172efccd7a062cfe1ca68ed3138a6c1beb9a2e391accdc041fe3a4a3a5eccd069a3b84528338e5c4ca8b2d01e3b8c562a848a70f096b18931355a941ccf6576af5246cbb17359cc245c7db708f5a65a3331237746a23bc5662e15339630decba951270568b8083a0387a99448be199af14712dbd27a1ed08a66ab08edbe2c4e772cabed6b9f2589f74d44a8ac594886418a6675371c4a96e10a2cd36916594b5fa71478073827571999c8859c1a449ea4aab6bf2a759500d3d725a81868bad4c5cbb64b5b676c951614b55e694ac011275eab761f6c74feb780c1cc6db32505665115c2119cb2b44d4a9cf756c3905336136b9898723b82876b0ce49c98bb082e8fbc3fb1a71b8b02bee8475e4cb6b67700ade0315580c4922ca61d251a6123a8e921384e463af99fa4792fb3591a694f5bb0df4624de8b61fcb403022a12af5f88ba4a900b79cc9b1bb21d7034ed03b675920141744c9b55c08f5c76af5056d2a09a1e85962cf03483b863aeda91f7018b135b70de9765184719daa2136b28c1b1be7c4c510aeb0882f3e3aba33f12c25c334d36961769b3c8c62b75bf33d30246e532134ac332d1483b1ababbd7a03797c054635c76bd0bbc4bf287523e23958a0bb3ec652ce961f60143167462a8bdb02960b5d3e8a80bfb74320411a06e204e81907b701a1cdf88fc84784fc45313ca27a31226662cc424450361191b32ee24aafe69cae4602f4ca15fc3bcd80295268a72d6bbb0bf04c785fb3492da6c8e51ca283ac6b627b28c50c0c0b88ada9679750cb158bb9275999823b3c512573b825b1214ea4cdbeb3a66014857ec3b5716688b5629c8d05844775cd302c846e5a64322d4a1aaca3040604ad548a1b9e30d0c9b677b3fb04980d7c42ab141c672e2d7207254813dd0d0b85ec7ac50eb4fba09e2b40c11ee17d940f293857a840b3976bf27e452f59695578cd52c99edc4e7e867ff0ee15f658fa26399b028d";
const CLIENT_PQC_PK_HEX: &str = "d9e5be87854b4b4b41efa89a84698f9d968dd9ac40d818c7853aaa19a7c29a30667f5a6a158b69293bad8fe388825b829348ce171a8a2768a37fac97f36b7320493a74b9cf032abd3460bc00a4cac0715f1813878328123ae537ebfb1ce278b9bd5a09c36a90ada07b40c818be86c039fc7dcdfaa5d2373726a153cc901a8d8b3906988370d731c83c923d094028329617a103b28122d0962b5847a5d4ebb12e5951f5891d31696d5ff2a2bd5a1ff6c101c55971f7b31b0ef7c0f71814289b97c6670a3d173dd61cb399a61fc94142340421274cb40f450f5881096979826be463aca1a5e8eca073b1cc44bacea6ec9b6896cf7f8b50c86647e6f2b2f43a83d316b079237901424db9441e7ee6cb0e5a29c0595d63602e3e5b062ad35ff936b071d00b93733c51d0a966cc141d715f21d8b61209adee3362cb08ca570361ae138ba3291d5bc22030e369dd47c4309c39e8e64111f446bfb585e82b6ea2627c00fd4e8625a19c82af60bb945cd11530149eb2f44075f98ddd893b0a81686f8847d95749a8daa2e2ccb6909b99e73001f1115c65491c66865cb47ab53c9435655780caa8026040452c52595a72794b426422cc3798358dd2470e91f69a7bc601d3956c437b4c32f602b6437adc229583554c69644d359a461a2b60b22734544963c927705bd1900ad30f4b749e8d0322e9708069e550700587565837d1c15adaa1ca2df43c580cb12bcb531137065a509a5901c606a6734af8cf5b5aa7b6a66332b4172efccd7a062cfe1ca68ed3138a6c1beb9a2e391accdc041fe3a4a3a5eccd069a3b84528338e5c4ca8b2d01e3b8c562a848a70f096b18931355a941ccf6576af5246cbb17359cc245c7db708f5a65a3331237746a23bc5662e15339630decba951270568b8083a0387a99448be199af14712dbd27a1ed08a66ab08edbe2c4e772cabed6b9f2589f74d44a8ac594886418a6675371c4a96e10a2cd36916594b5fa71478073827571999c8859c1a449ea4aab6bf2a759500d3d725a81868bad4c5cbb64b5b676c951614b55e694ac011275eab761f6c74feb780c1cc6db32505665115c2119cb2b44d4a9cf756c3905336136b9898723b82876b0ce49c98bb082e8fbc3fb1a71b8b02bee8475e4cb6b67700ade0315580c4922ca61d251a6123a8e921384e463af99fa4792fb3591a694f5bb0df4624de8b61fcb403022a12af5f88ba4a900b79cc9b1bb21d7034ed03b675920141744c9b55c08f5c76af5056d2a09a1e85962cf03483b863aeda91f7018b135b70de9765184719daa2136b28c1b1be7c4c510aeb0882f3e3aba33f12c25c334d36961769b3c8c62b75bf33d30246e532134ac332d1483b1ababbd7a03797c054635c76bd0bbc4bf287523e23958a0bb3ec652ce961f60143167462a8bdb02960b5d3e8a80bfb74320411a06e204e81907b701a1cdf88fc84784fc45313ca27a31226662cc424450361191b32ee24aafe69cae4602f4ca15fc3bcd80295268a72d6bbb0bf04c785fb3492da6c8e51ca283ac6b627b28c50c0c0b88ada9679750cb158bb9275999823b3c512573b825b1214ea4cdbeb3a66014857ec3b5716688b5629c8d05844775cd302c846e5a64322d4a1aaca3040604ad548a1b9e30d0c9b677b3fb04980d7c42ab141c";

pub async fn asl_handshake(tokens: &Tokens, url: Url) -> Result<AslSession> {
    let now = get_current_timestamp();

    let jar = Jar::default();

    let (client_raw_pk, client_raw_sk) = raw_keys_from_bytes(
        &hex::decode(CLIENT_ECDH_SK_HEX).unwrap(),
        &hex::decode(CLIENT_ECDH_PK_HEX).unwrap(),
        &hex::decode(CLIENT_PQC_SK_HEX).unwrap(),
        &hex::decode(CLIENT_PQC_PK_HEX).unwrap(),
    )
    .unwrap();
    let client_keys = HandshakeKeys {
        pk: client_raw_pk,
        sk: client_raw_sk,
    };
    let (state, m1) = initiate_handshake_with_keys(Environment::Testing, client_keys.clone())?;

    let response = send_retry_stale(
        tokens
            .valid_post(&jar, url.join("ASL/")?)?
            .header("content-type", "application/cbor")
            .body(m1),
    )
    .await?;
    jar.set_cookies(&mut response.headers().get_all(SET_COOKIE).iter(), &url);

    let cid: Vec<_> = response.headers().get_all("zeta-asl-cid").iter().collect();
    if cid.len() != 1 {
        bail!("cid.len() {} != 1", cid.len());
    }
    let cid = cid[0].to_str()?.to_string();
    let m2 = response.bytes().await?.to_vec().clone();

    // TODO: should verify ASL signed keys via verify lambda
    let (state, m3) = continue_handshake(state, &m2, |_| true)?;

    let response = send_retry_stale(
        tokens
            .valid_post(&jar, url.join(&cid)?)?
            .header("content-type", "application/cbor")
            .body(m3),
    )
    .await?;
    jar.set_cookies(&mut response.headers().get_all(SET_COOKIE).iter(), &url);

    let m4 = response.bytes().await?.to_vec();

    let state =
        finish_handshake(state, &m4).context(format!("finish_handshake, m4={}b", m4.len()))?;
    let valid_until = now + EXPIRES_AFTER_SECONDS;
    let now = get_current_timestamp();
    assert!(valid_until.saturating_sub(now) > 60);
    let reg_ctr = 0;

    Ok(AslSession {
        jar,
        cid,
        state,
        reg_ctr,
        exp: valid_until,
    })
}

/// Like [`asl_handshake`], but also captures the OCSP response from M2's SignedAslKeys for
/// integration tests.
pub async fn asl_handshake_with_ocsp(
    tokens: &Tokens,
    jar: Jar,
    url: Url,
) -> Result<(String, SessionState, Option<Vec<u8>>)> {
    let (client_raw_pk, client_raw_sk) = raw_keys_from_bytes(
        &hex::decode(CLIENT_ECDH_SK_HEX).unwrap(),
        &hex::decode(CLIENT_ECDH_PK_HEX).unwrap(),
        &hex::decode(CLIENT_PQC_SK_HEX).unwrap(),
        &hex::decode(CLIENT_PQC_PK_HEX).unwrap(),
    )
    .unwrap();
    let client_keys = HandshakeKeys {
        pk: client_raw_pk,
        sk: client_raw_sk,
    };
    let (state, m1) = initiate_handshake_with_keys(Environment::Testing, client_keys.clone())?;

    let response = send_retry_stale(
        tokens
            .valid_post(&jar, url.join("ASL/")?)?
            .header("content-type", "application/cbor")
            .body(m1),
    )
    .await?;
    jar.set_cookies(&mut response.headers().get_all(SET_COOKIE).iter(), &url);

    let cid: Vec<_> = response.headers().get_all("zeta-asl-cid").iter().collect();
    if cid.len() != 1 {
        bail!("cid.len() {} != 1", cid.len());
    }
    let cid = cid[0].to_str()?.to_string();
    let m2 = response.bytes().await?.to_vec().clone();

    let ocsp_response = std::cell::Cell::new(None);
    let (state, m3) = continue_handshake(state, &m2, |signed_keys| {
        ocsp_response.set(signed_keys.ocsp_response.clone());
        true
    })?;
    let ocsp_response = ocsp_response.into_inner();

    let response = send_retry_stale(
        tokens
            .valid_post(&jar, url.join(&cid)?)?
            .header("content-type", "application/cbor")
            .body(m3),
    )
    .await?;

    jar.set_cookies(&mut response.headers().get_all(SET_COOKIE).iter(), &url);

    let m4 = response.bytes().await?.to_vec();

    let state =
        finish_handshake(state, &m4).context(format!("finish_handshake, m4={}b", m4.len()))?;
    Ok((cid, state, ocsp_response))
}

pub fn encode_http_request(
    access_token: &str,
    dpop: &str,
    method: Method,
    uri: Uri,
    extra_headers: Option<HashMap<&str, String>>,
) -> Result<Vec<u8>> {
    let hostport = format!(
        "{}:{}",
        uri.host().context("host")?,
        uri.port_u16().unwrap_or(443)
    );
    let mut req = http::Request::builder()
        .method(method)
        .uri(uri.clone())
        .header("host", hostport)
        .header("authorization", format!("DPoP {access_token}"))
        .header("dpop", dpop);
    if let Some(headers) = extra_headers {
        for (k, v) in headers {
            req = req.header(k, v);
        }
    };
    let req = req.body(&[] as &[u8]).context("request builder")?;

    let (parts, body) = req.into_parts();
    let mut buf = Vec::new();

    write!(
        &mut buf,
        "{} {} HTTP/1.1\r\n",
        parts.method,
        parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
    )
    .unwrap();

    for (name, value) in &parts.headers {
        write!(&mut buf, "{}: {}\r\n", name, value.to_str().unwrap()).unwrap();
    }

    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(body);
    Ok(buf)
}

pub fn encode_valid_http_request(
    tokens: &Tokens,
    method: Method,
    uri: Uri,
    extra_headers: Option<HashMap<&str, String>>,
) -> Result<Vec<u8>> {
    let headers = extra_headers.unwrap_or_else(|| {
        let mut map = HashMap::new();
        map.insert(
            "forwarded",
            format!("for=\"{}\"", tokens.access_token_data.claims.ip_address),
        );
        map
    });
    encode_http_request(
        &tokens.access_token,
        &tokens.valid_dpop_proof(method.as_str(), &uri.to_string())?,
        method,
        uri,
        Some(headers),
    )
}

#[derive(Debug)]
pub enum AslResponse {
    Body(Vec<u8>),
    Redirection((u16, String)),
    // Error on ASL channel (CBOR)
    Error(ErrorResponse),
    // Error on outer channel (JSON)
    HttpError(HttpZetaErrorResponse),
    // Unexpected HTTP Error (unknown CT)
    Other((StatusCode, String)),
}

pub async fn asl_request(
    access_token: &str,
    asl_session: &mut AslSession,
    target: Url,
    dpop: &str,
    inner: &[u8],
    extra_headers: Option<HeaderMap<HeaderValue>>,
) -> Result<AslResponse> {
    let decrypted_bitez = match asl_exchange(
        access_token,
        asl_session,
        target,
        dpop,
        inner,
        extra_headers,
    )
    .await?
    {
        Ok(decrypted_bitez) => decrypted_bitez,
        Err(outer) => return Ok(outer),
    };

    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut headers);
    let parse_status = response.parse(&decrypted_bitez)?;

    if parse_status.is_partial() {
        anyhow::bail!("partial response");
    }
    let header_len = parse_status.unwrap();
    let body: Vec<u8> = decrypted_bitez[header_len..].into();

    let status = response.code.expect("code");
    let reason = response.reason.expect("reason");
    // inner success, just return Body (might be empty)
    if (200..=299).contains(&status) {
        return Ok(AslResponse::Body(body));
    }

    // inner redirection
    if (300..=399).contains(&status) {
        let location = str::from_utf8(
            headers
                .into_iter()
                .find(|h| h.name.eq_ignore_ascii_case("location"))
                .unwrap_or_else(|| panic!("redirection ({status}), but no location?"))
                .value,
        )
        .expect("location value")
        .to_string();

        return Ok(AslResponse::Redirection((status, location)));
    }

    bail!("inner status: {} {}", status, reason);
}

/// The decrypted inner response as the PEP serialized it (status line, headers, body).
pub async fn asl_request_raw(
    tokens: &Tokens,
    asl_session: &mut AslSession,
    target: Url,
    inner: &[u8],
) -> Result<Vec<u8>> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "forwarded",
        format!("for=\"{}\"", tokens.access_token_data.claims.ip_address).try_into()?,
    );
    let dpop = tokens.valid_dpop_proof("POST", target.join(&asl_session.cid)?.as_str())?;
    asl_exchange(
        &tokens.access_token,
        asl_session,
        target,
        &dpop,
        inner,
        Some(headers),
    )
    .await?
    .map_err(|outer| anyhow::anyhow!("no inner response: {outer:?}"))
}

/// Sends `inner` through the session; `Err` is an answer of the outer channel.
async fn asl_exchange(
    access_token: &str,
    asl_session: &mut AslSession,
    target: Url,
    dpop: &str,
    inner: &[u8],
    extra_headers: Option<HeaderMap<HeaderValue>>,
) -> Result<Result<Vec<u8>, AslResponse>> {
    let mut inner_enc = vec![0u8; inner.len() + SESSION_OVERHEAD];
    encrypt_request(
        &mut asl_session.state,
        asl_session.reg_ctr,
        inner,
        &mut inner_enc,
    )?;

    let target = target.join(&asl_session.cid)?;
    let host = target.host().context("url needs a host")?;
    let hostport = match target.port() {
        Some(port) => format!("{}:{}", host, port),
        None => host.to_string(),
    };

    let mut request = SHARED_CLIENT.post(target.as_str());
    if let Some(c) = asl_session.jar.cookies(&target) {
        request = request.header(COOKIE, c);
    }

    request = request
        .bearer_auth(access_token)
        .header("host", hostport)
        .header("dpop", dpop)
        .header("content-type", "application/octet-stream");

    if let Some(headers) = extra_headers {
        request = request.headers(headers);
    }

    let response = send_retry_stale(request.body(inner_enc)).await?;

    asl_session
        .jar
        .set_cookies(&mut response.headers().get_all(SET_COOKIE).iter(), &target);

    let content_type = response
        .headers()
        .get("content-type")
        .cloned()
        .expect("content-type");
    let content_type = content_type.to_str()?;

    let status = response.status();
    let response_bitez = response.bytes().await?.clone();

    if status.is_success() {
        assert!(
            content_type == "application/octet-stream",
            "unexpected content-type; want \"application/octet-stream\", got \"{content_type}\""
        );
        let plain_len = response_bitez
            .len()
            .checked_sub(SESSION_OVERHEAD)
            .context("ASL response shorter than session overhead")?;
        let mut decrypted_bitez = vec![0u8; plain_len];
        decrypt_response(
            &asl_session.state,
            asl_session.reg_ctr,
            &response_bitez,
            &mut decrypted_bitez,
        )?;
        asl_session.reg_ctr += 1;

        return Ok(Ok(decrypted_bitez));
    }

    // outer error, try to decode it
    match content_type {
        "application/json" => {
            let err: HttpZetaErrorResponse = serde_json::from_slice(&response_bitez)?;
            Ok(Err(AslResponse::HttpError(err)))
        }
        "application/cbor" => {
            let err: ErrorResponse = serde_cbor::from_slice(&response_bitez)?;
            Ok(Err(AslResponse::Error(err)))
        }
        _ => {
            let response_text =
                String::from_utf8(response_bitez.into()).unwrap_or("not utf8".to_string());
            Ok(Err(AslResponse::Other((status, response_text))))
        }
    }
}

pub async fn valid_asl_request(
    tokens: &Tokens,
    asl_session: &mut AslSession,
    target: Url,
    inner: &[u8],
    extra_headers: Option<HeaderMap<HeaderValue>>,
) -> Result<AslResponse> {
    let headers = extra_headers.unwrap_or_else(|| {
        let mut map = HeaderMap::new();
        map.insert(
            "forwarded",
            format!("for=\"{}\"", tokens.access_token_data.claims.ip_address)
                .try_into()
                .unwrap(),
        );
        map
    });
    asl_request(
        &tokens.access_token,
        asl_session,
        target.clone(),
        &tokens.valid_dpop_proof("POST", target.join(&asl_session.cid)?.as_str())?,
        inner,
        Some(headers),
    )
    .await
}
