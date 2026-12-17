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

use anyhow::{Context, anyhow, bail};
use async_compat::CompatExt;
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::NaiveDate;
use http::{Method, Uri};
use jsonwebtoken::DecodingKey;
use jsonwebtoken::jwk::{KeyAlgorithm, ThumbprintHash};
use jsonwebtoken::{Algorithm, TokenData};
use jsonwebtoken::{Validation, decode};
use jsonwebtoken::{decode_header, get_current_timestamp};
use ngx::ffi::*;
use ngx::http::HttpModuleMainConf;
use ngx::{
    core::Status,
    http::{HTTPStatus, HttpModuleLocationConf, Request},
};
use ngx_tickle::RequestSpawn;
use reqwest::Url;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ptr::addr_of_mut;
use std::sync::LazyLock;
use tracing::{Instrument, debug, error, instrument, warn};

use crate::block_list::ShmBlockList;
use crate::capec::zeta_capec;
use crate::error::{ZetaError, ZetaResult};
use crate::headers::{
    access_token_payload, ensure_access_token_content_upstream_header,
    ensure_api_version_header_out, ensure_client_data_upstream_header,
    ensure_forwarded_upstream_header, ensure_popp_token_upstream_header,
    ensure_user_info_upstream_header,
};
use crate::jwk_cache::JwkCacheOps;
use crate::otel::{request_span, traced_outbound, traced_request};
use crate::request_ops::{ConfigOps, InvalidRequestAddress, RequestOps, normalized_uri};
use crate::security_event;
use crate::typify::{
    AccessTokenPayload, AccessTokenPayloadAud, AccessTokenPayloadPlatform, ClientData,
    ClientDataPlatform, DPoPProofJwtPayload, ZetaUserInfo,
};
use crate::user_role::UserRole;
use crate::{CLIENT, Module, ModuleCtx, zeta_anyhow};
use crate::{
    ZETA_VAR_CLIENT_ADDRESS, ZETA_VAR_CLIENT_ID, ZETA_VAR_PRODUCT_ID, ZETA_VAR_PRODUCT_VERSION,
    ZETA_VAR_PROFESSION_OID, zeta_bail,
};

use crate::{
    conf::{LocationConfig, MainConfig},
    jwk_cache::jwk_cache,
};

pub(crate) static BLOCK_LIST: LazyLock<ShmBlockList> = LazyLock::new(|| {
    let main_conf: &mut MainConfig =
        unsafe { Module::main_conf_mut(&*ngx_cycle).expect("main_conf") };
    ShmBlockList::new(unsafe { main_conf.block_list_zone.as_mut().expect("as_mut") })
        .expect("ShmBlockList")
});

#[instrument(level = "debug", skip(token), err)]
async fn verify_access_token(
    main_config: &MainConfig,
    location_config: &LocationConfig,
    token: &str,
    now: u64,
    client_ip: Option<String>,
) -> ZetaResult<TokenData<AccessTokenPayload>> {
    let header = decode_header(token).map_err(|e| {
        ZetaError::AccessToken(
            anyhow::Error::new(e).context("while decoding authorization token header"),
        )
    })?;
    let kid = header
        .kid
        .ok_or_else(|| ZetaError::AccessToken(anyhow!("no kid")))?;
    if header.alg != Algorithm::ES256 && header.alg != Algorithm::ES384 {
        return Err(ZetaError::AccessToken(anyhow!(
            "unsupported token alg {:?}",
            header.alg
        )));
    }

    match header.typ.as_deref() {
        Some("JWT" | "at+jwt") => {}
        _ => {
            zeta_bail!(AccessTokenInvalid, "invalid typ={:?}", header.typ)
        }
    }

    let jwk = jwk_cache().get_jwk_pdp(kid, client_ip).await?;

    if jwk.common.key_algorithm != Some(KeyAlgorithm::ES256) {
        return Err(ZetaError::AccessToken(anyhow!(
            "unsupported jwk alg: {:?}",
            jwk.common.key_algorithm
        )));
    }
    let key = DecodingKey::from_jwk(&jwk).context("while constructing DecodingKey from jwk")?;

    // validate
    let mut validation = Validation::new(header.alg);
    // we will validate aud ourselves below
    validation.validate_aud = false;
    validation.set_issuer(&[main_config.pdp_issuer.clone().expect("issuer")]);
    validation.required_spec_claims.insert("iss".to_string());

    validation.leeway = location_config.leeway().as_secs();
    validation.validate_nbf = true; // if present, but don't require nbf

    // NOTE: can't provide or get the timestamp used by jsonwebtoken, but we need to validate
    // iat ourselves. Technically, if both nbf and iat are provided and the validation happens
    // accross the boundary unix epoch second, iat might validate but nbf would not,
    // because jsonwebtoken produces another timestamp after this.
    let payload = decode::<AccessTokenPayload>(token, &key, &validation)
        .map_err(|e| ZetaError::AccessTokenInvalid(e.into()))?;

    let now: i64 = now.try_into().expect("now");
    let valid_since = now - payload.claims.iat;
    let leeway: i64 = location_config
        .leeway()
        .as_secs()
        .try_into()
        .context("parsing leeway")?;
    if valid_since + leeway < 0 {
        return Err(ZetaError::AccessTokenInvalid(anyhow!(
            "iat invalid; valid_since: want >= 0, got {}, iat = {}, leeway = {}",
            valid_since + leeway,
            payload.claims.iat,
            leeway
        )));
    }

    // NOTE: not using validation.set_audience, as we want to validate that *all* required
    // audiences are present on the token.
    let auds: HashSet<_> = HashSet::from_iter(match payload.claims.aud.clone() {
        AccessTokenPayloadAud::Array(items) => items,
        AccessTokenPayloadAud::String(item) => vec![item],
    });

    if let Some(required_auds) = location_config.aud.clone() {
        let missing_auds: Vec<_> = required_auds
            .difference(&auds)
            .map(|s| s.as_str())
            .collect();
        if !missing_auds.is_empty() {
            return Err(ZetaError::AccessTokenInvalid(anyhow!(
                "missing audiences: want {}, got {:#?}",
                missing_auds.join(","),
                auds,
            )));
        }
    }

    let scopes: HashSet<String> = HashSet::from_iter(
        payload
            .claims
            .scope
            .clone()
            .unwrap_or("".to_string())
            .split(" ")
            .map(|x| x.to_string()),
    );
    if let Some(required_scopes) = location_config.scope.clone() {
        let missing_scopes: Vec<_> = required_scopes
            .difference(&scopes)
            .map(|s| s.as_str())
            .collect();
        if !missing_scopes.is_empty() {
            return Err(ZetaError::AccessTokenInvalid(anyhow!(
                "missing scopes: {}",
                missing_scopes.join(",")
            )));
        }
    }

    Ok(payload)
}

/// Returns the PoPP token to verify and forward as `ZETA-PoPP-Token-Content`:
///
/// When `pep_require_popp` is on for a location, a `pep_popp_issuer` must be configured and every
/// request must carry a valid popp header.
///
/// Otherwise, a present popp header will be verified and forwarded as long as `pep_popp_issuer`
/// is configured. If no issuer is configured, it can't be verified and is dropped with a warning.
fn popp_to_verify(
    popp: Option<&str>,
    require_popp: bool,
    popp_issuer_configured: bool,
) -> ZetaResult<Option<&str>> {
    match (popp, require_popp, popp_issuer_configured) {
        (None, true, _) => Err(ZetaError::PoPPMissing),
        (None, false, _) => Ok(None),
        (Some(_), true, false) => Err(ZetaError::PoPP(anyhow!("No `pep_popp_issuer` configured"))),
        (Some(_), false, false) => {
            warn!(
                "PoPP header present but no `pep_popp_issuer` configured, \
                 not setting ZETA-PoPP-Token-Content"
            );
            Ok(None)
        }
        (Some(popp), _, true) => Ok(Some(popp)),
    }
}

#[instrument(level = "debug", skip(popp, access_token_sub), err)]
async fn verify_popp(
    location_config: &LocationConfig,
    access_token_sub: &str,
    popp: &str,
    now: u64,
    client_ip: Option<String>,
) -> ZetaResult<TokenData<Value>> {
    let header = decode_header(popp).map_err(|e| ZetaError::PoPP(e.into()))?;

    match &header.typ {
        Some(typ) => {
            if typ != "vnd.telematik.popp+jwt" {
                zeta_bail!(PoPP, "invalid typ {typ}");
            }
        }
        None => zeta_bail!(PoPP, "no typ"),
    };

    if header.alg != Algorithm::ES256 {
        zeta_bail!(PoPP, "unsupported token alg {:?}", header.alg);
    }
    let kid = header.kid.ok_or_else(|| zeta_anyhow!(PoPP, "no kid"))?;

    let jwk = jwk_cache()
        .get_jwk_popp(kid, client_ip)
        .await
        .map_err(ZetaError::PoPP)?;

    let mut validation = Validation::new(Algorithm::ES256);
    validation.required_spec_claims.remove("exp");
    let key = DecodingKey::from_jwk(&jwk)
        .context("invalid jwk")
        .map_err(ZetaError::PoPP)?;

    let token_data: TokenData<Value> = decode(popp, &key, &validation)
        .context("validating PoPP token")
        .map_err(ZetaError::PoPP)?;

    let iat = token_data.claims["iat"]
        .as_i64()
        .context("iat missing")
        .map_err(ZetaError::PoPP)?;
    let now: i64 = now
        .try_into()
        .context("now u64->i64 overflow")
        .map_err(ZetaError::PoPP)?;
    let valid_since = now - iat;
    let leeway: i64 = location_config
        .leeway()
        .as_secs()
        .try_into()
        .context("invalid leeway")
        .map_err(ZetaError::PoPP)?;
    if valid_since + leeway < 0 {
        zeta_bail!(
            PoPP,
            "iat invalid; valid_since: want >= 0, got {}, iat = {}, leeway = {}",
            valid_since + leeway,
            iat,
            leeway
        );
    }
    let valid_until = location_config.popp_valid_until(iat, leeway);
    if valid_until < now {
        zeta_bail!(
            PoPP,
            "not longer valid: want valid_until ({}) >= now ({}), iat={}, leeway={}, mode={:?}",
            valid_until,
            now,
            iat,
            leeway,
            location_config.popp_validity()
        );
    }

    let actor_id = token_data.claims["actorId"]
        .as_str()
        .ok_or_else(|| ZetaError::PoPP(anyhow::anyhow!("actorId missing")))?
        .to_string();

    if access_token_sub != actor_id {
        return Err(ZetaError::PoPPInvalidActor);
    }

    Ok(token_data)
}

#[instrument(level = "debug", skip(ath, access_token_claims, dpop), err)]
async fn verify_dpop(
    location_config: &LocationConfig,
    access_token_claims: &AccessTokenPayload,
    ath: &Vec<u8>,
    dpop: &str,
    now: u64,
    http_method: &str,
    request_uri: Uri,
) -> anyhow::Result<()> {
    let header = decode_header(dpop)?;

    match &header.typ {
        Some(typ) => {
            if typ != "dpop+jwt" {
                bail!("invalid typ {typ}");
            }
        }
        None => bail!("no typ"),
    };

    if header.alg != Algorithm::ES256 {
        anyhow::bail!("unsupported token alg {:?}", header.alg);
    }
    let jwk = header.jwk.ok_or_else(|| anyhow!("no jwk"))?;

    if let Some(alg) = jwk.common.key_algorithm
        && alg != KeyAlgorithm::ES256
    {
        anyhow::bail!("unsupported key_algorithm: {:?}", jwk.common.key_algorithm);
    }

    let thumbprint = jwk.thumbprint(ThumbprintHash::SHA256);
    let cnf = access_token_claims.cnf.clone();

    if cnf.jkt != thumbprint {
        bail!(
            "invalid thumbprint; cnf.jkt={}, dpop={}",
            cnf.jkt,
            thumbprint,
        );
    }
    let key = DecodingKey::from_jwk(&jwk)?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.required_spec_claims.remove("exp");
    let payload = decode::<DPoPProofJwtPayload>(&dpop, &key, &validation)?;

    let claimed_ath = Base64UrlUnpadded::decode_vec(
        payload
            .claims
            .ath
            .as_ref()
            .ok_or_else(|| anyhow!("missing ath claim"))?,
    )?;

    if ath != &claimed_ath {
        bail!(
            "invalid ath; access_token={}, ath={}",
            hex::encode(ath),
            hex::encode(claimed_ath)
        );
    }

    let now: i64 = now.try_into()?;
    let valid_since = now - payload.claims.iat;
    let leeway: i64 = location_config.leeway().as_secs().try_into()?;
    if valid_since + leeway < 0 {
        anyhow::bail!(
            "iat invalid; valid_since: want >= 0, got {}, iat = {}, leeway = {}",
            valid_since + leeway,
            payload.claims.iat,
            leeway
        );
    }
    let dpop_validity: i64 = location_config.dpop_validity().as_secs().try_into()?;
    let valid_until = payload.claims.iat + dpop_validity + leeway;
    if valid_until < now {
        anyhow::bail!(
            "no longer valid: want {} + {} + {} = {} < {}",
            payload.claims.iat,
            dpop_validity,
            leeway,
            valid_until,
            now
        );
    }

    if http_method != payload.claims.htm {
        anyhow::bail!(
            "htm invalid: want {}; got {}",
            http_method,
            payload.claims.htm,
        );
    }

    // https://datatracker.ietf.org/doc/html/rfc9449#name-checking-dpop-proofs, Nr. 9:
    // „The htu claim matches the HTTP URI value for the HTTP request in which the JWT was received,
    // ignoring any query and fragment parts.”
    let htu: Uri = payload.claims.htu.try_into()?;
    if htu.query().is_some() {
        // no `{htu}`: path and query of the request must not reach logs (A_27260)
        bail!("htu contains query");
    }
    // request_uri is normalized as well
    let htu = normalized_uri(
        htu.scheme()
            .map(|scheme| scheme.as_str())
            .unwrap_or("https"),
        htu.host().context("no host in htu")?,
        htu.port().map(|port| port.as_u16()),
        htu.path(),
    )?;
    if request_uri != htu {
        // The path can carry identifiers (and, for decrypted ASL requests, is the inner path), so
        // its value stays out of the error, which ends up in attack-detection logs (A_27260). Only
        // name which parts differ; scheme and authority are the PEP's own address and safe to log.
        let origin_differs =
            request_uri.scheme() != htu.scheme() || request_uri.authority() != htu.authority();
        let mut parts = Vec::new();
        if request_uri.scheme() != htu.scheme() {
            parts.push("scheme");
        }
        if request_uri.authority() != htu.authority() {
            parts.push("authority");
        }
        if request_uri.path() != htu.path() {
            parts.push("path");
        }
        let parts = parts.join(", ");
        if origin_differs {
            anyhow::bail!(
                "htu invalid: {parts} mismatch (want origin {}; got {})",
                uri_origin(&request_uri),
                uri_origin(&htu)
            );
        }
        anyhow::bail!("htu invalid: {parts} mismatch");
    }

    Ok(())
}

/// `scheme://authority` of `uri`: what may be logged of a request target without its path (A_27260).
fn uri_origin(uri: &Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or_default();
    let authority = uri.authority().map(|a| a.as_str()).unwrap_or_default();
    format!("{scheme}://{authority}")
}

async fn send_revocation(revocation_url: &Url, access_token: &str) -> anyhow::Result<()> {
    let client = CLIENT.get().expect("client");

    let (mut request, span) =
        traced_outbound!(client, Method::POST, revocation_url, "post_revocation");
    request = request
        .header("content-type", "text/plain")
        .body(access_token.to_string());

    let (status, _headers, _body) = traced_request(request, span)
        .await
        .context("request error")?;

    if !status.is_success() {
        bail!("Unexpected status when trying to report revocation: {status}");
    }

    Ok(())
}

/// A_25484-03: `user_role` (Versicherter|Leistungserbringer|Unbekannt) is the breakdown the
/// impossible-travel counter is split by, same as `user.roles` of the attack-detection log.
#[instrument(level = "debug", skip(access_token, user_role), fields(user.roles = user_role.as_str()))]
async fn verify_client_ip(
    revocation_url: Option<Url>,
    access_token: &str,
    token_ip: &str,
    request_ip: Option<&str>,
    user_role: UserRole,
) -> ZetaResult<()> {
    let client_ip = request_ip.ok_or_else(|| {
        ZetaError::Internal(anyhow!(
            "client IP address unavailable; ingress must set HTTP Forwarded header"
        ))
    })?;
    if client_ip != token_ip {
        crate::metrics::IMPOSSIBLE_TRAVEL_COUNT.add(
            1,
            &[opentelemetry::KeyValue::new(
                "user.roles",
                user_role.as_str(),
            )],
        );
        warn!("client IP does not match the IP address of the access token");
        if let Some(revocation_url) = revocation_url
            && let Err(err) = send_revocation(&revocation_url, access_token).await
        {
            warn!("error trying to send revocation: {err:#?}");
        }

        return Err(ZetaError::ImpossibleTravel(anyhow!(
            "access token IP does not match client IP address"
        )));
    }
    Ok(())
}

/// Build the `ZETA-User-Info` payload the PEP forwards upstream from the validated access
/// token claims.
///
/// A_26973-03: `birthdate` is the consent-dependent claim the authorization server takes over
/// from the sectoral IDP's id_token. Without consent the claim is missing and so is the field;
/// a value that is no `YYYY-MM-DD` date is dropped rather than failing the request.
fn user_info_from_claims(claims: &AccessTokenPayload) -> anyhow::Result<ZetaUserInfo> {
    Ok(ZetaUserInfo {
        common_name: claims.common_name.clone().context("missing common_name")?,
        identifier: claims.sub.clone(),
        organization_name: claims.organization_name.clone(),
        birthdate: claims.birthdate.as_deref().and_then(parse_birthdate),
        profession_oid: claims.profession_oid.clone(),
    })
}

fn parse_birthdate(raw: &str) -> Option<NaiveDate> {
    raw.parse::<NaiveDate>()
        .inspect_err(|err| warn!("ignoring unparsable access token birthdate: {err}"))
        .ok()
}

#[instrument(level = "debug", skip(request), err)]
async fn pep_handler<R: RequestOps + ConfigOps>(request: &mut R) -> ZetaResult<()> {
    // Fail fast (and loudly) if a proxied location didn't pull in `proxy_headers.conf`: the PEP
    // relies on its `proxy_set_header … ""` strips to keep client credentials from leaking
    // upstream, and there is no point authorizing a request we'd then forward unsafely.
    if request.proxy_strips_present() == Some(false) {
        return Err(ZetaError::ProxyHeadersMissing);
    }

    let now = get_current_timestamp();

    ensure_api_version_header_out(request)?;

    let main_config = request.main_config()?;
    let location_config = request.location_config()?;
    let http_method = request.method();
    // The address is built from forwarding headers the client can set. A host or scheme from which
    // no address can be built (a path, `?`, `#` or `@` in the host, an unknown scheme without a
    // port) is an attempt on the DPoP binding and is reported as one, with a CAPEC; as an
    // internal error it would not be (see `zeta_capec`). Any other failure to determine the
    // address stays an internal error.
    let eigenurl: Uri = request.eigenurl_normalized().map_err(|err| {
        if err.is::<InvalidRequestAddress>() {
            ZetaError::DPoP(err)
        } else {
            ZetaError::Internal(err)
        }
    })?;

    let client_ip = request.get_client_ip().map(String::from);

    // A_28783 (client.address): expose the resolved client IP for the nginx-otel
    // SERVER span
    if let Some(ref ip) = client_ip {
        request.set_zeta_upstream_header(ZETA_VAR_CLIENT_ADDRESS, ip);
    }

    // origin only: the path can be the inner path of a decrypted ASL request (A_27260)
    let eigenorigin = uri_origin(&eigenurl);
    debug!(
        ?main_config,
        ?location_config,
        http_method,
        eigenorigin,
        client_ip,
        now,
        "effective config"
    );

    let access_token = request
        .get_authorization_token()
        .map_err(ZetaError::AccessToken)?;
    let ath = Sha256::digest(&access_token).to_vec();
    let access_token_data = verify_access_token(
        main_config,
        location_config,
        &access_token,
        now,
        client_ip.clone(),
    )
    .await?;

    // A_25484-03: from here on, attack detections are attributable to the token's subject. The
    // same role is reported by the impossible-travel counter below.
    let user_role = UserRole::from_profession_oid(&access_token_data.claims.profession_oid);
    request.set_user_role(user_role);

    let dpop = request
        .get_header_in("dpop")
        .context("missing DPoP header")
        .map_err(ZetaError::DPoP)?;

    verify_dpop(
        location_config,
        &access_token_data.claims,
        &ath,
        dpop,
        now,
        &http_method,
        eigenurl,
    )
    .await
    .map_err(ZetaError::DPoP)?;

    if BLOCK_LIST.is_blocked(&access_token_data.claims.sid)? {
        crate::metrics::BLOCKED_REQUEST_COUNT.add(1, &[]);
        return Err(ZetaError::RevokedSession);
    }

    if main_config.no_travel {
        // Rejecting does not depend on being able to report: without a
        // configured revocation API we still fail the request, just without
        // telling the PDP (warned about at startup).
        let revocation_url = main_config.revocation_url.clone();

        verify_client_ip(
            revocation_url,
            &access_token,
            &access_token_data.claims.ip_address,
            request.get_client_ip(),
            user_role,
        )
        .await?;
    }

    let access_token_claims = access_token_data.claims;

    // A_28783 (app.installation.id): expose client_id for the nginx-otel SERVER
    // span. Only after the token is fully validated (signature, kid in JWKS, aud,
    // ip) — a client_id we report must be trustworthy. A later PoPP failure (403)
    // will still carry it, which is correct: an attributable anomaly for the SIEM.
    request.set_zeta_upstream_header(ZETA_VAR_CLIENT_ID, &access_token_claims.client_id);

    // A_27496: client monitoring data on the nginx-otel SERVER span (via $zeta_* vars +
    // otel_span_attr). Same mechanism as CLIENT_ID / CLIENT_ADDRESS (A_28783).
    request.set_zeta_upstream_header(ZETA_VAR_PRODUCT_ID, &access_token_claims.product_id);
    request.set_zeta_upstream_header(
        ZETA_VAR_PRODUCT_VERSION,
        &access_token_claims.product_version,
    );
    request.set_zeta_upstream_header(ZETA_VAR_PROFESSION_OID, &access_token_claims.profession_oid);

    let require_popp = location_config.require_popp.unwrap_or(false);
    let forward_client_data = location_config.forward_client_data.unwrap_or(false);
    let forward_access_token_content = location_config
        .forward_access_token_content
        .unwrap_or(false);

    let popp = popp_to_verify(
        request.get_header_in("popp"),
        require_popp,
        main_config.popp_issuer.is_some(),
    )?;

    if let Some(popp) = popp {
        let token_data = verify_popp(
            location_config,
            &access_token_claims.sub,
            popp,
            now,
            client_ip.clone(),
        )
        .await?;
        ensure_popp_token_upstream_header(request, token_data.claims)?;
    }

    if forward_client_data {
        let platform = access_token_claims.platform.map(|p| match p {
            AccessTokenPayloadPlatform::Android => ClientDataPlatform::Android,
            AccessTokenPayloadPlatform::Apple => ClientDataPlatform::Apple,
            AccessTokenPayloadPlatform::Windows => ClientDataPlatform::Windows,
            AccessTokenPayloadPlatform::Linux => ClientDataPlatform::Linux,
        });
        ensure_client_data_upstream_header(
            request,
            ClientData {
                client_id: access_token_claims.client_id.clone(),
                platform,
                product_id: access_token_claims.product_id.clone(),
                product_version: access_token_claims.product_version.clone(),
            },
        )?;
    }

    let user_info = user_info_from_claims(&access_token_claims)?;

    ensure_user_info_upstream_header(request, &user_info)?;

    // A_25669-01: optional, default off
    if forward_access_token_content {
        let payload = access_token_payload(&access_token)?;
        ensure_access_token_content_upstream_header(request, &payload)?;
    }

    // A_28439: update the Forwarded header (RFC 7239) on the request forwarded upstream.
    ensure_forwarded_upstream_header(request)?;

    Ok(())
}

pub fn handler(request: &mut Request) -> Status {
    let config = Module::location_conf(request).expect("location config is none");

    if config.pep != Some(true) {
        return Status::NGX_DECLINED;
    }

    // Re-entry: pep_handler has finished asynchronously. Resume under the
    // original span so finalize/send chain with the async work above.
    if let Some((result, span)) = ModuleCtx::take_pep(request) {
        let _enter = span.enter();
        return match result {
            Ok(()) => {
                // Access granted — everything from here to the end of the
                // request (proxy_pass, ASL content handler, …) runs under
                // this span. Finalized with the response status in the
                // log-phase handler; closed unrecorded by ModuleCtx's drop
                // if the log phase never takes it. Created while `span` is
                // entered, so it chains under pep::request.
                let upstream = tracing::info_span!(
                    "upstream",
                    http.response.status_code = tracing::field::Empty,
                    // upstream could be ASL or proxy_pass but we don't know yet (access phase)
                    // asl_handler will set it to handle_{m1,m3,subrequest}, in order to enable
                    // filtering upstream span metrics by that (if the field remains empty, it means
                    // the upstream was a native nginx handler, like proxy_pass)
                    is_asl = tracing::field::Empty,
                );
                ModuleCtx::insert_upstream_span(request, upstream);
                Status::NGX_OK
            }
            Err(err) => {
                if let Some(capec) = zeta_capec(&err) {
                    // A_25484-03, impossible-travel KPI: the telemetry gateway counts these
                    // events by `type`, not by CAPEC ID, so the KPI does not depend on *which*
                    // CAPEC an error maps to. It does depend on `zeta_capec` returning one at
                    // all: this event is only logged for errors with a CAPEC mapping. The
                    // breakdown (Versicherter|Leistungserbringer|Unbekannt) is `user.roles`.
                    let attack_type = matches!(err, ZetaError::ImpossibleTravel(_))
                        .then_some("impossible_travel");
                    security_event::attack_detected(request, capec, &err, attack_type);
                }
                let response = request
                    .eigenurl_normalized()
                    .and_then(|base| err.response(base));

                match response {
                    Ok(response) => {
                        response.finalize(request, Status::NGX_ERROR);
                        Status::NGX_ERROR
                    }
                    Err(err) => {
                        error!(%err, "error building error response");
                        HTTPStatus::INTERNAL_SERVER_ERROR.into()
                    }
                }
            }
        };
    }

    // First entry: build the outer handler span (parent + kind + semconv set
    // by `request_span!`) before anyone enters it, so tracing-opentelemetry
    // captures the right OTEL parent at on_new_span.
    let span = request_span!("pep::request", request);
    let spawn_span = span.clone();

    if let Err(err) = request.spawn(async move |request| {
        async move {
            let result = pep_handler(request).await;
            ModuleCtx::insert_pep(request, result, span);

            let c: *mut ngx_connection_t = request.connection().cast();
            unsafe { ngx_post_event((*c).write, addr_of_mut!(ngx_posted_events)) };
        }
        .compat()
        .instrument(spawn_span)
        .await;
    }) {
        error!(%err, "spawn error");
        return Status::NGX_ERROR;
    }

    Status::NGX_AGAIN
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use jsonwebtoken::jwk::Jwk;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use mockall::predicate::eq;
    use rstest::rstest;
    use serde::Serialize;
    use serial_test::serial;

    use crate::conf::PoppValidity;
    use crate::jwk_cache::with_jwk_cache_mock;
    use crate::tests::{RequestMock, request_mock};
    use crate::typify::AccessTokenPayloadCnf;

    use super::*;

    static EC_PRIVATE_KEY: LazyLock<EncodingKey> = LazyLock::new(|| {
        EncodingKey::from_ec_pem(include_bytes!("./client/ec-private.pem")).expect("ec")
    });

    impl Default for AccessTokenPayload {
        fn default() -> Self {
            Self {
                aud: AccessTokenPayloadAud::String("aud".to_string()),
                birthdate: None,
                client_id: "client_id".to_string(),
                cnf: AccessTokenPayloadCnf {
                    jkt: "".to_string(),
                },
                common_name: None,
                exp: i64::MAX,
                iat: 0,
                ip_address: "ip_address".to_string(),
                iss: "issuer".to_string(),
                jti: "jti".to_string(),
                organization_name: None,
                platform: None,
                product_id: "product_id".to_string(),
                product_version: "product_version".to_string(),
                profession_oid: "profession_oid".to_string(),
                scope: None,
                sub: "sub".to_string(),
                sid: "sid".to_string(),
            }
        }
    }

    fn make_jwt<T: Serialize>(mut header: Header, claims: T) -> String {
        header.kid = Some("kid".to_string());
        encode(&header, &claims, &EC_PRIVATE_KEY).expect("jwt")
    }

    /// A request whose handler stops at `eigenurl_normalized`, which fails with `error`.
    async fn handler_result_for_address_error(
        error: impl Fn() -> anyhow::Error + Send + 'static,
    ) -> ZetaError {
        let mut request = RequestMock::default();
        request
            .request
            .expect_proxy_strips_present()
            .returning(|| Some(true));
        request
            .request
            .expect_ensure_header_out()
            .returning(|_name, _value| Ok(()));
        request
            .request
            .expect_method()
            .returning(|| "GET".to_string());
        request
            .request
            .expect_eigenurl_normalized()
            .returning(move || Err(error()));

        pep_handler(&mut request).await.expect_err("rejected")
    }

    // A host from which no address can be built is rejected as a DPoP error, which `zeta_capec`
    // reports with a CAPEC; as an internal error it would not be reported.
    #[tokio::test]
    async fn host_without_an_address_is_reported_as_dpop_error() {
        let err = handler_result_for_address_error(|| {
            normalized_uri("http", "pep:8081/victim#", Some(8081), "/").expect_err("host refused")
        })
        .await;
        assert!(matches!(err, ZetaError::DPoP(_)), "{err:?}");
        assert!(zeta_capec(&err).is_some());
    }

    // Any other failure to determine the address (no usable host header, a path that is not
    // UTF-8) is not an attack on the DPoP binding: an internal error, not reported.
    #[tokio::test]
    async fn other_address_errors_stay_internal() {
        let err = handler_result_for_address_error(|| {
            anyhow!("unable to determine eigenurl from Request")
        })
        .await;
        assert!(matches!(err, ZetaError::Internal(_)), "{err:?}");
        assert!(zeta_capec(&err).is_none());
    }

    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache: the `request_mock` fixture resets it
    async fn test_missing_auth_header(#[future(awt)] mut request_mock: RequestMock) {
        request_mock
            .request
            .expect_get_authorization_token()
            .times(1)
            .returning(|| Err(anyhow!("No token")));

        // A_25484-03: no validated token, no role — it stays `Unbekannt`
        request_mock.request.expect_set_user_role().never();

        let result = pep_handler(&mut request_mock).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("No token"));
    }

    /// Serve the test signing key from the (mocked) PDP JWKS.
    async fn mock_pdp_jwk() {
        let jwk = Jwk::from_encoding_key(&EC_PRIVATE_KEY, Algorithm::ES256).expect("jwk");
        with_jwk_cache_mock(|mock| {
            mock.expect_get_jwk_pdp()
                .with(eq("kid".to_string()), mockall::predicate::always())
                .returning(move |_, _| Ok(jwk.clone()));
        })
        .await;
    }

    /// A_25484-03: once the access token is validated, `pep_handler` records the role derived
    /// from its `profession_oid` — before the DPoP check, so a DPoP failure (here: no `DPoP`
    /// header) is logged with the token subject's role.
    #[rstest]
    #[case::versicherter("1.2.276.0.76.4.49", UserRole::Versicherter)]
    #[case::leistungserbringer("1.2.276.0.76.4.50", UserRole::Leistungserbringer)]
    #[case::kostentraeger("1.2.276.0.76.4.59", UserRole::Unbekannt)]
    #[tokio::test]
    #[serial] // jwk cache
    async fn sets_user_role_after_token_validation(
        #[future(awt)] mut request_mock: RequestMock,
        #[case] profession_oid: &str,
        #[case] expected: UserRole,
    ) {
        mock_pdp_jwk().await;
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                profession_oid: profession_oid.to_string(),
                ..Default::default()
            },
        );
        request_mock
            .request
            .expect_get_authorization_token()
            .returning(move || Ok(token.clone()));
        request_mock
            .request
            .expect_set_user_role()
            .with(eq(expected))
            .times(1)
            .return_const(());
        request_mock
            .request
            .expect_get_header_in()
            .with(eq("dpop"))
            .returning(|_| None);

        let result = pep_handler(&mut request_mock).await;

        assert!(
            matches!(result, Err(ZetaError::DPoP(_))),
            "expected the DPoP check to fail, got {result:?}"
        );
    }

    /// A_25484-03: claims of a token that fails validation can't be trusted, so no role is
    /// recorded and attack detections stay `Unbekannt`.
    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache
    async fn keeps_user_role_unknown_on_invalid_token(
        #[future(awt)] mut request_mock: RequestMock,
    ) {
        mock_pdp_jwk().await;
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                iss: "untrusted_issuer".to_string(),
                profession_oid: "1.2.276.0.76.4.49".to_string(),
                ..Default::default()
            },
        );
        request_mock
            .request
            .expect_get_authorization_token()
            .returning(move || Ok(token.clone()));
        request_mock.request.expect_set_user_role().never();

        let result = pep_handler(&mut request_mock).await;

        assert!(
            matches!(result, Err(ZetaError::AccessTokenInvalid(_))),
            "expected token validation to fail, got {result:?}"
        );
    }

    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache
    async fn verifies_tokens(#[future(awt)] mut request_mock: RequestMock) {
        let jwk = Jwk::from_encoding_key(&EC_PRIVATE_KEY, Algorithm::ES256).expect("jwk");
        with_jwk_cache_mock(|mock| {
            mock.expect_get_jwk_pdp()
                .with(eq("kid".to_string()), mockall::predicate::always())
                .returning(move |_, _| Ok(jwk.clone()));
        })
        .await;

        let now = 1;
        let token = make_jwt(Header::new(Algorithm::ES256), AccessTokenPayload::default());
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_ok());

        // typ

        for (typ, ex) in [
            ("JWT", true),
            ("jwt", false),
            ("at+jwt", true),
            ("inval", false),
        ] {
            let mut header = Header::new(Algorithm::ES256);
            header.typ = Some(typ.to_string());

            let token = make_jwt(
                header,
                AccessTokenPayload {
                    ..Default::default()
                },
            );
            let result =
                verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None)
                    .await;
            if ex {
                assert!(result.is_ok(), "typ={typ} should be valid");
            } else {
                assert!(
                    result
                        .as_ref()
                        .is_err_and(|e| matches!(e, ZetaError::AccessTokenInvalid { .. })),
                    "typ={typ} should get ZetaError::AccessTokenInvalid but got {:?}",
                    result
                );
            }
        }

        // aud
        // tolerate extra auds
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                aud: AccessTokenPayloadAud::Array(vec!["aud".to_string(), "other_aud".to_string()]),
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_ok());

        // multiple auds
        request_mock.lcfg.aud.replace(HashSet::from_iter(vec![
            "aud1".to_string(),
            "aud2".to_string(),
        ]));
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                aud: AccessTokenPayloadAud::Array(vec![
                    "aud1".to_string(),
                    "aud2".to_string(),
                    "extra_aud".to_string(),
                ]),
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_ok());

        // fail when we require more auds than present on token
        request_mock.lcfg.aud.replace(HashSet::from_iter(vec![
            "aud".to_string(),
            "missing_aud".to_string(),
        ]));

        let token = make_jwt(Header::new(Algorithm::ES256), AccessTokenPayload::default());
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_err_and(|err| err.to_string().contains("missing_aud")));
        request_mock
            .lcfg
            .aud
            .replace(HashSet::from_iter(vec!["aud".to_string()]));

        // scope
        request_mock.lcfg.scope.replace(HashSet::from_iter(vec![
            "required_scope1".to_string(),
            "required_scope2".to_string(),
        ]));

        // succeed when all required scopes are included
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                scope: Some("required_scope2 required_scope1".to_string()), // any order
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_ok());

        // fail when missing scope(s)
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                scope: Some("required_scope1".to_string()),
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_err_and(|err| err.to_string().contains("required_scope2")));

        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                scope: Some("".to_string()),
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(
            result.is_err_and(|err| err.to_string().contains("required_scope1")
                && err.to_string().contains("required_scope2"))
        );

        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                scope: None,
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(
            result.is_err_and(|err| err.to_string().contains("required_scope1")
                && err.to_string().contains("required_scope2"))
        );

        // or incorrect scope
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                scope: Some("another_scope".to_string()),
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(
            result.is_err_and(|err| err.to_string().contains("required_scope1")
                && err.to_string().contains("required_scope2"))
        );
        request_mock.lcfg.scope.take();

        // iat=nbf
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                iat: i64::MAX,
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_err_and(|err| err.to_string().contains("iat invalid")));

        // leeway
        let now = 1;
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                iat: 61,
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_ok());

        let now = 1;
        let token = make_jwt(
            Header::new(Algorithm::ES256),
            AccessTokenPayload {
                iat: 62,
                ..Default::default()
            },
        );
        let result =
            verify_access_token(&request_mock.mcfg, &request_mock.lcfg, &token, now, None).await;
        assert!(result.is_err_and(|err| err.to_string().contains("iat invalid")));
    }

    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache
    async fn verifies_dpop(#[future(awt)] request_mock: RequestMock) {
        let jwk = Jwk::from_encoding_key(&EC_PRIVATE_KEY, Algorithm::ES256).expect("jwk");
        with_jwk_cache_mock(|mock| {
            let jwk = jwk.clone();
            mock.expect_get_jwk_pdp()
                .with(eq("kid".to_string()), mockall::predicate::always())
                .returning(move |_, _| Ok(jwk.clone()));
        })
        .await;

        let now: u64 = 1;

        let at = AccessTokenPayload {
            cnf: AccessTokenPayloadCnf {
                jkt: jwk.thumbprint(ThumbprintHash::SHA256),
            },
            ..Default::default()
        };
        let at_jwt = make_jwt(Header::new(Algorithm::ES256), &at);
        let ath = Sha256::digest(&at_jwt).to_vec();
        let mut dpop_header = Header::new(Algorithm::ES256);
        dpop_header.typ = Some("dpop+jwt".to_string());
        dpop_header.jwk = Some(jwk.clone());
        let dpop = make_jwt(
            dpop_header,
            DPoPProofJwtPayload {
                ath: Some(Base64UrlUnpadded::encode_string(&ath).to_string()),
                htm: "GET".to_string(),
                htu: "http://localhost/htu".to_string(),
                iat: now.try_into().expect("iat overflow"),
                jti: "jti".to_string(),
                nonce: None,
            },
        );

        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &dpop,
            now,
            "GET",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;
        assert!(result.is_ok());

        // method mismatch
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &dpop,
            now,
            "POST",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;
        assert!(result.is_err_and(|err| err.to_string().contains("htm invalid")));

        // uri mismatch
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &dpop,
            now,
            "GET",
            "http://localhost/invalid".try_into().expect("uri"),
        )
        .await;
        // A_27260: the error reaches attack-detection logs and must not name the path
        let err = result.unwrap_err().to_string();
        assert!(err.contains("htu invalid"), "{err}");
        assert!(err.contains("htu invalid: path mismatch"), "{err}");
        assert!(!err.contains("/invalid") && !err.contains("/htu"), "{err}");

        // origin mismatch names the origins, still not the path
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &dpop,
            now,
            "GET",
            "http://other.example/secret-path".try_into().expect("uri"),
        )
        .await;
        let err = result.unwrap_err().to_string();
        assert!(err.contains("authority, path mismatch"), "{err}");
        assert!(err.contains("want origin http://other.example"), "{err}");
        assert!(!err.contains("secret-path"), "{err}");

        // access token cnf mismatch

        let invalid_at = AccessTokenPayload {
            cnf: AccessTokenPayloadCnf {
                jkt: "invalid".to_string(),
            },
            ..Default::default()
        };

        let result = verify_dpop(
            &request_mock.lcfg,
            &invalid_at,
            &ath,
            &dpop,
            now,
            "GET",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;
        assert!(result.is_err_and(|err| err.to_string().contains("invalid thumbprint")));

        // dpop proof ath mismatch
        let invalid_ath = "wrong";
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &invalid_ath.as_bytes().to_vec(),
            &dpop,
            now,
            "GET",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;
        assert!(result.is_err_and(|err| err.to_string().contains("invalid ath")));

        // dpop proof typ mismatch
        let mut invalid_dpop_header = Header::new(Algorithm::ES256);
        invalid_dpop_header.typ = Some("dpop+wrong".to_string());
        invalid_dpop_header.jwk = Some(jwk.clone());
        let invalid_dpop = make_jwt(
            invalid_dpop_header,
            DPoPProofJwtPayload {
                ath: Some(Base64UrlUnpadded::encode_string(&ath).to_string()),
                htm: "GET".to_string(),
                htu: "http://localhost/htu".to_string(),
                iat: now.try_into().expect("iat overflow"),
                jti: "jti".to_string(),
                nonce: None,
            },
        );
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &invalid_dpop,
            now,
            "GET",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;

        assert!(result.is_err_and(|err| err.to_string().contains("invalid typ")));

        // minimal jwk (no alg/kid/use) is accepted
        let mut minimal_jwk = jwk.clone();
        minimal_jwk.common.key_algorithm = None;
        minimal_jwk.common.key_id = None;
        minimal_jwk.common.public_key_use = None;
        let mut minimal_header = Header::new(Algorithm::ES256);
        minimal_header.typ = Some("dpop+jwt".to_string());
        minimal_header.jwk = Some(minimal_jwk);
        let minimal_dpop = make_jwt(
            minimal_header,
            DPoPProofJwtPayload {
                ath: Some(Base64UrlUnpadded::encode_string(&ath).to_string()),
                htm: "GET".to_string(),
                htu: "http://localhost/htu".to_string(),
                iat: now.try_into().expect("iat overflow"),
                jti: "jti".to_string(),
                nonce: None,
            },
        );
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &minimal_dpop,
            now,
            "GET",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;
        assert!(result.is_ok(), "minimal jwk should be accepted: {result:?}");

        // an explicit non-ES256 jwk alg is still rejected
        let mut wrong_alg_jwk = jwk.clone();
        wrong_alg_jwk.common.key_algorithm = Some(KeyAlgorithm::RS256);
        let mut wrong_alg_header = Header::new(Algorithm::ES256);
        wrong_alg_header.typ = Some("dpop+jwt".to_string());
        wrong_alg_header.jwk = Some(wrong_alg_jwk);
        let wrong_alg_dpop = make_jwt(
            wrong_alg_header,
            DPoPProofJwtPayload {
                ath: Some(Base64UrlUnpadded::encode_string(&ath).to_string()),
                htm: "GET".to_string(),
                htu: "http://localhost/htu".to_string(),
                iat: now.try_into().expect("iat overflow"),
                jti: "jti".to_string(),
                nonce: None,
            },
        );
        let result = verify_dpop(
            &request_mock.lcfg,
            &at,
            &ath,
            &wrong_alg_dpop,
            now,
            "GET",
            "http://localhost/htu".try_into().expect("uri"),
        )
        .await;
        assert!(result.is_err_and(|err| err.to_string().contains("unsupported key_algorithm")));
    }

    /// Build a `libc::tm`-derived UTC epoch for fixture dates.
    fn utc_epoch(year: i32, month: u32, day: u32) -> i64 {
        let mut tm = libc::tm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: day as i32,
            tm_mon: month as i32 - 1,
            tm_year: year - 1900,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: std::ptr::null_mut(),
        };
        unsafe { libc::timegm(&mut tm) as i64 }
    }

    fn make_popp_jwt(iat: i64, actor_id: &str) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("vnd.telematik.popp+jwt".to_string());
        let payload = serde_json::json!({
            "actorId": actor_id,
            "iat": iat,
        });
        make_jwt(header, &payload)
    }

    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache
    async fn verifies_popp_quarter_mode(#[future(awt)] mut request_mock: RequestMock) {
        let jwk = Jwk::from_encoding_key(&EC_PRIVATE_KEY, Algorithm::ES256).expect("jwk");
        with_jwk_cache_mock(|mock| {
            let jwk = jwk.clone();
            mock.expect_get_jwk_popp()
                .returning(move |_, _| Ok(jwk.clone()));
        })
        .await;
        request_mock.lcfg.popp_validity = Some(PoppValidity::Quarter);

        // iat = 2026-06-01 (Q2). Default sub is "sub".
        let iat = utc_epoch(2026, 6, 1);
        let popp = make_popp_jwt(iat, "sub");

        // within the same quarter → Ok
        let now = utc_epoch(2026, 6, 15) as u64;
        let result = verify_popp(&request_mock.lcfg, "sub", &popp, now, None).await;
        assert!(result.is_ok(), "{:?}", result.err());

        // past Q2 end + past default leeway (60s) → Err
        let start_q3 = utc_epoch(2026, 7, 1) as u64;
        let result = verify_popp(&request_mock.lcfg, "sub", &popp, start_q3 + 3600, None).await;
        assert!(result.is_err_and(|err| err.to_string().contains("not longer valid")));

        // just past Q2 end but within leeway → Ok (leeway absorbs the boundary)
        let result = verify_popp(&request_mock.lcfg, "sub", &popp, start_q3 + 30, None).await;
        assert!(result.is_ok(), "{:?}", result.err());

        // actorId must still match access_token_sub
        let result = verify_popp(&request_mock.lcfg, "other", &popp, now, None).await;
        assert!(matches!(result, Err(ZetaError::PoPPInvalidActor)));

        // missing actorId → PoPP error (403), not Internal (500)
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("vnd.telematik.popp+jwt".to_string());
        let no_actor = make_jwt(header, serde_json::json!({"iat": iat}));
        let result = verify_popp(&request_mock.lcfg, "sub", &no_actor, now, None).await;
        assert!(
            matches!(result, Err(ZetaError::PoPP(_))),
            "missing actorId, got {result:?}"
        );
    }

    // A_25744: the identifiers of a PoPP actorId mismatch appear neither in the error text nor in
    // the response to the client.
    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache
    async fn popp_actor_mismatch_carries_no_identifiers(#[future(awt)] request_mock: RequestMock) {
        let jwk = Jwk::from_encoding_key(&EC_PRIVATE_KEY, Algorithm::ES256).expect("jwk");
        with_jwk_cache_mock(|mock| {
            let jwk = jwk.clone();
            mock.expect_get_jwk_popp()
                .returning(move |_, _| Ok(jwk.clone()));
        })
        .await;

        let now = utc_epoch(2026, 6, 15) as u64;
        let popp = make_popp_jwt(now as i64, "MARKER-ACTOR-X9");
        let err = verify_popp(&request_mock.lcfg, "MARKER-SUB-Y7", &popp, now, None)
            .await
            .expect_err("mismatch");
        assert!(matches!(err, ZetaError::PoPPInvalidActor));

        // `error_description` of the response is `err.to_string()`.
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains("MARKER"), "identifier leaked: {text}");
        }
    }

    #[rstest]
    #[tokio::test]
    #[serial] // jwk cache
    async fn verifies_popp_seconds_mode(#[future(awt)] mut request_mock: RequestMock) {
        let jwk = Jwk::from_encoding_key(&EC_PRIVATE_KEY, Algorithm::ES256).expect("jwk");
        with_jwk_cache_mock(|mock| {
            let jwk = jwk.clone();
            mock.expect_get_jwk_popp()
                .returning(move |_, _| Ok(jwk.clone()));
        })
        .await;
        request_mock.lcfg.popp_validity =
            Some(PoppValidity::Fixed(std::time::Duration::from_secs(600)));

        let iat: i64 = 1_000_000;
        let popp = make_popp_jwt(iat, "sub");

        // inside 600s window → Ok
        let result = verify_popp(&request_mock.lcfg, "sub", &popp, iat as u64 + 300, None).await;
        assert!(result.is_ok(), "{:?}", result.err());

        // past 600s + 60s leeway → Err
        let result = verify_popp(
            &request_mock.lcfg,
            "sub",
            &popp,
            iat as u64 + 600 + 61,
            None,
        )
        .await;
        assert!(result.is_err_and(|err| err.to_string().contains("not longer valid")));
    }

    /// A_25669-01: a present PoPP is verified (and its content forwarded) regardless of
    /// `pep_require_popp`; a missing one only fails where PoPP is required.
    #[rstest]
    #[case::required_present(Some("popp"), true, true, Ok(Some("popp")))]
    #[case::optional_present(Some("popp"), false, true, Ok(Some("popp")))]
    #[case::required_missing(None, true, true, Err("PoPPMissing"))]
    #[case::optional_missing(None, false, true, Ok(None))]
    #[case::required_no_issuer(Some("popp"), true, false, Err("PoPP"))]
    #[case::optional_no_issuer(Some("popp"), false, false, Ok(None))]
    #[case::required_missing_no_issuer(None, true, false, Err("PoPPMissing"))]
    #[case::optional_missing_no_issuer(None, false, false, Ok(None))]
    fn selects_popp_to_verify(
        #[case] popp: Option<&str>,
        #[case] require_popp: bool,
        #[case] popp_issuer_configured: bool,
        #[case] expected: Result<Option<&str>, &str>,
    ) {
        let result = popp_to_verify(popp, require_popp, popp_issuer_configured);
        match (result, expected) {
            (Ok(got), Ok(want)) => assert_eq!(got, want),
            (Err(ZetaError::PoPPMissing), Err("PoPPMissing")) => {}
            (Err(ZetaError::PoPP(_)), Err("PoPP")) => {}
            (got, want) => panic!("want {want:?}, got {got:?}"),
        }
    }

    #[rstest]
    #[tokio::test]
    // NOTE: updating the block list is tested in IT
    async fn verifies_client_ip() {
        let role = UserRole::Leistungserbringer;
        let result = verify_client_ip(None, "stub", "192.168.1.1", Some("192.168.1.1"), role).await;
        assert!(result.is_ok());

        // mismatch
        let result = verify_client_ip(None, "stub", "192.168.1.1", Some("127.0.0.1"), role).await;
        assert!(result.is_err_and(|err| err.to_string().contains("Impossible Travel")));

        // missing client IP
        let result = verify_client_ip(None, "stub", "192.168.1.1", None, role).await;
        assert!(result.is_err_and(|err| err.to_string().contains("client IP address unavailable")));
    }

    /// A_26973-03: the birthdate claim ends up in `ZETA-User-Info`. Assert on the serialized
    /// JSON — that, base64url-encoded, *is* the header — rather than on the Rust field, which
    /// would still pass if serde skipped it.
    #[test]
    fn user_info_carries_birthdate_claim() {
        let claims = AccessTokenPayload {
            sub: "X110400567".to_string(),
            common_name: Some("Dr. Max Mustermann".to_string()),
            profession_oid: "1.2.276.0.76.4.49".to_string(),
            birthdate: Some("1987-06-05".to_string()),
            ..Default::default()
        };

        let user_info = user_info_from_claims(&claims).expect("user info");
        let json = serde_json::to_value(&user_info).expect("json");

        assert_eq!(json["birthdate"], "1987-06-05");
        assert_eq!(json["identifier"], "X110400567");
        assert_eq!(json["commonName"], "Dr. Max Mustermann");
    }

    /// Without consent (and for SMC-B/LEI tokens) there is no claim, so the key must be absent
    /// entirely, not null.
    #[test]
    fn user_info_omits_birthdate_without_claim() {
        let claims = AccessTokenPayload {
            sub: "9-SMC-B-Testkarte-883110000116873".to_string(),
            common_name: Some("Praxis Test".to_string()),
            organization_name: Some("Testorganisation".to_string()),
            profession_oid: "1.2.276.0.76.4.50".to_string(),
            ..Default::default()
        };

        let user_info = user_info_from_claims(&claims).expect("user info");

        assert_eq!(user_info.birthdate, None);
        let json = serde_json::to_value(&user_info).expect("json");
        assert!(json.as_object().expect("object").get("birthdate").is_none());
    }

    /// A malformed birthdate must not fail the request — it is dropped.
    #[test]
    fn user_info_drops_malformed_birthdate() {
        for bad in ["1987", "1987-13-01", "1987-02-30", "05.06.1987", ""] {
            let claims = AccessTokenPayload {
                common_name: Some("Dr. Max Mustermann".to_string()),
                profession_oid: "1.2.276.0.76.4.49".to_string(),
                birthdate: Some(bad.to_string()),
                ..Default::default()
            };

            let user_info = user_info_from_claims(&claims).expect("user info");

            assert_eq!(user_info.birthdate, None, "{bad:?} must be dropped");
        }
    }
}
