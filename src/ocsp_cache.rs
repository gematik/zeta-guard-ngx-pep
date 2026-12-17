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
use crate::CLIENT;
use crate::asl_keys::{OcspConfig, OcspTrust};
use crate::otel::{traced_outbound, traced_request};
use anyhow::{Context, anyhow, bail};
use foreign_types::ForeignTypeRef;
use http::Method;
use http::header::CONTENT_TYPE;
use openssl::asn1::{Asn1GeneralizedTimeRef, Asn1Time, Asn1TimeRef};
use openssl::ocsp::{OcspCertId, OcspCertStatus, OcspFlag, OcspResponse};
use reqwest::Url;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::{info, instrument, warn};

#[derive(Clone, Default)]
struct CachedOcspResponse {
    data: Option<Vec<u8>>,
    expires: Duration,
    // Epoch seconds of the last *successful* fetch; 0 = never. Carried across
    // failure-backoff cache updates so the staleness gauge keeps climbing when
    // the responder is down (silence is the failure mode it exists to expose).
    fetched_at_epoch: u64,
}

pub static OCSP_CACHE: OnceLock<OcspCache> = OnceLock::new();

pub struct OcspCache {
    ocsp_url: Option<String>,
    ocsp_request: Vec<u8>,
    ocsp_cert_id: Option<OcspCertId>,
    ocsp_ttl: Duration,
    ocsp_trust: Option<OcspTrust>,
    ocsp_response: RwLock<CachedOcspResponse>,
}

/// Tolerated clock difference to the responder.
const OCSP_CLOCK_SKEW_SECS: u32 = 300;
/// Oldest accepted `thisUpdate` of a response that carries no `nextUpdate`.
const OCSP_MAX_AGE_SECS: u32 = 24 * 60 * 60;

impl OcspCache {
    #[cfg_attr(test, allow(dead_code))]
    pub fn init(conf: OcspConfig) {
        OCSP_CACHE.get_or_init(|| OcspCache {
            ocsp_url: conf.url,
            ocsp_request: conf.request,
            ocsp_cert_id: conf.cert_id,
            ocsp_ttl: conf.ttl,
            ocsp_trust: conf.trust,
            ocsp_response: RwLock::new(CachedOcspResponse::default()),
        });
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn get_ocsp(&self) -> Option<Vec<u8>> {
        // OCSP stapling disabled
        #[allow(clippy::question_mark)]
        if self.ocsp_url.is_none() || self.ocsp_cert_id.is_none() || self.ocsp_trust.is_none() {
            return None;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("current timestamp");

        // Still valid in cache? (read locked)
        {
            let cached = self.ocsp_response.read().await;
            if cached.expires > now {
                return cached.data.clone();
            }
        }

        // fetch a new response
        let response = match self.refresh_ocsp(now).await {
            Ok(response) => response,
            Err(err) => {
                warn!(error = %err, "refresh failed");
                CachedOcspResponse {
                    data: None,
                    expires: now + Duration::from_mins(1), // backoff in case of failure
                    // keep the last success timestamp — see field docs
                    fetched_at_epoch: self.ocsp_response.read().await.fetched_at_epoch,
                }
            }
        };

        // Update cache (write locked)
        let mut cached = self.ocsp_response.write().await;
        *cached = response;
        if let Ok(date) = Asn1Time::from_unix(cached.expires.as_secs() as i64) {
            let expires = date.to_string();
            info!(%expires, "cache updated");
        }

        cached.data.clone()
    }

    #[instrument(level = "debug", skip(self))]
    async fn refresh_ocsp(&self, now: Duration) -> anyhow::Result<CachedOcspResponse> {
        let client = CLIENT.get().expect("client");
        let method = Method::POST;
        let url: Url = self
            .ocsp_url
            .as_ref()
            .context("unable to parse ocsp_url={ocsp_url}")?
            .parse()?;
        let (request, span) = traced_outbound!(client, method, url, "ocsp_refresh");
        let request = request
            .header(CONTENT_TYPE, "application/ocsp-request")
            .body(self.ocsp_request.clone());

        let (status, _headers, body) = traced_request(request, span).await?;
        if !status.is_success() {
            bail!("ocsp responder returned {status}");
        }
        let expires = verify_ocsp(
            &body,
            self.ocsp_cert_id.as_ref().unwrap(),
            self.ocsp_trust.as_ref().unwrap(),
            now + self.ocsp_ttl,
        )?;
        Ok(CachedOcspResponse {
            data: Some(body.to_vec()),
            expires,
            fetched_at_epoch: jsonwebtoken::get_current_timestamp(),
        })
    }

    /// Seconds since the last successful OCSP fetch, for the staleness gauge.
    /// `None` when OCSP is disabled, nothing was fetched yet, or the (tokio)
    /// lock is briefly contended — observable gauges tolerate skipped samples.
    /// Called from the metrics PeriodicReader thread, hence `try_read`.
    #[cfg_attr(test, allow(dead_code))]
    pub fn response_age_secs(&self) -> Option<u64> {
        self.ocsp_url.as_ref()?;
        let fetched_at = self.ocsp_response.try_read().ok()?.fetched_at_epoch;
        if fetched_at == 0 {
            return None;
        }
        Some(jsonwebtoken::get_current_timestamp().saturating_sub(fetched_at))
    }
}

fn verify_ocsp(
    response: &[u8],
    cert_id: &OcspCertId,
    trust: &OcspTrust,
    max_expires: Duration,
) -> anyhow::Result<Duration> {
    let ocsp = OcspResponse::from_der(response).context("parse ocsp response")?;
    let inner = ocsp
        .basic()
        .context(format!("bad response {:?}", ocsp.status()))?;

    // Clients verify the stapled response, so one that does not verify here
    // must never be cached: it would break their handshakes until it expires.
    // TRUST_OTHER accepts the certificates in `signers` as they are; a
    // responder certificate from the response itself is verified against the
    // store and must be authorized by the issuing CA.
    inner
        .verify(&trust.signers, &trust.store, OcspFlag::TRUST_OTHER)
        .context("ocsp response signature or responder not trusted")?;

    let single = inner
        .find_status(cert_id)
        .ok_or_else(|| anyhow!("invalid response content"))?;
    if single.status != OcspCertStatus::GOOD {
        bail!("invalid certificate status {:?}", single.status);
    }

    // With nextUpdate the responder bounds the validity itself; without it
    // only the age of thisUpdate can.
    let max_age = match single.next_update() {
        Some(_) => None,
        None => Some(OCSP_MAX_AGE_SECS),
    };
    single
        .check_validity(OCSP_CLOCK_SKEW_SECS, max_age)
        .context("ocsp response outside its validity period")?;

    let mut expires = match single.next_update() {
        Some(weird) => asn1_gtime_to_duration(weird),
        None => Ok(max_expires),
    }?;
    if expires > max_expires {
        expires = max_expires
    }

    Ok(expires)
}

pub fn asn1_gtime_to_duration(time: &Asn1GeneralizedTimeRef) -> anyhow::Result<Duration> {
    let epoch = Asn1Time::from_unix(0)?;

    // SAFETY: Asn1GeneralizedTime and Asn1Time use the same struct under the hood.
    // Also, we just borrow the pointer, it still gets freed once Asn1GeneralizedTime drops.
    let time_ref: &Asn1TimeRef = unsafe { Asn1TimeRef::from_ptr(time.as_ptr() as *mut _) };

    let diff = epoch.diff(time_ref)?;
    let total_secs = diff.days as i64 * 86_400 + diff.secs as i64;
    if total_secs < 0 {
        bail!("cannot convert time before the Unix epoch");
    }
    Ok(Duration::from_secs(total_secs as u64))
}

pub fn ocsp_cache() -> &'static OcspCache {
    OCSP_CACHE.get().expect("OcspCache not initialized")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asl_keys::{build_ocsp_request, build_ocsp_trust};
    use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
    use der::asn1::BitString;
    use der::{DateTime, Decode, Encode};
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::sign::Signer;
    use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage};
    use openssl::x509::{X509, X509Builder, X509NameBuilder};
    use x509_cert::Certificate;
    use x509_cert::spki::AlgorithmIdentifierOwned;
    use x509_ocsp::{
        AsResponseBytes, BasicOcspResponse, CertStatus, OcspGeneralizedTime, OcspRequest,
        OcspResponseStatus, ResponderId, ResponseData, SingleResponse, Version,
    };

    const OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
    const HOUR: i64 = 3600;

    struct Identity {
        cert: X509,
        key: PKey<Private>,
    }

    enum Kind {
        Ca,
        Leaf,
        OcspSigner,
    }

    fn identity(cn: &str, kind: Kind, issuer: Option<&Identity>) -> Identity {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(fastrand::u32(1..)).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder
            .set_issuer_name(issuer.map_or(&name, |i| i.cert.subject_name()))
            .unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::from_unix(now_secs() - HOUR).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        match kind {
            Kind::Ca => builder
                .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap(),
            Kind::OcspSigner => builder
                .append_extension(ExtendedKeyUsage::new().other(OCSP_SIGNING).build().unwrap())
                .unwrap(),
            Kind::Leaf => {}
        }
        builder
            .sign(issuer.map_or(&key, |i| &i.key), MessageDigest::sha256())
            .unwrap();

        Identity {
            cert: builder.build(),
            key,
        }
    }

    fn now_secs() -> i64 {
        jsonwebtoken::get_current_timestamp() as i64
    }

    fn time(offset: i64) -> OcspGeneralizedTime {
        let at = Duration::from_secs((now_secs() + offset) as u64);
        OcspGeneralizedTime::from(DateTime::from_unix_duration(at).unwrap())
    }

    /// A GOOD response for the certificate in `request`, signed by `responder`.
    fn response(
        request: &[u8],
        responder: &Identity,
        this_update: i64,
        next_update: Option<i64>,
        embed_responder_cert: bool,
    ) -> Vec<u8> {
        let request = OcspRequest::from_der(request).unwrap();
        let responder_cert = Certificate::from_der(&responder.cert.to_der().unwrap()).unwrap();

        let data = ResponseData {
            version: Version::V1,
            responder_id: ResponderId::ByName(responder_cert.tbs_certificate.subject.clone()),
            produced_at: time(this_update),
            responses: vec![SingleResponse {
                cert_id: request.tbs_request.request_list[0].req_cert.clone(),
                cert_status: CertStatus::good(),
                this_update: time(this_update),
                next_update: next_update.map(time),
                single_extensions: None,
            }],
            response_extensions: None,
        };
        let signature = Signer::new(MessageDigest::sha256(), &responder.key)
            .unwrap()
            .sign_oneshot_to_vec(&data.to_der().unwrap())
            .unwrap();
        let basic = BasicOcspResponse {
            tbs_response_data: data,
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: ECDSA_WITH_SHA_256,
                parameters: None,
            },
            signature: BitString::from_bytes(&signature).unwrap(),
            certs: embed_responder_cert.then(|| vec![responder_cert]),
        };
        x509_ocsp::OcspResponse {
            response_status: OcspResponseStatus::Successful,
            response_bytes: Some(basic.to_response_bytes().unwrap()),
        }
        .to_der()
        .unwrap()
    }

    struct Fixture {
        ca: Identity,
        cert_id: OcspCertId,
        request: Vec<u8>,
        trust: OcspTrust,
    }

    fn fixture(extra_signers: Vec<X509>) -> Fixture {
        let ca = identity("Test CA", Kind::Ca, None);
        let signer = identity("ASL Signer", Kind::Leaf, Some(&ca));
        let (cert_id, request) = build_ocsp_request(&signer.cert, &ca.cert).unwrap();
        let trust = build_ocsp_trust(&ca.cert, extra_signers).unwrap();
        Fixture {
            ca,
            cert_id,
            request,
            trust,
        }
    }

    fn verify(fixture: &Fixture, response: &[u8]) -> anyhow::Result<Duration> {
        let max_expires = Duration::from_secs((now_secs() + 24 * HOUR) as u64);
        verify_ocsp(response, &fixture.cert_id, &fixture.trust, max_expires)
    }

    fn assert_rejected(result: anyhow::Result<Duration>, reason: &str) {
        let err = format!("{:#}", result.expect_err("response must be rejected"));
        assert!(err.contains(reason), "unexpected error: {err}");
    }

    #[test]
    fn accepts_response_signed_by_issuing_ca() {
        let f = fixture(vec![]);
        let der = response(&f.request, &f.ca, 0, Some(HOUR), false);
        let expires = verify(&f, &der).unwrap();
        // nextUpdate bounds the cache lifetime
        assert!(expires.as_secs() as i64 <= now_secs() + HOUR);
    }

    #[test]
    fn rejects_response_signed_by_unknown_key() {
        let f = fixture(vec![]);

        // a responder nobody vouches for, certificate included in the response
        let stranger = identity("Stranger", Kind::Ca, None);
        let der = response(&f.request, &stranger, 0, Some(HOUR), true);
        assert_rejected(verify(&f, &der), "not trusted");

        // a foreign key that claims the name of the issuing CA
        let imposter = identity("Test CA", Kind::Ca, None);
        let der = response(&f.request, &imposter, 0, Some(HOUR), false);
        assert_rejected(verify(&f, &der), "not trusted");
        let der = response(&f.request, &imposter, 0, Some(HOUR), true);
        assert_rejected(verify(&f, &der), "not trusted");
    }

    #[test]
    fn rejects_response_outside_its_validity_period() {
        let f = fixture(vec![]);

        // expired
        let der = response(&f.request, &f.ca, -2 * HOUR, Some(-HOUR), false);
        assert_rejected(verify(&f, &der), "validity period");

        // not yet valid
        let der = response(&f.request, &f.ca, HOUR, Some(2 * HOUR), false);
        assert_rejected(verify(&f, &der), "validity period");
    }

    #[test]
    fn bounds_age_of_response_without_next_update() {
        let f = fixture(vec![]);

        let der = response(&f.request, &f.ca, -HOUR, None, false);
        verify(&f, &der).unwrap();

        let der = response(&f.request, &f.ca, -25 * HOUR, None, false);
        assert_rejected(verify(&f, &der), "validity period");
    }

    #[test]
    fn accepts_only_authorized_delegated_responder() {
        let f = fixture(vec![]);

        let delegated = identity("OCSP Responder", Kind::OcspSigner, Some(&f.ca));
        let der = response(&f.request, &delegated, 0, Some(HOUR), true);
        verify(&f, &der).unwrap();

        // issued by the CA, but not for OCSP signing
        let sibling = identity("Some Service", Kind::Leaf, Some(&f.ca));
        let der = response(&f.request, &sibling, 0, Some(HOUR), true);
        assert_rejected(verify(&f, &der), "not trusted");
    }

    #[test]
    fn accepts_configured_signer_certificate() {
        let responder = identity("External OCSP Signer", Kind::Leaf, None);

        let f = fixture(vec![responder.cert.clone()]);
        let der = response(&f.request, &responder, 0, Some(HOUR), false);
        verify(&f, &der).unwrap();

        // without the configuration the same response is rejected
        let f = fixture(vec![]);
        let der = response(&f.request, &responder, 0, Some(HOUR), true);
        assert_rejected(verify(&f, &der), "not trusted");
    }
}
