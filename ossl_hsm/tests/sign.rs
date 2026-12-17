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

//! Signing through the provider, against an HSM proxy that may tamper with
//! its Sign responses. The provider must reject a signature that is not a
//! valid P1363 signature for the key's curve instead of copying it into
//! OpenSSL's buffer.
//!
//! Each test sets HSM_PROXY_ADDR before the provider's first gRPC call, so
//! the tests rely on nextest's one-process-per-test model.

mod common;

use anyhow::{Context, Result, ensure};
use common::store_load_pkey;
use hsm_sim::proto::hsm_proxy_service_server::{HsmProxyService, HsmProxyServiceServer};
use hsm_sim::proto::*;
use openssl::hash::MessageDigest;
use tonic::{Request, Response, Status};

type Tamper = fn(Vec<u8>) -> Vec<u8>;

/// hsm_sim, with the signature of every Sign response passed through `tamper`.
struct TamperingProxy {
    inner: hsm_sim::HsmProxyServiceImpl,
    tamper: Tamper,
}

#[tonic::async_trait]
impl HsmProxyService for TamperingProxy {
    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        let mut response = self.inner.sign(request).await?.into_inner();
        response.signature = (self.tamper)(response.signature);
        Ok(Response::new(response))
    }

    async fn get_public_key(
        &self,
        request: Request<GetPublicKeyRequest>,
    ) -> Result<Response<GetPublicKeyResponse>, Status> {
        self.inner.get_public_key(request).await
    }

    async fn health_check(
        &self,
        request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        self.inner.health_check(request).await
    }

    async fn encrypt(
        &self,
        request: Request<EncryptRequest>,
    ) -> Result<Response<EncryptResponse>, Status> {
        self.inner.encrypt(request).await
    }

    async fn decrypt(
        &self,
        request: Request<DecryptRequest>,
    ) -> Result<Response<DecryptResponse>, Status> {
        self.inner.decrypt(request).await
    }

    async fn get_certificate(
        &self,
        request: Request<GetCertificateRequest>,
    ) -> Result<Response<GetCertificateResponse>, Status> {
        self.inner.get_certificate(request).await
    }
}

/// Serve the tampering proxy on loopback and point the provider at it.
async fn setup(tamper: Tamper) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    unsafe { std::env::set_var("HSM_PROXY_ADDR", format!("http://{addr}")) };

    let keys_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../hsm_sim/keys");
    let ca = std::sync::Arc::new(hsm_sim::CertAuthority::load(&keys_dir).expect("load CA"));
    let service = TamperingProxy {
        inner: hsm_sim::HsmProxyServiceImpl {
            ca: Some(ca),
            cache: hsm_sim::CacheDir::new(tempfile::tempdir().unwrap().keep()),
        },
        tamper,
    };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(HsmProxyServiceServer::new(service))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
}

const KEY_ID: &str = "sign-test.p256";
const DATA: &[u8] = b"hello";

fn signer_key() -> Result<openssl::pkey::PKey<openssl::pkey::Private>> {
    store_load_pkey(&format!("hsm:{KEY_ID}"))
}

/// Sign `DATA` with the HSM key through the provider. An error means the provider refused.
fn sign() -> Result<Vec<u8>> {
    let pkey = signer_key()?;
    let mut signer = openssl::sign::Signer::new(MessageDigest::sha256(), &pkey)?;
    Ok(signer.sign_oneshot_to_vec(DATA)?)
}

fn verifies(sig: &[u8]) -> Result<bool> {
    let pkey = signer_key()?;
    let public = openssl::pkey::PKey::public_key_from_der(&pkey.public_key_to_der()?)?;
    let mut verifier = openssl::sign::Verifier::new(MessageDigest::sha256(), &public)?;
    Ok(verifier.verify_oneshot(sig, DATA)?)
}

#[tokio::test(flavor = "multi_thread")]
async fn honest_proxy_signature_verifies() -> Result<()> {
    setup(|sig| sig).await;
    let verified = tokio::task::spawn_blocking(|| verifies(&sign().context("sign")?)).await??;
    ensure!(verified, "signature does not verify");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_signature_is_refused() -> Result<()> {
    // Far beyond the 72 bytes OpenSSL reserves for a P-256 DER signature.
    setup(|_| vec![0x7f; 1024]).await;
    let result = tokio::task::spawn_blocking(sign).await?;
    ensure!(result.is_err(), "oversized signature was accepted");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn signature_with_component_above_order_is_refused() -> Result<()> {
    // Right length for P-256, but r = 2^256 - 1 is not below the curve order.
    setup(|mut sig| {
        sig[..32].fill(0xff);
        sig
    })
    .await;
    let result = tokio::task::spawn_blocking(sign).await?;
    ensure!(result.is_err(), "out-of-range signature was accepted");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn signature_larger_than_the_callers_buffer_is_refused() -> Result<()> {
    setup(|sig| sig).await;
    let result = tokio::task::spawn_blocking(|| -> Result<usize> {
        let pkey = signer_key()?;
        let mut signer = openssl::sign::Signer::new(MessageDigest::sha256(), &pkey)?;
        let mut buf = [0u8; 16];
        Ok(signer.sign_oneshot(&mut buf, DATA)?)
    })
    .await?;
    ensure!(result.is_err(), "signature was written to a 16 byte buffer");
    Ok(())
}
