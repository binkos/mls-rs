// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

//! Runtime-selectable crypto provider.
//!
//! CryptoKit's HPKE implementation requires iOS 17.0+ (see
//! <https://developer.apple.com/documentation/cryptokit/hpke>), so on
//! iOS 16 every KEM/HPKE entry point of [`CryptoKitProvider`] resolves
//! to a missing symbol and crashes. [`HybridCryptoProvider`] keeps the
//! CryptoKit path for iOS 17+ and falls back to the pure-Rust
//! [`RustCryptoProvider`] (the same provider used by the Android build)
//! on iOS 16.
//!
//! The backend is selected once at app startup via
//! [`set_crypto_backend`]. The default is [`CryptoBackend::CryptoKit`],
//! which preserves the existing behavior when the setter is never
//! called.

use std::sync::atomic::{AtomicU8, Ordering};

use mls_rs::{CipherSuiteProvider, CryptoProvider};
use mls_rs_core::crypto::{
    CipherSuite, HpkeCiphertext, HpkeContextR, HpkeContextS, HpkePublicKey, HpkeSecretKey,
    SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_core::error::IntoAnyError;
use mls_rs_crypto_cryptokit::{CryptoKitError, CryptoKitProvider};
use mls_rs_crypto_rustcrypto::{RustCryptoError, RustCryptoProvider};
use zeroize::Zeroizing;

type CryptoKitSuite = <CryptoKitProvider as CryptoProvider>::CipherSuiteProvider;
type RustCryptoSuite = <RustCryptoProvider as CryptoProvider>::CipherSuiteProvider;
type CryptoKitContextS = <CryptoKitSuite as CipherSuiteProvider>::HpkeContextS;
type CryptoKitContextR = <CryptoKitSuite as CipherSuiteProvider>::HpkeContextR;
type RustCryptoContextS = <RustCryptoSuite as CipherSuiteProvider>::HpkeContextS;
type RustCryptoContextR = <RustCryptoSuite as CipherSuiteProvider>::HpkeContextR;

const BACKEND_CRYPTO_KIT: u8 = 0;
const BACKEND_RUST_CRYPTO: u8 = 1;

/// The crypto backend used by all clients created afterwards.
///
/// CryptoKit's HPKE requires iOS 17.0+, so on iOS 16 every MLS group
/// operation crashed with `EXC_BAD_ACCESS` on the missing HPKE symbols;
/// use [`CryptoBackend::RustCrypto`] there instead.
#[derive(Copy, Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CryptoBackend {
    /// Apple CryptoKit (hardware-backed, iOS 17.0+ / macOS 14.0+).
    CryptoKit,
    /// Pure-Rust provider (no OS version requirements; used by the
    /// Android build).
    RustCrypto,
}

static SELECTED_BACKEND: AtomicU8 = AtomicU8::new(BACKEND_CRYPTO_KIT);

/// Select the crypto backend for all clients created afterwards.
///
/// Call once at app startup, before creating any client or generating
/// any keys:
///
/// ```swift
/// if #available(iOS 17.0, *) {
///     setCryptoBackend(backend: .cryptoKit)
/// } else {
///     setCryptoBackend(backend: .rustCrypto)
/// }
/// ```
///
/// Clients created before the call keep the backend that was selected
/// at their creation time. The default is [`CryptoBackend::CryptoKit`].
#[uniffi::export]
pub fn set_crypto_backend(backend: CryptoBackend) {
    let value = match backend {
        CryptoBackend::CryptoKit => BACKEND_CRYPTO_KIT,
        CryptoBackend::RustCrypto => BACKEND_RUST_CRYPTO,
    };
    SELECTED_BACKEND.store(value, Ordering::Relaxed);
}

/// Return the currently selected crypto backend.
#[uniffi::export]
pub fn current_crypto_backend() -> CryptoBackend {
    match SELECTED_BACKEND.load(Ordering::Relaxed) {
        BACKEND_RUST_CRYPTO => CryptoBackend::RustCrypto,
        _ => CryptoBackend::CryptoKit,
    }
}

/// Error produced by [`HybridCipherSuiteProvider`], wrapping the error
/// of whichever backend is active.
#[derive(Debug, thiserror::Error)]
pub enum HybridCryptoError {
    #[error(transparent)]
    CryptoKit(CryptoKitError),
    #[error(transparent)]
    RustCrypto(RustCryptoError),
}

impl IntoAnyError for HybridCryptoError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(self.into())
    }
}

/// A [`CryptoProvider`] delegating to either [`CryptoKitProvider`] or
/// [`RustCryptoProvider`], chosen at runtime.
#[derive(Debug, Clone)]
pub enum HybridCryptoProvider {
    CryptoKit(CryptoKitProvider),
    RustCrypto(RustCryptoProvider),
}

impl HybridCryptoProvider {
    /// Build the provider matching the backend selected via
    /// [`set_crypto_backend`].
    pub fn from_selected_backend() -> Self {
        match current_crypto_backend() {
            CryptoBackend::CryptoKit => Self::cryptokit(),
            CryptoBackend::RustCrypto => Self::rustcrypto(),
        }
    }

    pub fn cryptokit() -> Self {
        Self::CryptoKit(CryptoKitProvider::default())
    }

    pub fn rustcrypto() -> Self {
        Self::RustCrypto(RustCryptoProvider::default())
    }
}

impl CryptoProvider for HybridCryptoProvider {
    type CipherSuiteProvider = HybridCipherSuiteProvider;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        match self {
            Self::CryptoKit(provider) => provider.supported_cipher_suites(),
            Self::RustCrypto(provider) => provider.supported_cipher_suites(),
        }
    }

    fn cipher_suite_provider(
        &self,
        cipher_suite: CipherSuite,
    ) -> Option<Self::CipherSuiteProvider> {
        match self {
            Self::CryptoKit(provider) => provider
                .cipher_suite_provider(cipher_suite)
                .map(HybridCipherSuiteProvider::CryptoKit),
            Self::RustCrypto(provider) => provider
                .cipher_suite_provider(cipher_suite)
                .map(HybridCipherSuiteProvider::RustCrypto),
        }
    }
}

/// A [`CipherSuiteProvider`] delegating every operation to the backend
/// selected at construction time.
#[derive(Clone)]
pub enum HybridCipherSuiteProvider {
    CryptoKit(CryptoKitSuite),
    RustCrypto(RustCryptoSuite),
}

/// Sender HPKE context of [`HybridCipherSuiteProvider`].
pub enum HybridHpkeContextS {
    CryptoKit(CryptoKitContextS),
    RustCrypto(RustCryptoContextS),
}

/// Receiver HPKE context of [`HybridCipherSuiteProvider`].
pub enum HybridHpkeContextR {
    CryptoKit(CryptoKitContextR),
    RustCrypto(RustCryptoContextR),
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl HpkeContextS for HybridHpkeContextS {
    type Error = HybridCryptoError;

    async fn seal(&mut self, aad: Option<&[u8]>, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        match self {
            Self::CryptoKit(context) => context
                .seal(aad, data)
                .await
                .map_err(|err| HybridCryptoError::CryptoKit(err.into())),
            Self::RustCrypto(context) => context
                .seal(aad, data)
                .await
                .map_err(|err| HybridCryptoError::RustCrypto(err.into())),
        }
    }

    async fn export(
        &self,
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(context) => context
                .export(exporter_context, len)
                .await
                .map_err(|err| HybridCryptoError::CryptoKit(err.into())),
            Self::RustCrypto(context) => context
                .export(exporter_context, len)
                .await
                .map_err(|err| HybridCryptoError::RustCrypto(err.into())),
        }
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl HpkeContextR for HybridHpkeContextR {
    type Error = HybridCryptoError;

    async fn open(
        &mut self,
        aad: Option<&[u8]>,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(context) => context
                .open(aad, ciphertext)
                .await
                .map_err(|err| HybridCryptoError::CryptoKit(err.into())),
            Self::RustCrypto(context) => context
                .open(aad, ciphertext)
                .await
                .map_err(|err| HybridCryptoError::RustCrypto(err.into())),
        }
    }

    async fn export(
        &self,
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(context) => context
                .export(exporter_context, len)
                .await
                .map_err(|err| HybridCryptoError::CryptoKit(err.into())),
            Self::RustCrypto(context) => context
                .export(exporter_context, len)
                .await
                .map_err(|err| HybridCryptoError::RustCrypto(err.into())),
        }
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl CipherSuiteProvider for HybridCipherSuiteProvider {
    type Error = HybridCryptoError;

    type HpkeContextS = HybridHpkeContextS;
    type HpkeContextR = HybridHpkeContextR;

    fn cipher_suite(&self) -> CipherSuite {
        match self {
            Self::CryptoKit(provider) => provider.cipher_suite(),
            Self::RustCrypto(provider) => provider.cipher_suite(),
        }
    }

    async fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => {
                provider.hash(data).await.map_err(HybridCryptoError::CryptoKit)
            }
            Self::RustCrypto(provider) => {
                provider.hash(data).await.map_err(HybridCryptoError::RustCrypto)
            }
        }
    }

    async fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => {
                provider.mac(key, data).await.map_err(HybridCryptoError::CryptoKit)
            }
            Self::RustCrypto(provider) => {
                provider.mac(key, data).await.map_err(HybridCryptoError::RustCrypto)
            }
        }
    }

    async fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .aead_seal(key, data, aad, nonce)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .aead_seal(key, data, aad, nonce)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .aead_open(key, ciphertext, aad, nonce)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .aead_open(key, ciphertext, aad, nonce)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    fn aead_key_size(&self) -> usize {
        match self {
            Self::CryptoKit(provider) => provider.aead_key_size(),
            Self::RustCrypto(provider) => provider.aead_key_size(),
        }
    }

    fn aead_nonce_size(&self) -> usize {
        match self {
            Self::CryptoKit(provider) => provider.aead_nonce_size(),
            Self::RustCrypto(provider) => provider.aead_nonce_size(),
        }
    }

    async fn kdf_extract(
        &self,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .kdf_extract(salt, ikm)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .kdf_extract(salt, ikm)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .kdf_expand(prk, info, len)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .kdf_expand(prk, info, len)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    fn kdf_extract_size(&self) -> usize {
        match self {
            Self::CryptoKit(provider) => provider.kdf_extract_size(),
            Self::RustCrypto(provider) => provider.kdf_extract_size(),
        }
    }

    async fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .hpke_seal(remote_key, info, aad, pt)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .hpke_seal(remote_key, info, aad, pt)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .hpke_open(ciphertext, local_secret, local_public, info, aad)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .hpke_open(ciphertext, local_secret, local_public, info, aad)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Self::HpkeContextS), Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .hpke_setup_s(remote_key, info)
                .await
                .map(|(kem_output, context)| {
                    (kem_output, HybridHpkeContextS::CryptoKit(context))
                })
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .hpke_setup_s(remote_key, info)
                .await
                .map(|(kem_output, context)| {
                    (kem_output, HybridHpkeContextS::RustCrypto(context))
                })
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn hpke_setup_r(
        &self,
        kem_output: &[u8],
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Self::HpkeContextR, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .hpke_setup_r(kem_output, local_secret, local_public, info)
                .await
                .map(HybridHpkeContextR::CryptoKit)
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .hpke_setup_r(kem_output, local_secret, local_public, info)
                .await
                .map(HybridHpkeContextR::RustCrypto)
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        match self {
            Self::CryptoKit(provider) => {
                provider.kem_derive(ikm).await.map_err(HybridCryptoError::CryptoKit)
            }
            Self::RustCrypto(provider) => {
                provider.kem_derive(ikm).await.map_err(HybridCryptoError::RustCrypto)
            }
        }
    }

    async fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        match self {
            Self::CryptoKit(provider) => {
                provider.kem_generate().await.map_err(HybridCryptoError::CryptoKit)
            }
            Self::RustCrypto(provider) => {
                provider.kem_generate().await.map_err(HybridCryptoError::RustCrypto)
            }
        }
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .kem_public_key_validate(key)
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .kem_public_key_validate(key)
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .random_bytes(out)
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .random_bytes(out)
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .signature_key_generate()
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .signature_key_generate()
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .signature_key_derive_public(secret_key)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .signature_key_derive_public(secret_key)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn sign(&self, secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .sign(secret_key, data)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .sign(secret_key, data)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }

    async fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Self::Error> {
        match self {
            Self::CryptoKit(provider) => provider
                .verify(public_key, signature, data)
                .await
                .map_err(HybridCryptoError::CryptoKit),
            Self::RustCrypto(provider) => provider
                .verify(public_key, signature, data)
                .await
                .map_err(HybridCryptoError::RustCrypto),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backend_selection_roundtrip() {
        // Default must be CryptoKit so that existing behavior is
        // preserved when the setter is never called.
        assert_eq!(current_crypto_backend(), CryptoBackend::CryptoKit);

        // This is the only test mutating the process-wide backend.
        // Restore CryptoKit immediately to keep the window in which
        // parallel tests observe RustCrypto as small as possible.
        set_crypto_backend(CryptoBackend::RustCrypto);
        let switched_backend = current_crypto_backend();
        let switched_provider = HybridCryptoProvider::from_selected_backend();
        set_crypto_backend(CryptoBackend::CryptoKit);

        assert_eq!(switched_backend, CryptoBackend::RustCrypto);
        assert!(matches!(
            switched_provider,
            HybridCryptoProvider::RustCrypto(_)
        ));
        assert_eq!(current_crypto_backend(), CryptoBackend::CryptoKit);
        assert!(matches!(
            HybridCryptoProvider::from_selected_backend(),
            HybridCryptoProvider::CryptoKit(_)
        ));
    }

    #[test]
    fn test_both_backends_support_curve25519_aes128() {
        for provider in [
            HybridCryptoProvider::cryptokit(),
            HybridCryptoProvider::rustcrypto(),
        ] {
            assert!(
                provider
                    .cipher_suite_provider(CipherSuite::CURVE25519_AES128)
                    .is_some(),
                "{provider:?} does not support CURVE25519_AES128"
            );
        }
    }
}
