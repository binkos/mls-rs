// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

//! UniFFI-compatible wrapper around mls-rs.
//!
//! This is an opinionated UniFFI-compatible wrapper around mls-rs:
//!
//! - Opinionated: the wrapper removes some flexiblity from mls-rs and
//!   focuses on exposing the minimum functionality necessary for
//!   messaging apps.
//!
//! - UniFFI-compatible: the wrapper exposes types annotated to be
//!   used with [UniFFI]. This makes it possible to automatically
//!   generate a Kotlin, Swift, ... code which calls into the Rust
//!   code.
//!
//! [UniFFI]: https://mozilla.github.io/uniffi-rs/

mod config;
mod hybrid_crypto;

use std::sync::Arc;

pub use config::ClientConfig;
use config::UniFFIConfig;

#[cfg(not(mls_build_async))]
use std::sync::Mutex;
#[cfg(mls_build_async)]
use tokio::sync::Mutex;

use mls_rs::error::{IntoAnyError, MlsError};
use mls_rs::group;
use mls_rs::identity::basic;
use mls_rs::mls_rules;
use mls_rs::{CipherSuiteProvider, CryptoProvider};
use mls_rs_core::identity;
use mls_rs_core::identity::{BasicCredential, IdentityProvider};
pub use hybrid_crypto::{current_crypto_backend, set_crypto_backend, CryptoBackend};
use hybrid_crypto::HybridCryptoProvider;

uniffi::setup_scaffolding!();

/// Unwrap the `Arc` if there is a single strong reference, otherwise
/// clone the inner value.
fn arc_unwrap_or_clone<T: Clone>(arc: Arc<T>) -> T {
    // TODO(mgeisler): use Arc::unwrap_or_clone from Rust 1.76.
    match Arc::try_unwrap(arc) {
        Ok(t) => t,
        Err(arc) => (*arc).clone(),
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
#[non_exhaustive]
pub enum MlsRsError {
    #[error("A mls-rs error occurred: {inner}")]
    MlsError { inner: mls_rs::error::MlsError },
    #[error("An unknown error occurred: {inner}")]
    AnyError {
        #[from]
        inner: mls_rs::error::AnyError,
    },
    #[error("A data encoding error occurred: {inner}")]
    MlsCodecError {
        #[from]
        inner: mls_rs_core::mls_rs_codec::Error,
    },
    #[error("Unexpected callback error in UniFFI: {inner}")]
    UnexpectedCallbackError {
        #[from]
        inner: uniffi::UnexpectedUniFFICallbackError,
    },
    #[error("Storage error: {inner}")]
    StorageError { inner: String },
    /// Signature verification failed: the leaf node a message points at carries a different signature
    /// key than the one that actually signed it. Permanent for that sender — the sender's own identity
    /// no longer matches its leaf, and no commit sync on the receiver can repair it.
    #[error("Invalid signature")]
    InvalidSignature,
    /// Secrets of an epoch older than the current one are gone: this client either never was a member
    /// of that epoch or no longer retains it. Unlike [`MlsRsError::MlsError`], which `mls-rs` also
    /// raises for an epoch *ahead* of the current one, this is permanent — such secrets arrive
    /// neither in welcomes nor in commits.
    #[error("Epoch {epoch} not found, current epoch is {current_epoch}")]
    EpochNotFound { epoch: u64, current_epoch: u64 },
}

impl From<mls_rs::error::MlsError> for MlsRsError {
    fn from(inner: mls_rs::error::MlsError) -> Self {
        match inner {
            mls_rs::error::MlsError::InvalidSignature => MlsRsError::InvalidSignature,
            _ => MlsRsError::MlsError { inner },
        }
    }
}

impl IntoAnyError for MlsRsError {}

/// `mls-rs` reports a missing epoch the same way whether the epoch is behind or ahead of the current
/// one, so only a comparison with the group epoch tells a permanently lost epoch from a group state
/// that is merely out of date.
fn mapped_epoch_error(error: MlsError, message_epoch: Option<u64>, current_epoch: u64) -> MlsRsError {
    match (&error, message_epoch) {
        (MlsError::EpochNotFound, Some(epoch)) if epoch < current_epoch => {
            MlsRsError::EpochNotFound {
                epoch,
                current_epoch,
            }
        }
        _ => error.into(),
    }
}

/// A [`mls_rs::crypto::SignaturePublicKey`] wrapper.
#[derive(Clone, Debug, uniffi::Record)]
pub struct SignaturePublicKey {
    pub bytes: Vec<u8>,
}

impl From<mls_rs::crypto::SignaturePublicKey> for SignaturePublicKey {
    fn from(public_key: mls_rs::crypto::SignaturePublicKey) -> Self {
        Self {
            bytes: public_key.to_vec(),
        }
    }
}

impl From<SignaturePublicKey> for mls_rs::crypto::SignaturePublicKey {
    fn from(public_key: SignaturePublicKey) -> Self {
        Self::new(public_key.bytes)
    }
}

/// A [`mls_rs::crypto::SignatureSecretKey`] wrapper.
#[derive(Clone, Debug, uniffi::Record)]
pub struct SignatureSecretKey {
    pub bytes: Vec<u8>,
}

impl From<mls_rs::crypto::SignatureSecretKey> for SignatureSecretKey {
    fn from(secret_key: mls_rs::crypto::SignatureSecretKey) -> Self {
        Self {
            bytes: secret_key.as_bytes().to_vec(),
        }
    }
}

impl From<SignatureSecretKey> for mls_rs::crypto::SignatureSecretKey {
    fn from(secret_key: SignatureSecretKey) -> Self {
        Self::new(secret_key.bytes)
    }
}

/// A ([`SignaturePublicKey`], [`SignatureSecretKey`]) pair.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SignatureKeypair {
    cipher_suite: CipherSuite,
    public_key: SignaturePublicKey,
    secret_key: SignatureSecretKey,
}

/// A [`mls_rs::ExtensionList`] wrapper.
#[derive(uniffi::Object, Debug, Clone)]
pub struct ExtensionList {
    _inner: mls_rs::ExtensionList,
}

impl From<mls_rs::ExtensionList> for ExtensionList {
    fn from(inner: mls_rs::ExtensionList) -> Self {
        Self { _inner: inner }
    }
}

/// A [`mls_rs::Extension`] wrapper.
#[derive(uniffi::Object, Debug, Clone)]
pub struct Extension {
    _inner: mls_rs::Extension,
}

impl From<mls_rs::Extension> for Extension {
    fn from(inner: mls_rs::Extension) -> Self {
        Self { _inner: inner }
    }
}

/// A [`mls_rs::Group`] and [`mls_rs::group::NewMemberInfo`] wrapper.
#[derive(uniffi::Record, Clone)]
pub struct JoinInfo {
    /// The group that was joined.
    pub group: Arc<Group>,
    /// Group info extensions found within the Welcome message used to join
    /// the group.
    pub group_info_extensions: Arc<ExtensionList>,
}

#[derive(Copy, Clone, Debug, uniffi::Enum)]
pub enum ProtocolVersion {
    /// MLS version 1.0.
    Mls10,
}

impl TryFrom<mls_rs::ProtocolVersion> for ProtocolVersion {
    type Error = MlsRsError;

    fn try_from(version: mls_rs::ProtocolVersion) -> Result<Self, Self::Error> {
        match version {
            mls_rs::ProtocolVersion::MLS_10 => Ok(ProtocolVersion::Mls10),
            _ => Err(MlsError::UnsupportedProtocolVersion(version))?,
        }
    }
}

/// A [`mls_rs::MlsMessage`] wrapper.
#[derive(Clone, Debug, uniffi::Object)]
pub struct Message {
    inner: mls_rs::MlsMessage,
}

impl From<mls_rs::MlsMessage> for Message {
    fn from(inner: mls_rs::MlsMessage) -> Self {
        Self { inner }
    }
}

impl Message {
    pub(crate) fn as_inner(&self) -> &mls_rs::MlsMessage {
        &self.inner
    }

    pub(crate) fn from_inner(inner: mls_rs::MlsMessage) -> Self {
        Self { inner }
    }
}

/// Serialize a message to MLS-encoded bytes.
#[uniffi::export]
pub fn message_to_bytes(msg: &Message) -> Result<Vec<u8>, MlsRsError> {
    Ok(msg.as_inner().to_bytes()?)
}

/// Parse MLS-encoded bytes into a message.
#[uniffi::export]
pub fn message_from_bytes(data: Vec<u8>) -> Result<Message, MlsRsError> {
    let inner = mls_rs::MlsMessage::from_bytes(&data)?;
    Ok(Message::from_inner(inner))
}

#[uniffi::export]
impl Message {
    /// Return the epoch of this message, if available.
    ///
    /// Commit and application messages carry the epoch in which they were created.
    /// Welcome and KeyPackage messages do not have an epoch and will return `None`.
    pub fn epoch(&self) -> Option<u64> {
        self.inner.epoch()
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
#[uniffi::export]
impl Message {
    /// If this is a welcome message, return key package references of all members who can
    /// join using this message.
    pub fn welcome_key_package_references(&self) -> Vec<Vec<u8>> {
        self.inner
            .welcome_key_package_references()
            .into_iter()
            .map(|reference| reference.to_vec())
            .collect()
    }

    /// If this is a key package, return its key package reference.
    pub async fn key_package_reference(
        &self,
        cipher_suite: CipherSuite,
    ) -> Result<Option<Vec<u8>>, MlsRsError> {
        let crypto_provider = HybridCryptoProvider::from_selected_backend();
        let cipher_suite_provider = crypto_provider
            .cipher_suite_provider(cipher_suite.into())
            .ok_or(MlsError::UnsupportedCipherSuite(cipher_suite.into()))?;

        let reference = self
            .inner
            .key_package_reference(&cipher_suite_provider)
            .await?;
        Ok(reference.map(|reference| reference.to_vec()))
    }
}

#[derive(Clone, Debug, uniffi::Object)]
pub struct Proposal {
    // FIXME: This isn't very useful because we get no details about the
    // action this proposal performs
    _inner: mls_rs::group::proposal::Proposal,
}

impl From<mls_rs::group::proposal::Proposal> for Proposal {
    fn from(inner: mls_rs::group::proposal::Proposal) -> Self {
        Self { _inner: inner }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum CommitEffect {
    NewEpoch {
        applied_proposals: Vec<Arc<Proposal>>,
        unused_proposals: Vec<Arc<Proposal>>,
    },
    ReInit,
    Removed,
}

impl From<mls_rs::group::CommitEffect> for CommitEffect {
    fn from(value: mls_rs::group::CommitEffect) -> Self {
        match value {
            group::CommitEffect::NewEpoch(new_epoch) => CommitEffect::NewEpoch {
                applied_proposals: new_epoch
                    .applied_proposals
                    .into_iter()
                    .map(|p| Arc::new(p.proposal.into()))
                    .collect(),
                unused_proposals: new_epoch
                    .unused_proposals
                    .into_iter()
                    .map(|p| Arc::new(p.proposal.into()))
                    .collect(),
            },
            group::CommitEffect::Removed {
                new_epoch: _,
                remover: _,
            } => CommitEffect::Removed,
            group::CommitEffect::ReInit(_) => CommitEffect::ReInit,
        }
    }
}

/// A [`mls_rs::group::ReceivedMessage`] wrapper.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum ReceivedMessage {
    /// A decrypted application message.
    ///
    /// The encoding of the data in the message is
    /// application-specific and is not determined by MLS.
    ApplicationMessage {
        sender: Arc<SigningIdentity>,
        data: Vec<u8>,
    },

    /// A new commit was processed creating a new group state.
    Commit {
        committer: Arc<SigningIdentity>,
        effect: CommitEffect,
    },

    // TODO(mgeisler): rename to `Proposal` when
    // https://github.com/awslabs/mls-rs/issues/98 is fixed.
    /// A proposal was received.
    ReceivedProposal {
        sender: Arc<SigningIdentity>,
        proposal: Arc<Proposal>,
    },
    /// Validated GroupInfo object.
    GroupInfo,
    /// Validated welcome message.
    Welcome,
    /// Validated key package.
    KeyPackage,
}

/// Supported cipher suites.
///
/// This is a subset of the cipher suites found in
/// [`mls_rs::CipherSuite`].
#[derive(Copy, Clone, Debug, uniffi::Enum)]
pub enum CipherSuite {
    // TODO(mgeisler): add more cipher suites.
    Curve25519Aes128,
}

impl From<CipherSuite> for mls_rs::CipherSuite {
    fn from(cipher_suite: CipherSuite) -> mls_rs::CipherSuite {
        match cipher_suite {
            CipherSuite::Curve25519Aes128 => mls_rs::CipherSuite::CURVE25519_AES128,
        }
    }
}

impl TryFrom<mls_rs::CipherSuite> for CipherSuite {
    type Error = MlsRsError;

    fn try_from(cipher_suite: mls_rs::CipherSuite) -> Result<Self, Self::Error> {
        match cipher_suite {
            mls_rs::CipherSuite::CURVE25519_AES128 => Ok(CipherSuite::Curve25519Aes128),
            _ => Err(MlsError::UnsupportedCipherSuite(cipher_suite))?,
        }
    }
}

/// Generate a MLS signature keypair.
///
/// This will use the default CryptoKit provider.
///
/// See [`mls_rs::CipherSuiteProvider::signature_key_generate`]
/// for details.
#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
#[uniffi::export]
pub async fn generate_signature_keypair(
    cipher_suite: CipherSuite,
) -> Result<SignatureKeypair, MlsRsError> {
    generate_signature_keypair_with_provider(
        HybridCryptoProvider::from_selected_backend(),
        cipher_suite,
    )
    .await
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
async fn generate_signature_keypair_with_provider(
    crypto_provider: HybridCryptoProvider,
    cipher_suite: CipherSuite,
) -> Result<SignatureKeypair, MlsRsError> {
    let cipher_suite_provider = crypto_provider
        .cipher_suite_provider(cipher_suite.into())
        .ok_or(MlsError::UnsupportedCipherSuite(cipher_suite.into()))?;

    let (secret_key, public_key) = cipher_suite_provider
        .signature_key_generate()
        .await
        .map_err(|err| MlsError::CryptoProviderError(err.into_any_error()))?;

    Ok(SignatureKeypair {
        cipher_suite,
        public_key: public_key.into(),
        secret_key: secret_key.into(),
    })
}

/// An MLS client used to create key packages and manage groups.
///
/// See [`mls_rs::Client`] for details.
#[derive(Clone, Debug, uniffi::Object)]
pub struct Client {
    inner: mls_rs::client::Client<UniFFIConfig>,
}

impl Client {
    fn build_client(
        id: Vec<u8>,
        signature_keypair: SignatureKeypair,
        use_ratchet_tree_extension: bool,
        group_state_storage: config::ClientGroupStorage,
        key_package_storage: config::ClientKeyPackageStorage,
    ) -> Self {
        Self::build_client_with_provider(
            HybridCryptoProvider::from_selected_backend(),
            id,
            signature_keypair,
            use_ratchet_tree_extension,
            group_state_storage,
            key_package_storage,
        )
    }

    fn build_client_with_provider(
        crypto_provider: HybridCryptoProvider,
        id: Vec<u8>,
        signature_keypair: SignatureKeypair,
        use_ratchet_tree_extension: bool,
        group_state_storage: config::ClientGroupStorage,
        key_package_storage: config::ClientKeyPackageStorage,
    ) -> Self {
        let cipher_suite = signature_keypair.cipher_suite;
        let public_key = signature_keypair.public_key;
        let secret_key = signature_keypair.secret_key;
        let basic_credential = BasicCredential::new(id);
        let signing_identity =
            identity::SigningIdentity::new(basic_credential.into_credential(), public_key.into());
        let commit_options = mls_rules::CommitOptions::default()
            .with_ratchet_tree_extension(use_ratchet_tree_extension)
            .with_single_welcome_message(false);
        let mls_rules = mls_rules::DefaultMlsRules::new().with_commit_options(commit_options);
        let client = mls_rs::Client::builder()
            .crypto_provider(crypto_provider)
            .identity_provider(basic::BasicIdentityProvider::new())
            .signing_identity(signing_identity, secret_key.into(), cipher_suite.into())
            .key_package_repo(key_package_storage)
            .group_state_storage(group_state_storage)
            .mls_rules(mls_rules)
            .build();

        Client { inner: client }
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
#[uniffi::export]
impl Client {
    /// Create a new client with callback-based storage.
    ///
    /// See [`mls_rs::Client::builder`] for details.
    #[uniffi::constructor]
    pub fn new(
        id: Vec<u8>,
        signature_keypair: SignatureKeypair,
        client_config: ClientConfig,
    ) -> Self {
        Self::build_client(
            id,
            signature_keypair,
            client_config.use_ratchet_tree_extension,
            client_config.group_state_storage.into(),
            client_config.key_package_storage.into(),
        )
    }

    /// Create a new client with SQLite-based storage.
    ///
    /// Both group state and key package secrets are persisted in a
    /// SQLite database at the given path, so they survive app restarts.
    #[uniffi::constructor]
    pub fn new_with_database(
        id: Vec<u8>,
        signature_keypair: SignatureKeypair,
        database_path: String,
        use_ratchet_tree_extension: bool,
    ) -> Result<Self, MlsRsError> {
        use config::group_state::GroupStateStorageAdapter;
        use config::key_package::KeyPackageStorageAdapter;
        use mls_rs_provider_sqlite::{
            connection_strategy::FileConnectionStrategy, SqLiteDataStorageEngine,
        };
        use std::path::Path;

        let strategy = FileConnectionStrategy::new(Path::new(&database_path));
        let engine = SqLiteDataStorageEngine::new(strategy)
            .map_err(|e| MlsRsError::StorageError { inner: e.to_string() })?;

        let group_state_storage: Arc<dyn config::group_state::GroupStateStorage> = Arc::new(
            GroupStateStorageAdapter::new(
                engine
                    .group_state_storage()
                    .map_err(|e| MlsRsError::StorageError { inner: e.to_string() })?,
            ),
        );
        let key_package_storage: Arc<dyn config::key_package::KeyPackageStorage> = Arc::new(
            KeyPackageStorageAdapter::new(
                engine
                    .key_package_storage()
                    .map_err(|e| MlsRsError::StorageError { inner: e.to_string() })?,
            ),
        );

        Ok(Self::build_client(
            id,
            signature_keypair,
            use_ratchet_tree_extension,
            group_state_storage.into(),
            key_package_storage.into(),
        ))
    }


    /// Generate a new key package for this client.
    ///
    /// The key package is represented in is MLS message form. It is
    /// needed when joining a group and can be published to a server
    /// so other clients can look it up.
    ///
    /// See [`mls_rs::Client::generate_key_package_message`] for
    /// details.
    pub async fn generate_key_package_message(&self) -> Result<Message, MlsRsError> {
        let message = self
            .inner
            .generate_key_package_message(Default::default(), Default::default(), None)
            .await?;
        Ok(message.into())
    }

    pub fn signing_identity(&self) -> Result<Arc<SigningIdentity>, MlsRsError> {
        let (signing_identity, _) = self.inner.signing_identity()?;
        Ok(Arc::new(signing_identity.clone().into()))
    }

    /// Create and immediately join a new group.
    ///
    /// If a group ID is not given, the underlying library will create
    /// a unique ID for you.
    ///
    /// See [`mls_rs::Client::create_group`] and
    /// [`mls_rs::Client::create_group_with_id`] for details.
    pub async fn create_group(&self, group_id: Option<Vec<u8>>) -> Result<Group, MlsRsError> {
        let extensions = mls_rs::ExtensionList::new();
        let inner = match group_id {
            Some(group_id) => {
                self.inner
                    .create_group_with_id(group_id, extensions, Default::default(), None)
                    .await?
            }
            None => {
                self.inner
                    .create_group(extensions, Default::default(), None)
                    .await?
            }
        };
        Ok(Group {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// Join an existing group.
    ///
    /// You must supply `ratchet_tree` if the client that created
    /// `welcome_message` did not set `use_ratchet_tree_extension`.
    ///
    /// See [`mls_rs::Client::join_group`] for details.
    pub async fn join_group(
        &self,
        ratchet_tree: Option<RatchetTree>,
        welcome_message: &Message,
    ) -> Result<JoinInfo, MlsRsError> {
        let ratchet_tree = ratchet_tree.map(TryInto::try_into).transpose()?;
        let (group, new_member_info) = self
            .inner
            .join_group(ratchet_tree, &welcome_message.inner, None)
            .await?;

        let group = Arc::new(Group {
            inner: Arc::new(Mutex::new(group)),
        });
        let group_info_extensions = Arc::new(new_member_info.group_info_extensions.into());
        Ok(JoinInfo {
            group,
            group_info_extensions,
        })
    }

    /// Load an existing group.
    ///
    /// See [`mls_rs::Client::load_group`] for details.
    pub async fn load_group(&self, group_id: Vec<u8>) -> Result<Group, MlsRsError> {
        self.inner
            .load_group(&group_id)
            .await
            .map(|g| Group {
                inner: Arc::new(Mutex::new(g)),
            })
            .map_err(Into::into)
    }
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct RatchetTree {
    pub bytes: Vec<u8>,
}

impl TryFrom<mls_rs::group::ExportedTree<'_>> for RatchetTree {
    type Error = MlsRsError;

    fn try_from(exported_tree: mls_rs::group::ExportedTree<'_>) -> Result<Self, MlsRsError> {
        let bytes = exported_tree.to_bytes()?;
        Ok(Self { bytes })
    }
}

impl TryFrom<RatchetTree> for group::ExportedTree<'static> {
    type Error = MlsRsError;

    fn try_from(ratchet_tree: RatchetTree) -> Result<Self, MlsRsError> {
        group::ExportedTree::from_bytes(&ratchet_tree.bytes).map_err(Into::into)
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct CommitOutput {
    /// Commit message to send to other group members.
    pub commit_message: Arc<Message>,

    /// Welcome message to send to new group members. This will be
    /// `None` if the commit did not add new members.
    pub welcome_message: Option<Arc<Message>>,

    /// Welcome messages to send to new group members. This will be
    /// empty if the commit did not add new members.
    pub welcome_messages: Vec<Arc<Message>>,

    /// Ratchet tree that can be sent out of band if the ratchet tree
    /// extension is not used.
    pub ratchet_tree: Option<RatchetTree>,

    /// A group info that can be provided to new members in order to
    /// enable external commit functionality.
    pub group_info: Option<Arc<Message>>,
    // TODO(mgeisler): decide if we should expose unused_proposals()
    // as well.
}

impl TryFrom<mls_rs::group::CommitOutput> for CommitOutput {
    type Error = MlsRsError;

    fn try_from(commit_output: mls_rs::group::CommitOutput) -> Result<Self, MlsRsError> {
        let commit_message = Arc::new(commit_output.commit_message.into());
        let welcome_messages: Vec<Arc<Message>> = commit_output
            .welcome_messages
            .into_iter()
            .map(|welcome_message| Arc::new(welcome_message.into()))
            .collect();
        let welcome_message = welcome_messages.first().cloned();
        let ratchet_tree = commit_output
            .ratchet_tree
            .map(TryInto::try_into)
            .transpose()?;
        let group_info = commit_output
            .external_commit_group_info
            .map(|group_info| Arc::new(group_info.into()));

        Ok(Self {
            commit_message,
            welcome_message,
            welcome_messages,
            ratchet_tree,
            group_info,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Object)]
#[uniffi::export(Eq)]
pub struct SigningIdentity {
    inner: identity::SigningIdentity,
}

impl From<identity::SigningIdentity> for SigningIdentity {
    fn from(inner: identity::SigningIdentity) -> Self {
        Self { inner }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupMemberInfo {
    pub index: u32,
    pub signing_identity: Arc<SigningIdentity>,
    pub identifier: Vec<u8>,
    pub signature_public_key: SignaturePublicKey,
}

/// An MLS end-to-end encrypted group.
///
/// The group is used to send and process incoming messages and to
/// add/remove users.
///
/// See [`mls_rs::Group`] for details.
#[derive(Clone, uniffi::Object)]
pub struct Group {
    inner: Arc<Mutex<mls_rs::Group<UniFFIConfig>>>,
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl Group {
    #[cfg(not(mls_build_async))]
    fn inner(&self) -> std::sync::MutexGuard<'_, mls_rs::Group<UniFFIConfig>> {
        self.inner.lock().unwrap()
    }

    #[cfg(mls_build_async)]
    async fn inner(&self) -> tokio::sync::MutexGuard<'_, mls_rs::Group<UniFFIConfig>> {
        self.inner.lock().await
    }
}

enum PendingCommitAction {
    Add(mls_rs::MlsMessage),
    Remove(identity::SigningIdentity),
}

#[derive(uniffi::Object)]
pub struct CommitBuilder {
    group: Group,
    actions: std::sync::Mutex<Vec<PendingCommitAction>>,
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
#[uniffi::export]
impl CommitBuilder {
    pub fn add_member(&self, key_package: Arc<Message>) -> Result<(), MlsRsError> {
        let message = arc_unwrap_or_clone(key_package).inner;
        self.actions
            .lock()
            .unwrap()
            .push(PendingCommitAction::Add(message));
        Ok(())
    }

    pub fn remove_member(&self, signing_identity: Arc<SigningIdentity>) -> Result<(), MlsRsError> {
        let identity = arc_unwrap_or_clone(signing_identity).inner;
        self.actions
            .lock()
            .unwrap()
            .push(PendingCommitAction::Remove(identity));
        Ok(())
    }

    pub fn add_members(&self, key_packages: Vec<Arc<Message>>) -> Result<(), MlsRsError> {
        let mut actions = self.actions.lock().unwrap();
        for key_package in key_packages {
            let message = arc_unwrap_or_clone(key_package).inner;
            actions.push(PendingCommitAction::Add(message));
        }
        Ok(())
    }

    pub fn remove_members(&self, signing_identities: Vec<Arc<SigningIdentity>>) -> Result<(), MlsRsError> {
        let mut actions = self.actions.lock().unwrap();
        for signing_identity in signing_identities {
            let identity = arc_unwrap_or_clone(signing_identity).inner;
            actions.push(PendingCommitAction::Remove(identity));
        }
        Ok(())
    }

    pub async fn build(&self) -> Result<CommitOutput, MlsRsError> {
        let actions: Vec<PendingCommitAction> = {
            let mut guard = self.actions.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        let mut group = self.group.inner().await;

        let mut remove_indices = Vec::new();
        let mut add_key_packages = Vec::new();

        for action in actions {
            match action {
                PendingCommitAction::Add(key_package) => {
                    add_key_packages.push(key_package);
                }
                PendingCommitAction::Remove(signing_identity) => {
                    let identifier =
                        signing_identity_to_identifier(&signing_identity).await?;
                    let member = group.member_with_identity(&identifier).await?;
                    remove_indices.push(member.index);
                }
            }
        }

        let mut commit_builder = group.commit_builder();

        for key_package in add_key_packages {
            commit_builder = commit_builder.add_member(key_package)?;
        }

        for index in remove_indices {
            commit_builder = commit_builder.remove_member(index)?;
        }

        let commit_output = commit_builder.build().await?;
        commit_output.try_into()
    }
}

/// Find the identity for the member with a given index.
fn index_to_identity(
    group: &mls_rs::Group<UniFFIConfig>,
    index: u32,
) -> Result<identity::SigningIdentity, MlsRsError> {
    let member = group
        .member_at_index(index)
        .ok_or(MlsError::InvalidNodeIndex(index))?;
    Ok(member.signing_identity)
}

/// Extract the basic credential identifier from a  from a key package.
#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
async fn signing_identity_to_identifier(
    signing_identity: &identity::SigningIdentity,
) -> Result<Vec<u8>, MlsRsError> {
    let identifier = basic::BasicIdentityProvider::new()
        .identity(signing_identity, &mls_rs::ExtensionList::new())
        .await
        .map_err(|err| err.into_any_error())?;
    Ok(identifier)
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
async fn member_to_info(member: mls_rs::group::Member) -> Result<GroupMemberInfo, MlsRsError> {
    let identifier = signing_identity_to_identifier(&member.signing_identity).await?;

    Ok(GroupMemberInfo {
        index: member.index,
        signature_public_key: member.signing_identity.signature_key.clone().into(),
        signing_identity: Arc::new(member.signing_identity.into()),
        identifier,
    })
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
#[uniffi::export]
impl Group {
    /// Returns the group ID.
    pub async fn group_id(&self) -> Vec<u8> {
        let group = self.inner().await;
        group.group_id().to_vec()
    }

    /// Returns the current epoch of the group.
    pub async fn current_epoch(&self) -> u64 {
        let group = self.inner().await;
        group.current_epoch()
    }

    /// Returns the current group members with inspectable identity metadata.
    pub async fn members(&self) -> Result<Vec<GroupMemberInfo>, MlsRsError> {
        let members = {
            let group = self.inner().await;
            group.roster().members()
        };

        let mut member_infos = Vec::with_capacity(members.len());
        for member in members {
            member_infos.push(member_to_info(member).await?);
        }

        Ok(member_infos)
    }

    /// Write the current state of the group to storage defined by
    /// [`ClientConfig::group_state_storage`]
    pub async fn write_to_storage(&self) -> Result<(), MlsRsError> {
        let mut group = self.inner().await;
        group.write_to_storage().await.map_err(Into::into)
    }

    /// Export the current epoch's ratchet tree in serialized format.
    ///
    /// This function is used to provide the current group tree to new
    /// members when `use_ratchet_tree_extension` is set to false in
    /// `ClientConfig`.
    pub async fn export_tree(&self) -> Result<RatchetTree, MlsRsError> {
        let group = self.inner().await;
        group.export_tree().try_into()
    }

    /// Perform a commit of received proposals (or an empty commit).
    ///
    /// TODO: ensure `path_required` is always set in
    /// [`MlsRules::commit_options`](`mls_rs::MlsRules::commit_options`).
    ///
    /// Returns the resulting commit message. See
    /// [`mls_rs::Group::commit`] for details.
    pub async fn commit(&self) -> Result<CommitOutput, MlsRsError> {
        let mut group = self.inner().await;
        let commit_output = group.commit(Vec::new()).await?;
        commit_output.try_into()
    }

    /// Clear the currently pending commit.
    ///
    /// This is useful when a commit was created but should be discarded
    /// without applying it.
    pub async fn clear_pending_commit(&self) {
        let mut group = self.inner().await;
        group.clear_pending_commit();
    }

    /// Create a [`CommitBuilder`] for this group.
    ///
    /// The builder can be used to queue multiple operations (add and
    /// remove members) and commit them in a single commit.
    pub fn commit_builder(&self) -> Arc<CommitBuilder> {
        Arc::new(CommitBuilder {
            group: self.clone(),
            actions: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Commit the addition of one or more members.
    ///
    /// The members are representated by key packages. The result is
    /// the welcome messages to send to the new members.
    ///
    /// See [`mls_rs::group::CommitBuilder::add_member`] for details.
    pub async fn add_members(
        &self,
        key_packages: Vec<Arc<Message>>,
    ) -> Result<CommitOutput, MlsRsError> {
        let mut group = self.inner().await;
        let mut commit_builder = group.commit_builder();
        for key_package in key_packages {
            commit_builder = commit_builder.add_member(arc_unwrap_or_clone(key_package).inner)?;
        }
        let commit_output = commit_builder.build().await?;
        commit_output.try_into()
    }

    /// Propose to add one or more members to this group.
    ///
    /// The members are representated by key packages. The result is
    /// the proposal messages to send to the group.
    ///
    /// See [`mls_rs::Group::propose_add`] for details.
    pub async fn propose_add_members(
        &self,
        key_packages: Vec<Arc<Message>>,
    ) -> Result<Vec<Arc<Message>>, MlsRsError> {
        let mut group = self.inner().await;

        let mut messages = Vec::with_capacity(key_packages.len());
        for key_package in key_packages {
            let key_package = arc_unwrap_or_clone(key_package);
            let message = group.propose_add(key_package.inner, Vec::new()).await?;
            messages.push(Arc::new(message.into()));
        }

        Ok(messages)
    }

    /// Propose and commit the removal of one or more members.
    ///
    /// The members are representated by their signing identities.
    ///
    /// See [`mls_rs::group::CommitBuilder::remove_member`] for details.
    pub async fn remove_members(
        &self,
        signing_identities: &[Arc<SigningIdentity>],
    ) -> Result<CommitOutput, MlsRsError> {
        let mut group = self.inner().await;

        // Find member indices
        let mut member_indixes = Vec::with_capacity(signing_identities.len());
        for signing_identity in signing_identities {
            let identifier = signing_identity_to_identifier(&signing_identity.inner).await?;
            let member = group.member_with_identity(&identifier).await?;
            member_indixes.push(member.index);
        }

        let mut commit_builder = group.commit_builder();
        for index in member_indixes {
            commit_builder = commit_builder.remove_member(index)?;
        }
        let commit_output = commit_builder.build().await?;
        commit_output.try_into()
    }

    /// Propose to remove one or more members from this group.
    ///
    /// The members are representated by their signing identities. The
    /// result is the proposal messages to send to the group.
    ///
    /// See [`mls_rs::group::Group::propose_remove`] for details.
    pub async fn propose_remove_members(
        &self,
        signing_identities: &[Arc<SigningIdentity>],
    ) -> Result<Vec<Arc<Message>>, MlsRsError> {
        let mut group = self.inner().await;

        let mut messages = Vec::with_capacity(signing_identities.len());
        for signing_identity in signing_identities {
            let identifier = signing_identity_to_identifier(&signing_identity.inner).await?;
            let member = group.member_with_identity(&identifier).await?;
            let message = group.propose_remove(member.index, Vec::new()).await?;
            messages.push(Arc::new(message.into()));
        }

        Ok(messages)
    }

    /// Encrypt an application message using the current group state.
    ///
    /// An application message is an application-specific payload,
    /// e.g., an UTF-8 encoded text message in a chat app. The
    /// encoding is not determined by MLS and applications will have
    /// to implement their own mechanism for how to agree on the
    /// content encoding.
    ///
    /// The other group members will find the message in
    /// [`ReceivedMessage::ApplicationMessage`] after calling
    /// [`Group::process_incoming_message`].
    pub async fn encrypt_application_message(&self, message: &[u8]) -> Result<Message, MlsRsError> {
        let mut group = self.inner().await;
        let mls_message = group
            .encrypt_application_message(message, Vec::new())
            .await?;
        Ok(mls_message.into())
    }

    /// Process an inbound message for this group.
    pub async fn process_incoming_message(
        &self,
        message: Arc<Message>,
    ) -> Result<ReceivedMessage, MlsRsError> {
        let message = arc_unwrap_or_clone(message);
        let message_epoch = message.inner.epoch();
        let mut group = self.inner().await;
        let received = group.process_incoming_message(message.inner).await;

        let received = match received {
            Ok(received) => received,
            Err(error) => {
                return Err(mapped_epoch_error(
                    error,
                    message_epoch,
                    group.current_epoch(),
                ))
            }
        };

        match received {
            group::ReceivedMessage::ApplicationMessage(application_message) => {
                let sender =
                    Arc::new(index_to_identity(&group, application_message.sender_index)?.into());
                let data = application_message.data().to_vec();
                Ok(ReceivedMessage::ApplicationMessage { sender, data })
            }
            group::ReceivedMessage::Commit(commit_message) => {
                let committer =
                    Arc::new(index_to_identity(&group, commit_message.committer)?.into());

                Ok(ReceivedMessage::Commit {
                    committer,
                    effect: commit_message.effect.into(),
                })
            }
            group::ReceivedMessage::Proposal(proposal_message) => {
                let sender = match proposal_message.sender {
                    mls_rs::group::ProposalSender::Member(index) => {
                        Arc::new(index_to_identity(&group, index)?.into())
                    }
                    _ => todo!("External and NewMember proposal senders are not supported"),
                };
                let proposal = Arc::new(proposal_message.proposal.into());
                Ok(ReceivedMessage::ReceivedProposal { sender, proposal })
            }
            // TODO: group::ReceivedMessage::GroupInfo does not have any
            // public methods (unless the "ffi" Cargo feature is set).
            // So perhaps we don't need it?
            group::ReceivedMessage::GroupInfo(_) => Ok(ReceivedMessage::GroupInfo),
            group::ReceivedMessage::Welcome => Ok(ReceivedMessage::Welcome),
            group::ReceivedMessage::KeyPackage(_) => Ok(ReceivedMessage::KeyPackage),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(mls_build_async))]
    use super::*;
    #[cfg(not(mls_build_async))]
    use crate::config::group_state::{EpochRecord, GroupStateStorage};
    #[cfg(not(mls_build_async))]
    use std::collections::HashMap;

    #[test]
    #[cfg(not(mls_build_async))]
    fn test_simple_scenario() -> Result<(), MlsRsError> {
        #[derive(Debug, Default)]
        struct GroupStateData {
            state: Vec<u8>,
            epoch_data: Vec<EpochRecord>,
        }

        #[derive(Debug)]
        struct CustomGroupStateStorage {
            groups: Mutex<HashMap<Vec<u8>, GroupStateData>>,
        }

        impl CustomGroupStateStorage {
            fn new() -> Self {
                Self {
                    groups: Mutex::new(HashMap::new()),
                }
            }

            fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, GroupStateData>> {
                self.groups.lock().unwrap()
            }
        }

        impl GroupStateStorage for CustomGroupStateStorage {
            fn state(&self, group_id: Vec<u8>) -> Result<Option<Vec<u8>>, MlsRsError> {
                let groups = self.lock();
                Ok(groups.get(&group_id).map(|group| group.state.clone()))
            }

            fn epoch(&self, group_id: Vec<u8>, epoch_id: u64) -> Result<Option<Vec<u8>>, MlsRsError> {
                let groups = self.lock();
                match groups.get(&group_id) {
                    Some(group) => {
                        let epoch_record =
                            group.epoch_data.iter().find(|record| record.id == epoch_id);
                        let data = epoch_record.map(|record| record.data.clone());
                        Ok(data)
                    }
                    None => Ok(None),
                }
            }

            fn write(
                &self,
                group_id: Vec<u8>,
                group_state: Vec<u8>,
                epoch_inserts: Vec<EpochRecord>,
                epoch_updates: Vec<EpochRecord>,
            ) -> Result<(), MlsRsError> {
                let mut groups = self.lock();

                let group = groups.entry(group_id).or_default();
                group.state = group_state;
                for insert in epoch_inserts {
                    group.epoch_data.push(insert);
                }

                for update in epoch_updates {
                    for epoch in group.epoch_data.iter_mut() {
                        if epoch.id == update.id {
                            epoch.data = update.data;
                            break;
                        }
                    }
                }

                Ok(())
            }

            fn max_epoch_id(&self, group_id: Vec<u8>) -> Result<Option<u64>, MlsRsError> {
                let groups = self.lock();
                Ok(groups
                    .get(&group_id)
                    .and_then(|GroupStateData { epoch_data, .. }| epoch_data.last())
                    .map(|last| last.id))
            }
        }

        let alice_config = ClientConfig {
            group_state_storage: Arc::new(CustomGroupStateStorage::new()),
            ..Default::default()
        };
        let alice_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let alice = Client::new(b"alice".to_vec(), alice_keypair, alice_config);

        let bob_config = ClientConfig {
            group_state_storage: Arc::new(CustomGroupStateStorage::new()),
            ..Default::default()
        };
        let bob_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let bob = Client::new(b"bob".to_vec(), bob_keypair, bob_config);

        let alice_group = alice.create_group(None)?;
        let bob_key_package = bob.generate_key_package_message()?;
        let commit = alice_group.add_members(vec![Arc::new(bob_key_package)])?;
        alice_group.process_incoming_message(commit.commit_message)?;

        let bob_group = bob
            .join_group(None, &commit.welcome_message.unwrap())?
            .group;
        let message = alice_group.encrypt_application_message(b"hello, bob")?;
        let received_message = bob_group.process_incoming_message(Arc::new(message))?;

        alice_group.write_to_storage()?;

        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"hello, bob");

        Ok(())
    }

    /// Build a client backed by an explicit crypto provider, bypassing
    /// the process-wide backend selection so tests stay deterministic
    /// when run in parallel.
    #[cfg(not(mls_build_async))]
    fn make_client_with_provider(
        provider: HybridCryptoProvider,
        id: &[u8],
    ) -> Result<Client, MlsRsError> {
        let keypair = generate_signature_keypair_with_provider(
            provider.clone(),
            CipherSuite::Curve25519Aes128,
        )?;
        let config = config::client_config_default();
        Ok(Client::build_client_with_provider(
            provider,
            id.to_vec(),
            keypair,
            config.use_ratchet_tree_extension,
            config.group_state_storage.into(),
            config.key_package_storage.into(),
        ))
    }

    /// One member on CryptoKit (iOS 17+ path) and one on RustCrypto
    /// (iOS 16 path) must fully interoperate in the same group.
    #[cfg(not(mls_build_async))]
    fn cross_backend_scenario(
        creator_provider: HybridCryptoProvider,
        joiner_provider: HybridCryptoProvider,
    ) -> Result<(), MlsRsError> {
        let creator = make_client_with_provider(creator_provider, b"creator")?;
        let joiner = make_client_with_provider(joiner_provider, b"joiner")?;

        let creator_group = creator.create_group(None)?;
        let joiner_key_package = joiner.generate_key_package_message()?;
        let commit = creator_group.add_members(vec![Arc::new(joiner_key_package)])?;
        creator_group.process_incoming_message(commit.commit_message)?;

        let joiner_group = joiner
            .join_group(None, &commit.welcome_message.unwrap())?
            .group;

        let message = creator_group.encrypt_application_message(b"hello, joiner")?;
        let received_message = joiner_group.process_incoming_message(Arc::new(message))?;
        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"hello, joiner");

        let message = joiner_group.encrypt_application_message(b"hello, creator")?;
        let received_message = creator_group.process_incoming_message(Arc::new(message))?;
        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"hello, creator");

        // An empty commit always performs a path update: the joiner
        // derives fresh path secrets (kem_derive + HPKE encap) on its
        // backend and the creator decaps them on the other backend.
        let commit = joiner_group.commit()?;
        joiner_group.process_incoming_message(commit.commit_message.clone())?;
        creator_group.process_incoming_message(commit.commit_message)?;

        // Messages in the new epoch prove the post-path-update key
        // schedules match across backends.
        let message = creator_group.encrypt_application_message(b"new epoch, joiner")?;
        let received_message = joiner_group.process_incoming_message(Arc::new(message))?;
        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"new epoch, joiner");

        let message = joiner_group.encrypt_application_message(b"new epoch, creator")?;
        let received_message = creator_group.process_incoming_message(Arc::new(message))?;
        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"new epoch, creator");

        Ok(())
    }

    /// Simulates an iOS 16 -> iOS 17 upgrade: group state written by
    /// the RustCrypto backend is later loaded and used by CryptoKit on
    /// the same device (same identity, same storage).
    #[test]
    #[cfg(not(mls_build_async))]
    fn test_backend_switch_over_persisted_state() -> Result<(), MlsRsError> {
        let creator_config = config::client_config_default();
        let joiner_config = config::client_config_default();

        let creator_keypair = generate_signature_keypair_with_provider(
            HybridCryptoProvider::rustcrypto(),
            CipherSuite::Curve25519Aes128,
        )?;
        let joiner_keypair = generate_signature_keypair_with_provider(
            HybridCryptoProvider::rustcrypto(),
            CipherSuite::Curve25519Aes128,
        )?;

        let make_client = |provider: HybridCryptoProvider,
                           id: &[u8],
                           keypair: SignatureKeypair,
                           config: &ClientConfig| {
            Client::build_client_with_provider(
                provider,
                id.to_vec(),
                keypair,
                config.use_ratchet_tree_extension,
                config.group_state_storage.clone().into(),
                config.key_package_storage.clone().into(),
            )
        };

        // Both devices start on iOS 16 (RustCrypto).
        let creator = make_client(
            HybridCryptoProvider::rustcrypto(),
            b"creator",
            creator_keypair.clone(),
            &creator_config,
        );
        let joiner = make_client(
            HybridCryptoProvider::rustcrypto(),
            b"joiner",
            joiner_keypair.clone(),
            &joiner_config,
        );

        let creator_group = creator.create_group(None)?;
        let joiner_key_package = joiner.generate_key_package_message()?;
        let commit = creator_group.add_members(vec![Arc::new(joiner_key_package)])?;
        creator_group.process_incoming_message(commit.commit_message)?;
        let joiner_group = joiner
            .join_group(None, &commit.welcome_message.unwrap())?
            .group;

        creator_group.write_to_storage()?;
        joiner_group.write_to_storage()?;
        let group_id = creator_group.group_id();
        drop(joiner_group);
        drop(joiner);

        // The joiner upgrades to iOS 17 (CryptoKit) keeping its
        // identity and storage.
        let joiner = make_client(
            HybridCryptoProvider::cryptokit(),
            b"joiner",
            joiner_keypair,
            &joiner_config,
        );
        let joiner_group = joiner.load_group(group_id)?;

        // Epoch secrets written by RustCrypto must decrypt under
        // CryptoKit.
        let message = creator_group.encrypt_application_message(b"after upgrade")?;
        let received_message = joiner_group.process_incoming_message(Arc::new(message))?;
        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"after upgrade");

        // Path-update commit: the creator (RustCrypto) encaps to the
        // joiner's leaf key persisted in the RustCrypto era; the
        // upgraded joiner (CryptoKit) must decap it.
        let commit = creator_group.commit()?;
        creator_group.process_incoming_message(commit.commit_message.clone())?;
        joiner_group.process_incoming_message(commit.commit_message)?;

        let message = joiner_group.encrypt_application_message(b"new epoch after upgrade")?;
        let received_message = creator_group.process_incoming_message(Arc::new(message))?;
        let ReceivedMessage::ApplicationMessage { sender: _, data } = received_message else {
            panic!("Wrong message type: {received_message:?}");
        };
        assert_eq!(data, b"new epoch after upgrade");

        Ok(())
    }

    #[test]
    #[cfg(not(mls_build_async))]
    fn test_cross_backend_interop_cryptokit_creator() -> Result<(), MlsRsError> {
        cross_backend_scenario(
            HybridCryptoProvider::cryptokit(),
            HybridCryptoProvider::rustcrypto(),
        )
    }

    #[test]
    #[cfg(not(mls_build_async))]
    fn test_cross_backend_interop_rustcrypto_creator() -> Result<(), MlsRsError> {
        cross_backend_scenario(
            HybridCryptoProvider::rustcrypto(),
            HybridCryptoProvider::cryptokit(),
        )
    }

    #[test]
    #[cfg(not(mls_build_async))]
    fn test_ratchet_tree_not_included() -> Result<(), MlsRsError> {
        let alice_config = ClientConfig {
            use_ratchet_tree_extension: true,
            ..ClientConfig::default()
        };

        let alice_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let alice = Client::new(b"alice".to_vec(), alice_keypair, alice_config);
        let group = alice.create_group(None)?;

        assert_eq!(group.commit()?.ratchet_tree, None);
        Ok(())
    }

    #[test]
    #[cfg(not(mls_build_async))]
    fn test_ratchet_tree_included() -> Result<(), MlsRsError> {
        let alice_config = ClientConfig {
            use_ratchet_tree_extension: false,
            ..ClientConfig::default()
        };

        let alice_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let alice = Client::new(b"alice".to_vec(), alice_keypair, alice_config);
        let group = alice.create_group(None)?;

        let ratchet_tree: group::ExportedTree =
            group.commit()?.ratchet_tree.unwrap().try_into().unwrap();
        group.inner().apply_pending_commit()?;

        assert_eq!(ratchet_tree, group.inner().export_tree());
        Ok(())
    }

    #[test]
    #[cfg(not(mls_build_async))]
    fn test_members_exposes_identifier_metadata() -> Result<(), MlsRsError> {
        let owner_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let owner = Client::new(
            b"v1:1:owner".to_vec(),
            owner_keypair,
            ClientConfig::default(),
        );

        let device_a_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let device_a = Client::new(
            b"v1:1:device-a".to_vec(),
            device_a_keypair,
            ClientConfig::default(),
        );

        let device_b_keypair = generate_signature_keypair(CipherSuite::Curve25519Aes128)?;
        let device_b = Client::new(
            b"v1:1:device-b".to_vec(),
            device_b_keypair,
            ClientConfig::default(),
        );

        let group = owner.create_group(None)?;
        let add_output = group.add_members(vec![
            Arc::new(device_a.generate_key_package_message()?),
            Arc::new(device_b.generate_key_package_message()?),
        ])?;
        group.process_incoming_message(add_output.commit_message)?;

        let mut identifiers: Vec<Vec<u8>> = group
            .members()?
            .into_iter()
            .map(|member| {
                assert!(!member.signature_public_key.bytes.is_empty());
                member.identifier
            })
            .collect();
        identifiers.sort();

        assert_eq!(
            identifiers,
            vec![
                b"v1:1:device-a".to_vec(),
                b"v1:1:device-b".to_vec(),
                b"v1:1:owner".to_vec(),
            ]
        );

        Ok(())
    }
}
