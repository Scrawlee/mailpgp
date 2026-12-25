use crate::Error;
use pgp::composed::{Deserializable, MessageBuilder, SignedPublicKey, SignedPublicSubKey};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::SignatureType;
use pgp::types::{KeyDetails, Tag, Timestamp};
use std::time::{Duration, SystemTime};

/// A public key that can be encrypted to.
#[derive(Debug, Clone)]
pub struct Key(SignedPublicKey);

impl Key {
    /// The first usable key of an armored block: Proton lists the main key of
    /// an address first.
    pub fn from_armored(armored: &str) -> Result<Self, Error> {
        let (keys, _) =
            SignedPublicKey::from_string_many(armored).map_err(|_| Error::UnusableKey)?;
        keys.filter_map(Result::ok)
            .find(|key| encryption_subkey(key).is_some())
            .map(Self)
            .ok_or(Error::UnusableKey)
    }

    /// The key as text, for [`from_armored`](Self::from_armored).
    pub fn to_armored(&self) -> Result<String, Error> {
        self.0
            .to_armored_string(Default::default())
            .map_err(|e| Error::Encryption(e.to_string()))
    }

    /// The fingerprint, in lowercase hexadecimal.
    pub fn fingerprint(&self) -> String {
        self.0.primary_key.fingerprint().to_string()
    }

    /// `data` encrypted to this key, as an armored OpenPGP message.
    pub fn encrypt(&self, data: &[u8]) -> Result<String, Error> {
        // Checked again: a key can expire while it is remembered.
        let subkey = encryption_subkey(&self.0).ok_or(Error::UnusableKey)?;
        let failed = |e: pgp::errors::Error| Error::Encryption(e.to_string());
        let mut rng = rand::rng();
        let mut builder = MessageBuilder::from_bytes("", data.to_vec())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.encrypt_to_key(&mut rng, subkey).map_err(failed)?;
        builder
            .to_armored_string(&mut rng, Default::default())
            .map_err(failed)
    }
}

/// Whether something created at `created` and valid for `seconds` (none or 0: forever) has expired.
fn expired(created: Timestamp, seconds: Option<u32>) -> bool {
    let Some(seconds) = seconds.filter(|s| *s > 0) else {
        return false;
    };
    let created: SystemTime = created.into();
    created + Duration::from_secs(seconds.into()) < SystemTime::now()
}

/// The primary key is neither revoked nor expired. Only its own signatures
/// count: Proton's keys also carry certifications by keys we do not hold.
fn primary_usable(key: &SignedPublicKey) -> bool {
    let primary = &key.primary_key;
    let details = &key.details;
    if details
        .revocation_signatures
        .iter()
        .any(|s| s.verify_key(primary).is_ok())
    {
        return false;
    }
    // Its newest self-signature, on a user id or direct, says how long it lasts.
    let on_users = details.users.iter().flat_map(|user| {
        user.signatures.iter().filter(move |s| {
            s.verify_certification(primary, Tag::UserId, &user.id)
                .is_ok()
        })
    });
    let direct = details
        .direct_signatures
        .iter()
        .filter(|s| s.verify_key(primary).is_ok());
    on_users
        .chain(direct)
        .max_by_key(|s| s.created())
        .is_some_and(|s| {
            !expired(
                primary.created_at(),
                s.key_expiration_time().and_then(|d| d.as_secs()),
            )
        })
}

/// The subkey to encrypt to: bound to a usable primary key, not revoked,
/// meant for encryption and not expired; the newest if there are several.
fn encryption_subkey(key: &SignedPublicKey) -> Option<&SignedPublicSubKey> {
    if !primary_usable(key) {
        return None;
    }
    key.public_subkeys
        .iter()
        .filter(|sub| sub.key.algorithm().can_encrypt())
        // Checks every signature of the subkey, revocations included, against
        // the primary key: a forged one fails here.
        .filter(|sub| sub.verify_bindings(&key.primary_key).is_ok())
        .filter(|sub| {
            !sub.signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
        })
        .filter(|sub| {
            // The newest binding holds the current flags and expiry.
            sub.signatures
                .iter()
                .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding))
                .max_by_key(|s| s.created())
                .is_some_and(|s| {
                    let flags = s.key_flags();
                    (flags.encrypt_comms() || flags.encrypt_storage())
                        && !expired(
                            sub.key.created_at(),
                            s.key_expiration_time().and_then(|d| d.as_secs()),
                        )
                })
        })
        .max_by_key(|sub| sub.key.created_at())
}
