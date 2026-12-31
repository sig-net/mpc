use crate::KeyVersion;
use k256::{
    AffinePoint, Scalar, Secp256k1,
    ecdsa::{RecoveryId, VerifyingKey},
    elliptic_curve::{CurveArithmetic, point::AffineCoordinates, sec1::ToEncodedPoint},
};
use sha3::{Digest, Keccak256, Sha3_256};
use signet_primitives::{
    Chain, LATEST_MPC_KEY_VERSION, MIN_MPC_KEY_VERSION, MPC_KEY_VERSION_2, PublicKey, ScalarExt,
    Signature,
};

/// Prefix of a derivation path, which names the key version itself.
const DERIVATION_PREFIX: &str = "sig.network derivation";

/// Why no key is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeriveError {
    /// Below `MIN_MPC_KEY_VERSION` or above `LATEST_MPC_KEY_VERSION`.
    #[error("key version {0} is not supported")]
    UnsupportedKeyVersion(KeyVersion),
}

/// What a key signs, with the fields its derivation path holds
/// (doc/account-derivation.md). The derivation path names the purpose, so two
/// purposes never derive the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose<'a> {
    /// A plain sign request's key.
    Plain { sender: &'a str, path: &'a str },
    /// A bidirectional request's key.
    Bidirectional { sender: &'a str, path: &'a str },
    /// The key the MPC attests a bidirectional request's outcome to `sender` with.
    Attestation { sender: &'a str },
    /// A system account's key.
    System { path: &'a str },
}

/// The purpose's name in the derivation path.
impl std::fmt::Display for KeyPurpose<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyPurpose::Plain { .. } => "plain",
            KeyPurpose::Bidirectional { .. } => "bidirectional",
            KeyPurpose::Attestation { .. } => "attestation",
            KeyPurpose::System { .. } => "system",
        })
    }
}

/// The epsilon of the key for `purpose` on `chain` at `key_version`.
pub fn derive_epsilon(
    key_version: KeyVersion,
    chain: Chain,
    purpose: KeyPurpose<'_>,
) -> Result<Scalar, DeriveError> {
    let derivation_path = versioned_derivation_path(key_version, chain, purpose)?;
    Ok(hash_derivation_path(chain, derivation_path))
}

/// The derivation path of the key for `purpose` on `chain` at `key_version`
/// (doc/account-derivation.md).
fn versioned_derivation_path(
    key_version: KeyVersion,
    chain: Chain,
    purpose: KeyPurpose<'_>,
) -> Result<String, DeriveError> {
    if !(MIN_MPC_KEY_VERSION..=LATEST_MPC_KEY_VERSION).contains(&key_version) {
        return Err(DeriveError::UnsupportedKeyVersion(key_version));
    }
    // Each new key version picks its derivation path here explicitly.
    match key_version {
        MPC_KEY_VERSION_2 => Ok(derivation_path(key_version, chain, purpose)),
        other => Err(DeriveError::UnsupportedKeyVersion(other)),
    }
}

/// `sig.network derivation:{key version}:{purpose}:{caip2 chain id}:{fields}`,
/// where the fields depend on the purpose.
fn derivation_path(key_version: KeyVersion, chain: Chain, purpose: KeyPurpose<'_>) -> String {
    let head = format!(
        "{DERIVATION_PREFIX}:{key_version}:{purpose}:{}",
        chain.caip2_chain_id()
    );
    match purpose {
        KeyPurpose::Plain { sender, path } | KeyPurpose::Bidirectional { sender, path } => {
            format!("{head}:{sender}:{path}")
        }
        KeyPurpose::Attestation { sender } => format!("{head}:{sender}"),
        KeyPurpose::System { path } => format!("{head}:{path}"),
    }
}

fn sha3(derivation_path: impl AsRef<[u8]>) -> Scalar {
    let mut hasher = Sha3_256::new();
    hasher.update(derivation_path);
    let hash: [u8; 32] = hasher.finalize().into();
    Scalar::from_non_biased(hash)
}

fn keccak(derivation_path: impl AsRef<[u8]>) -> Scalar {
    let mut hasher = Keccak256::new();
    hasher.update(derivation_path);
    let hash: [u8; 32] = hasher.finalize().into();
    Scalar::from_non_biased(hash)
}

fn hash_derivation_path(chain: Chain, derivation_path: String) -> Scalar {
    match chain {
        Chain::NEAR => sha3(derivation_path),
        _ => keccak(derivation_path),
    }
}

pub fn derive_key(public_key: PublicKey, epsilon: Scalar) -> PublicKey {
    (<Secp256k1 as CurveArithmetic>::ProjectivePoint::GENERATOR * epsilon + public_key).to_affine()
}

/// x coordinate of `point`, reduced to a scalar.
pub fn x_coordinate(point: &AffinePoint) -> Scalar {
    <<Secp256k1 as CurveArithmetic>::Scalar as k256::elliptic_curve::ops::Reduce<
        <k256::Secp256k1 as k256::elliptic_curve::Curve>::Uint,
    >>::reduce_bytes(&point.x())
}

/// Reconstructs a signature from its components, returning `None` unless it
/// verifies against `public_key` for one of the two recovery ids.
///
/// When recovery fails for one id, returns `None` without trying the other.
/// Not exploitable: `big_r` is the presignature protocol's random output
/// (cait-sith `PresignOutput::big_r`), so a genuine signature hits the case
/// with probability ~2^-256 and cannot be forced, and a malicious signer
/// crafting R and the hash only gets their own signature rejected.
pub fn reconstruct_signature(
    public_key: &PublicKey,
    big_r: &AffinePoint,
    s: &Scalar,
    msg_hash: Scalar,
) -> Option<Signature> {
    let public_key = public_key.to_encoded_point(false);
    let signature = k256::ecdsa::Signature::from_scalars(x_coordinate(big_r), s).ok()?;
    for recovery_id in [0, 1] {
        let recovery_id = RecoveryId::try_from(recovery_id).ok()?;
        let recovered =
            VerifyingKey::recover_from_prehash(&msg_hash.to_bytes()[..], &signature, recovery_id)
                .ok()?
                .to_encoded_point(false);
        if public_key == recovered {
            return Some(Signature::new(*big_r, *s, recovery_id.to_byte()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::elliptic_curve::point::DecompressPoint;
    use k256::{AffinePoint, SecretKey};

    fn sign_with(sk: &SecretKey, msg_hash: &Scalar) -> (AffinePoint, Scalar, u8) {
        let (ecdsa_sig, rec_id): (k256::ecdsa::Signature, _) = k256::ecdsa::SigningKey::from(sk)
            .sign_prehash(&msg_hash.to_bytes())
            .unwrap();
        let (r_bytes, _) = ecdsa_sig.split_bytes();
        let big_r =
            AffinePoint::decompress(&r_bytes, k256::elliptic_curve::subtle::Choice::from(0))
                .unwrap();
        (big_r, *ecdsa_sig.s().as_ref(), rec_id.to_byte())
    }

    #[test]
    fn test_reconstruct_signature_success() {
        let sk = SecretKey::from_bytes((&[0x11; 32]).into()).unwrap();
        let public_key: PublicKey = sk.public_key().into();
        let msg_hash = Scalar::from_bytes([0x22; 32]).unwrap();
        let (big_r, s, expected_rec_id) = sign_with(&sk, &msg_hash);

        let sig = reconstruct_signature(&public_key, &big_r, &s, msg_hash).unwrap();
        assert_eq!(sig.big_r, big_r);
        assert_eq!(sig.s, s);
        assert_eq!(sig.recovery_id, expected_rec_id);
    }

    #[test]
    fn test_reconstruct_signature_wrong_public_key() {
        let sk = SecretKey::from_bytes((&[0x11; 32]).into()).unwrap();
        let wrong_sk = SecretKey::from_bytes((&[0x99; 32]).into()).unwrap();
        let wrong_public_key: PublicKey = wrong_sk.public_key().into();
        let msg_hash = Scalar::from_bytes([0x22; 32]).unwrap();
        let (big_r, s, _) = sign_with(&sk, &msg_hash);

        assert!(reconstruct_signature(&wrong_public_key, &big_r, &s, msg_hash).is_none());
    }

    #[test]
    fn test_reconstruct_signature_wrong_payload() {
        let sk = SecretKey::from_bytes((&[0x11; 32]).into()).unwrap();
        let public_key: PublicKey = sk.public_key().into();
        let msg_hash = Scalar::from_bytes([0x22; 32]).unwrap();
        let wrong_msg_hash = Scalar::from_bytes([0x33; 32]).unwrap();
        let (big_r, s, _) = sign_with(&sk, &msg_hash);

        assert!(reconstruct_signature(&public_key, &big_r, &s, wrong_msg_hash).is_none());
    }

    #[test]
    fn test_reconstruct_signature_invalid_s_scalar() {
        let sk = SecretKey::from_bytes((&[0x11; 32]).into()).unwrap();
        let public_key: PublicKey = sk.public_key().into();
        let msg_hash = Scalar::from_bytes([0x22; 32]).unwrap();

        assert!(reconstruct_signature(&public_key, &public_key, &Scalar::ZERO, msg_hash).is_none());
    }

    #[test]
    fn test_x_coordinate_of_generator() {
        let expected = Scalar::from_bytes(
            hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(x_coordinate(&PublicKey::GENERATOR), expected);
    }

    fn path_at(key_version: KeyVersion, chain: Chain, purpose: KeyPurpose<'_>) -> String {
        versioned_derivation_path(key_version, chain, purpose).unwrap()
    }

    const PLAIN: KeyPurpose<'static> = KeyPurpose::Plain {
        sender: "sender",
        path: "path",
    };

    /// Golden: `@sig-net/midnight` is what integrators derive their expected
    /// keys with, so agreeing with it is the property that matters. Every
    /// expected value comes from that package (see the fixture's provenance);
    /// nothing here is computed by the code under test.
    #[test]
    fn midnight_epsilon_matches_the_reference_implementation() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/midnight-epsilon.json")).unwrap();

        let constants = &golden["constants"];
        assert_eq!(constants["derivation_prefix"], DERIVATION_PREFIX);
        assert_eq!(constants["key_version"], MPC_KEY_VERSION_2);
        assert_eq!(
            constants["midnight_chain_id"],
            Chain::Midnight.caip2_chain_id()
        );

        for vector in golden["vectors"].as_array().unwrap() {
            let sender = vector["requester"].as_str().unwrap();
            let purpose = match vector["purpose"].as_str().unwrap() {
                "bidirectional" => KeyPurpose::Bidirectional {
                    sender,
                    path: vector["path"].as_str().unwrap(),
                },
                "attestation" => KeyPurpose::Attestation { sender },
                other => panic!("unknown purpose {other}"),
            };
            let mut expected = [0u8; 32];
            hex::decode_to_slice(vector["epsilon"].as_str().unwrap(), &mut expected).unwrap();
            assert_eq!(
                derive_epsilon(MPC_KEY_VERSION_2, Chain::Midnight, purpose)
                    .unwrap()
                    .to_bytes()
                    .as_slice(),
                expected,
                "{purpose:?}"
            );
        }
    }

    /// The latest key version has a key for every purpose.
    #[test]
    fn the_latest_key_version_has_a_format() {
        let (sender, path) = ("sender", "path");
        for (chain, purpose) in [
            (Chain::Ethereum, KeyPurpose::Plain { sender, path }),
            (Chain::Solana, KeyPurpose::Bidirectional { sender, path }),
            (Chain::Solana, KeyPurpose::Attestation { sender }),
            (Chain::Ethereum, KeyPurpose::System { path }),
        ] {
            assert!(
                derive_epsilon(LATEST_MPC_KEY_VERSION, chain, purpose).is_ok(),
                "{purpose:?}"
            );
        }
    }

    /// The key version 2 table of doc/account-derivation.md.
    #[test]
    fn key_version_2_derivation_paths() {
        let (sender, path) = ("sender", "path");
        assert_eq!(
            path_at(
                MPC_KEY_VERSION_2,
                Chain::Ethereum,
                KeyPurpose::Plain { sender, path }
            ),
            "sig.network derivation:2:plain:eip155:1:sender:path"
        );
        assert_eq!(
            path_at(
                MPC_KEY_VERSION_2,
                Chain::Ethereum,
                KeyPurpose::Bidirectional { sender, path }
            ),
            "sig.network derivation:2:bidirectional:eip155:1:sender:path"
        );
        assert_eq!(
            path_at(
                MPC_KEY_VERSION_2,
                Chain::Solana,
                KeyPurpose::Attestation { sender }
            ),
            "sig.network derivation:2:attestation:solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:sender"
        );
        assert_eq!(
            path_at(
                MPC_KEY_VERSION_2,
                Chain::Ethereum,
                KeyPurpose::System { path }
            ),
            "sig.network derivation:2:system:eip155:1:path"
        );
    }

    fn scalar(hex_bytes: &str) -> Scalar {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(hex_bytes, &mut bytes).unwrap();
        Scalar::from_bytes(bytes).unwrap()
    }

    fn v2_epsilon(chain: Chain, purpose: KeyPurpose<'_>) -> Scalar {
        hash_derivation_path(chain, path_at(MPC_KEY_VERSION_2, chain, purpose))
    }

    /// Expected values are keccak-256 (sha3-256 on NEAR) of the derivation paths
    /// above, computed outside this crate (`cast keccak`, Python's `hashlib`).
    #[test]
    fn key_version_2_epsilons() {
        let (sender, path) = ("sender", "path");
        assert_eq!(
            v2_epsilon(Chain::Ethereum, KeyPurpose::Plain { sender, path }),
            scalar("5268a12d5cf592cc5f3b668ee66e8d10d29c39553c3dd2ea61da748af4b324fb")
        );
        assert_eq!(
            v2_epsilon(Chain::Ethereum, KeyPurpose::Bidirectional { sender, path }),
            scalar("99d9614ae3b4d545344e51e68885fdc92d64160275892278b282889baa6ab479")
        );
        assert_eq!(
            v2_epsilon(Chain::Solana, KeyPurpose::Attestation { sender }),
            scalar("fb5f74e32c045f3beadd6a6cd8dc5bd68feeed174bd7ae80ea36f8d7c5d0dd8b")
        );
        assert_eq!(
            v2_epsilon(Chain::Ethereum, KeyPurpose::System { path }),
            scalar("e2a9df0418ef5628fecd7ff9f2d5ed4a2775ac2a63d961be23cca6ae82bee0e8")
        );
        assert_eq!(
            v2_epsilon(
                Chain::NEAR,
                KeyPurpose::Plain {
                    sender: "sender.near",
                    path
                }
            ),
            scalar("eb990bf8724ef278657009900b06489c2d87155ffdd061921f1f9ba060015614")
        );
    }

    /// Only key versions from `MIN_MPC_KEY_VERSION` to `LATEST_MPC_KEY_VERSION` are served.
    #[test]
    fn versions_outside_the_supported_range_are_refused() {
        for unsupported in [MIN_MPC_KEY_VERSION - 1, LATEST_MPC_KEY_VERSION + 1] {
            for (chain, purpose) in [
                (Chain::Ethereum, PLAIN),
                (Chain::Solana, KeyPurpose::Attestation { sender: "sender" }),
            ] {
                assert_eq!(
                    derive_epsilon(unsupported, chain, purpose),
                    Err(DeriveError::UnsupportedKeyVersion(unsupported))
                );
            }
        }
    }
}
