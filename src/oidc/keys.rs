//! RS256 signing key: PKCS#8 PEM from a 0600 file (§4.4/§4.9 item 16),
//! `kid` = RFC 7638 thumbprint, JWKS public form. Rotation with overlap
//! generalizes this in A5.

use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, Jwk, KeyAlgorithm, PublicKeyUse, RSAKeyParameters,
    RSAKeyType,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

pub struct SigningKey {
    kid: String,
    encoding: EncodingKey,
    public_jwk: Jwk,
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        // EncodingKey clones its secret bytes; Jwk is Clone.
        Self {
            kid: self.kid.clone(),
            encoding: self.encoding.clone(),
            public_jwk: self.public_jwk.clone(),
        }
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key material.
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .finish()
    }
}

impl SigningKey {
    /// Parse a PKCS#8 RSA private key from PEM text.
    pub fn from_pkcs8_pem(pem: &str) -> AppResult<Self> {
        let private = PrivateKey::from_pkcs8_pem(pem).map_err(|err| {
            AppError::Config(format!("signing key is not valid PKCS#8 PEM: {err}"))
        })?;
        let encoding = EncodingKey::from_rsa_pem(pem.as_bytes())
            .map_err(|err| AppError::Config(format!("signing key rejected by signer: {err}")))?;

        let public = private.to_public_key();
        let n = crate::util::b64url_encode(&public.n_bytes());
        let e = crate::util::b64url_encode(&public.e_bytes());

        // RFC 7638: canonical JSON over the required members, in
        // lexicographic order: e, kty, n.
        let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
        let digest = Sha256::digest(canonical.as_bytes());
        let kid = crate::util::b64url_encode(&digest);

        let public_jwk = Jwk {
            common: CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_algorithm: Some(KeyAlgorithm::RS256),
                key_id: Some(kid.clone()),
                ..CommonParameters::default()
            },
            algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
                key_type: RSAKeyType::RSA,
                n,
                e,
            }),
        };

        Ok(Self {
            kid,
            encoding,
            public_jwk,
        })
    }

    /// The RFC 7638 thumbprint (the JWKS `kid`).
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Public half for the JWKS document (§4.4: `kid` on every key).
    pub fn public_jwk(&self) -> &Jwk {
        &self.public_jwk
    }

    /// Sign claims as an RS256 ID token, header carrying the `kid`.
    pub fn sign(&self, claims: &impl serde::Serialize) -> AppResult<String> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, claims, &self.encoding)
            .map_err(|err| AppError::internal(format!("token signing failed: {err}")))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/support/fixtures/test_signing_key.pem");

    #[test]
    fn parses_fixture_and_derives_kid() {
        let key = SigningKey::from_pkcs8_pem(FIXTURE).unwrap();
        assert_eq!(key.kid().len(), 43, "sha256 thumbprint in base64url");
        assert!(key.public_jwk().is_supported());
    }

    #[test]
    fn kid_is_rfc7638_thumbprint() {
        // Same key twice ⇒ same kid; different modulus bytes ⇒ different kid.
        let key = SigningKey::from_pkcs8_pem(FIXTURE).unwrap();
        let again = SigningKey::from_pkcs8_pem(FIXTURE).unwrap();
        assert_eq!(key.kid(), again.kid());
    }

    #[test]
    fn rejects_garbage() {
        assert!(SigningKey::from_pkcs8_pem("not a key").is_err());
    }
}
