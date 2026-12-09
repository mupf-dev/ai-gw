// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! JWT-Client-Assertion (RFC 7523, `private_key_jwt`) mit RS256 oder ES256 über aws-lc-rs.
//!
//! Schlüssel als PEM: `PRIVATE KEY` (PKCS#8, RSA oder EC P-256) bzw. `RSA PRIVATE KEY`
//! (PKCS#1). Meldungen nennen nie Schlüsselmaterial.

use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use serde_json::json;

use crate::codec::{base64_decode, base64url, random_id};

/// Lebensdauer einer Client-Assertion.
const ASSERTION_LIFETIME_SECS: u64 = 300;

enum Key {
    Rsa(RsaKeyPair),
    Ec(EcdsaKeyPair),
}

/// Signierschlüssel für Client-Assertions.
pub struct JwtSigner {
    key: Key,
    kid: Option<String>,
}

impl fmt::Debug for JwtSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtSigner")
            .field("alg", &self.alg())
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

fn pem_block(pem: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let i = pem.find(&begin)?;
    let rest = &pem[i + begin.len()..];
    let j = rest.find(&end)?;
    base64_decode(&rest[..j])
}

impl JwtSigner {
    /// Schlüssel aus PEM; `kid` landet im JWT-Header.
    pub fn from_pem(pem: &str, kid: Option<String>) -> Result<Self, String> {
        let pem = pem.replace("\\n", "\n");
        let invalid = "privater Schlüssel: PKCS#8 (RSA oder EC P-256) bzw. PKCS#1 (RSA) erwartet";
        let key = if let Some(der) = pem_block(&pem, "PRIVATE KEY") {
            match RsaKeyPair::from_pkcs8(&der) {
                Ok(k) => Key::Rsa(k),
                Err(_) => Key::Ec(
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
                        .map_err(|_| invalid.to_owned())?,
                ),
            }
        } else if let Some(der) = pem_block(&pem, "RSA PRIVATE KEY") {
            Key::Rsa(RsaKeyPair::from_der(&der).map_err(|_| invalid.to_owned())?)
        } else if pem.contains("ENCRYPTED PRIVATE KEY") {
            return Err(
                "privater Schlüssel ist verschlüsselt – unverschlüsselt (PKCS#8) im Secret ablegen"
                    .into(),
            );
        } else {
            return Err(invalid.into());
        };
        Ok(Self { key, kid })
    }

    /// `RS256` bzw. `ES256`.
    pub fn alg(&self) -> &'static str {
        match self.key {
            Key::Rsa(_) => "RS256",
            Key::Ec(_) => "ES256",
        }
    }

    /// Client-Assertion für `client_id` an `audience` (Token-Endpunkt), gültig 5 Minuten.
    pub fn assertion(&self, client_id: &str, audience: &str, now: u64) -> Result<String, String> {
        let mut header = json!({ "alg": self.alg(), "typ": "JWT" });
        if let Some(k) = &self.kid {
            header["kid"] = json!(k);
        }
        let claims = json!({
            "iss": client_id,
            "sub": client_id,
            "aud": audience,
            "jti": random_id(""),
            "iat": now,
            "nbf": now,
            "exp": now + ASSERTION_LIFETIME_SECS,
        });
        let mut input = base64url(header.to_string().as_bytes());
        input.push('.');
        input.push_str(&base64url(claims.to_string().as_bytes()));
        let rng = SystemRandom::new();
        let fail = || "Signieren der Client-Assertion fehlgeschlagen".to_owned();
        let sig = match &self.key {
            Key::Rsa(k) => {
                let mut sig = vec![0u8; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                    .map_err(|_| fail())?;
                sig
            }
            Key::Ec(k) => k
                .sign(&rng, input.as_bytes())
                .map_err(|_| fail())?
                .as_ref()
                .to_vec(),
        };
        input.push('.');
        input.push_str(&base64url(&sig));
        Ok(input)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use aws_lc_rs::encoding::AsDer as _;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED, KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
    };
    use serde_json::Value;

    use super::*;
    use crate::codec::base64;

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            base64(der)
        )
    }

    fn parts(jwt: &str) -> (Value, Value, Vec<u8>, String) {
        let p: Vec<&str> = jwt.split('.').collect();
        (
            serde_json::from_slice(&base64_decode(p[0]).unwrap()).unwrap(),
            serde_json::from_slice(&base64_decode(p[1]).unwrap()).unwrap(),
            base64_decode(p[2]).unwrap(),
            format!("{}.{}", p[0], p[1]),
        )
    }

    #[test]
    fn rs256_and_es256_verify() {
        let rsa = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let s = JwtSigner::from_pem(
            &pem("PRIVATE KEY", rsa.as_der().unwrap().as_ref()),
            Some("k1".into()),
        )
        .unwrap();
        let (h, c, sig, input) = parts(&s.assertion("gw", "https://as/token", 100).unwrap());
        assert_eq!(h["alg"], "RS256");
        assert_eq!(h["kid"], "k1");
        assert_eq!(c["iss"], "gw");
        assert_eq!(c["aud"], "https://as/token");
        assert_eq!(c["exp"], 400);
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa.public_key().as_ref())
            .verify(input.as_bytes(), &sig)
            .unwrap();

        let ec = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let der = ec.to_pkcs8v1().unwrap();
        let s = JwtSigner::from_pem(&pem("PRIVATE KEY", der.as_ref()), None).unwrap();
        let (h, _, sig, input) = parts(&s.assertion("gw", "https://as/token", 1).unwrap());
        assert_eq!(h["alg"], "ES256");
        assert!(h.get("kid").is_none());
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, ec.public_key().as_ref())
            .verify(input.as_bytes(), &sig)
            .unwrap();
        assert!(JwtSigner::from_pem("kein pem", None).is_err());
    }
}
