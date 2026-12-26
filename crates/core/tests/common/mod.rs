#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use base64ct::{Base64UrlUnpadded, Encoding};
use joypass_core::{Algorithm, Assertion, Error, Passkey, RelyingParty};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, Signer};
use p256::ecdsa;
use sha2::{Digest, Sha256};

enum Key {
    Es256(ecdsa::SigningKey),
    MlDsa44(Box<ml_dsa::SigningKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
}

impl Key {
    fn passkey(&self) -> Result<Passkey, Error> {
        match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                Passkey::new(Algorithm::Es256, point.as_bytes())
            }
            Self::MlDsa44(key) => Passkey::new(Algorithm::MlDsa44, &key.verifying_key().encode()),
            Self::MlDsa65(key) => Passkey::new(Algorithm::MlDsa65, &key.verifying_key().encode()),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let signature: ecdsa::Signature = key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Self::MlDsa44(key) => key.sign(message).encode().to_vec(),
            Self::MlDsa65(key) => key.sign(message).encode().to_vec(),
        }
    }
}

pub struct Device(Key);

impl Device {
    pub fn new(seed: u8) -> Self {
        Self(Key::Es256(
            ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
        ))
    }

    pub fn ml_dsa_44(seed: u8) -> Self {
        let key = ml_dsa::SigningKey::from_seed(&[seed; 32].into());
        Self(Key::MlDsa44(Box::new(key)))
    }

    pub fn ml_dsa_65(seed: u8) -> Self {
        let key = ml_dsa::SigningKey::from_seed(&[seed; 32].into());
        Self(Key::MlDsa65(Box::new(key)))
    }

    pub fn passkey(&self) -> Passkey {
        self.0.passkey().unwrap()
    }

    pub fn sign(&self, challenge: &[u8]) -> Assertion {
        self.sign_with(&site(), "webauthn.get", challenge, 0x1D)
    }

    pub fn sign_with(
        &self,
        site: &RelyingParty,
        kind: &str,
        challenge: &[u8],
        flags: u8,
    ) -> Assertion {
        let client_data_json = format!(
            r#"{{"type":"{kind}","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
            Base64UrlUnpadded::encode_string(challenge),
            site.origin
        );
        let mut authenticator_data = Sha256::digest(site.id.as_bytes()).to_vec();
        authenticator_data.extend([flags, 0, 0, 0, 0]);
        self.seal(authenticator_data, client_data_json.into_bytes())
    }

    pub fn seal(&self, authenticator_data: Vec<u8>, client_data_json: Vec<u8>) -> Assertion {
        let mut message = authenticator_data.clone();
        message.extend_from_slice(&Sha256::digest(&client_data_json));
        Assertion {
            authenticator_data,
            client_data_json,
            signature: self.0.sign(&message),
        }
    }
}

pub fn site() -> RelyingParty {
    RelyingParty {
        id: "pass.joyspace.app".into(),
        origin: "https://pass.joyspace.app".into(),
    }
}

pub fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
