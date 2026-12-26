use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsaParams};
use p256::ecdsa;
use p256::ecdsa::signature::Verifier;
use serde::{Deserialize, Serialize};

use crate::Error;

const CREDENTIAL_INCLUDED: u8 = 0x40;
const FLAGS: usize = 32;
const CREDENTIAL: usize = 53;
const ES256_X: [u8; 10] = [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
const ES256_Y: [u8; 3] = [0x22, 0x58, 0x20];
const ML_DSA_44: [u8; 10] = [0xA3, 0x01, 0x07, 0x03, 0x38, 0x2F, 0x20, 0x59, 0x05, 0x20];
const ML_DSA_65: [u8; 10] = [0xA3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xA0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    MlDsa44,
    MlDsa65,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Passkey {
    algorithm: Algorithm,
    key: Box<[u8]>,
}

impl Algorithm {
    const ALL: [Self; 3] = [Self::Es256, Self::MlDsa44, Self::MlDsa65];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Es256 => "es256",
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

impl Passkey {
    pub fn new(algorithm: Algorithm, key: &[u8]) -> Result<Self, Error> {
        let key = match algorithm {
            Algorithm::Es256 => ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|_| Error::InvalidPasskey)?
                .to_sec1_point(true)
                .as_bytes()
                .into(),
            Algorithm::MlDsa44 => ml_dsa_key::<MlDsa44>(key)?.as_slice().into(),
            Algorithm::MlDsa65 => ml_dsa_key::<MlDsa65>(key)?.as_slice().into(),
        };
        Ok(Self { algorithm, key })
    }

    pub fn from_authenticator_data(data: &[u8]) -> Result<Self, Error> {
        read_credential(data).ok_or(Error::InvalidPasskey)?
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.key
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        match self.algorithm {
            Algorithm::Es256 => verify_es256(&self.key, message, signature),
            Algorithm::MlDsa44 => verify_ml_dsa::<MlDsa44>(&self.key, message, signature),
            Algorithm::MlDsa65 => verify_ml_dsa::<MlDsa65>(&self.key, message, signature),
        }
    }
}

fn read_credential(data: &[u8]) -> Option<Result<Passkey, Error>> {
    if data.get(FLAGS)? & CREDENTIAL_INCLUDED == 0 {
        return None;
    }
    let (length, rest) = data.get(CREDENTIAL..)?.split_first_chunk::<2>()?;
    let key = rest.get(usize::from(u16::from_be_bytes(*length))..)?;
    if let Some(rest) = key.strip_prefix(&ES256_X) {
        let (x, rest) = rest.split_first_chunk::<32>()?;
        let y = rest.strip_prefix(&ES256_Y)?.get(..32)?;
        let point = [&[0x04], x.as_slice(), y].concat();
        return Some(Passkey::new(Algorithm::Es256, &point));
    }
    if let Some(rest) = key.strip_prefix(&ML_DSA_44) {
        return Some(Passkey::new(Algorithm::MlDsa44, rest.get(..1312)?));
    }
    let rest = key.strip_prefix(&ML_DSA_65)?;
    Some(Passkey::new(Algorithm::MlDsa65, rest.get(..1952)?))
}

fn ml_dsa_key<P: MlDsaParams>(key: &[u8]) -> Result<EncodedVerifyingKey<P>, Error> {
    EncodedVerifyingKey::<P>::try_from(key).map_err(|_| Error::InvalidPasskey)
}

fn verify_es256(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let key = ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::InvalidPasskey)?;
    let signature = ecdsa::Signature::from_der(signature).map_err(|_| Error::BadSignature)?;
    key.verify(message, &signature)
        .map_err(|_| Error::BadSignature)
}

fn verify_ml_dsa<P: MlDsaParams>(
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = ml_dsa::VerifyingKey::<P>::decode(&ml_dsa_key::<P>(key)?);
    let signature = ml_dsa::Signature::<P>::try_from(signature).map_err(|_| Error::BadSignature)?;
    key.verify(message, &signature)
        .map_err(|_| Error::BadSignature)
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from(self.clone()))
    }
}

impl From<Passkey> for String {
    fn from(passkey: Passkey) -> Self {
        let key = Base64UrlUnpadded::encode_string(&passkey.key);
        format!("{}:{key}", passkey.algorithm.name())
    }
}

impl TryFrom<String> for Passkey {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        let (name, key) = text.split_once(':').ok_or(Error::InvalidPasskey)?;
        let algorithm = Algorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.name() == name)
            .ok_or(Error::InvalidPasskey)?;
        let key = Base64UrlUnpadded::decode_vec(key).map_err(|_| Error::InvalidPasskey)?;
        Self::new(algorithm, &key)
    }
}
