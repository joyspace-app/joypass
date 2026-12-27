use std::fmt;
use std::str::FromStr;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};

use crate::{
    Assertion, Error, JoyPassId, LoginRequest, Passkey, PasskeyCode, SetupTag, SignedChange,
    digest::hash,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Continue,
    Passkey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginMessage {
    pub version: u8,
    pub step: Step,
    pub owners: Vec<JoyPassId>,
    pub request: LoginRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Continue,
    Cancel,
    Passkey(Box<PasskeyAnswer>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAnswer {
    pub id: JoyPassId,
    pub first: Passkey,
    pub changes: Vec<SignedChange>,
    pub passkey: Passkey,
    pub assertion: Assertion,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupAnswer {
    pub id: JoyPassId,
    pub tag: SetupTag,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<SetupPasskey>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupPasskey {
    pub code: PasskeyCode,
    pub tag: SetupTag,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupOffer {
    pub server_name: String,
    #[serde(default)]
    pub takes_passkey: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub server_name: String,
    pub owners: Vec<JoyPassId>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Unknown {
    #[serde(default)]
    pub unknown: Vec<JoyPassId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyList {
    pub id: JoyPassId,
    pub first: Passkey,
    pub changes: Vec<SignedChange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    SignedIn,
    PasskeyRefused,
    Closed,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryKey(#[serde(with = "base64")] [u8; 32]);

impl DeliveryKey {
    #[cfg(feature = "random")]
    pub fn generate() -> Result<Self, Error> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| Error::RandomUnavailable)?;
        Ok(Self(key))
    }

    pub fn expose(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.0)
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        hash("joypass delivery key v1", &[&self.0])
    }
}

impl FromStr for DeliveryKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Base64UrlUnpadded::decode_vec(text)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or(Error::InvalidRequest)
    }
}

impl fmt::Debug for DeliveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveryKey(hidden)")
    }
}

pub fn owner_challenge(nonce: &[u8; 32]) -> [u8; 32] {
    hash("joypass owner session v1", &[nonce])
}

pub(crate) mod base64 {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &impl AsRef<[u8]>, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&Base64UrlUnpadded::encode_string(bytes.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(
        from: D,
    ) -> Result<T, D::Error> {
        let text = String::deserialize(from)?;
        Base64UrlUnpadded::decode_vec(&text)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| D::Error::custom("invalid base64url value"))
    }
}
