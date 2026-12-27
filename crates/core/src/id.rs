use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::digest::hash;
use crate::{Error, Passkey};

const PREFIX: &str = "joypass-";
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const LENGTH: usize = 22;

pub(crate) fn encode(bytes: [u8; 16]) -> String {
    let mut value = u128::from_be_bytes(bytes);
    let mut text = Vec::with_capacity(LENGTH);
    for _ in 0..LENGTH {
        let digit = (value % 58) as usize;
        text.extend(ALPHABET.get(digit).map(|c| char::from(*c)));
        value /= 58;
    }
    text.iter().rev().collect()
}

pub(crate) fn decode(text: &str) -> Option<[u8; 16]> {
    if text.len() != LENGTH {
        return None;
    }
    text.bytes()
        .try_fold(0u128, |value, c| {
            let digit = ALPHABET.iter().position(|a| *a == c)?;
            value.checked_mul(58)?.checked_add(digit as u128)
        })
        .map(u128::to_be_bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct JoyPassId([u8; 16]);

impl JoyPassId {
    pub fn of(first: &Passkey) -> Self {
        let digest = hash(
            "joypass id v1",
            &[first.algorithm().name().as_bytes(), first.as_bytes()],
        );
        let mut id = [0; 16];
        id.iter_mut().zip(digest).for_each(|(to, from)| *to = from);
        Self(id)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PasskeyCode([u8; 16]);

impl PasskeyCode {
    pub fn of(passkey: &Passkey) -> Self {
        JoyPassId::of(passkey).into()
    }

    pub fn short(&self) -> String {
        let text = self.to_string();
        let part = |from| text.get(from..from + 4).unwrap_or_default();
        [part(0), part(4), part(8)].join("-")
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<JoyPassId> for PasskeyCode {
    fn from(id: JoyPassId) -> Self {
        Self(id.0)
    }
}

impl fmt::Display for PasskeyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode(self.0))
    }
}

impl FromStr for PasskeyCode {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        decode(text).map(Self).ok_or(Error::InvalidCode)
    }
}

impl From<PasskeyCode> for String {
    fn from(code: PasskeyCode) -> Self {
        code.to_string()
    }
}

impl TryFrom<String> for PasskeyCode {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        text.parse()
    }
}

impl fmt::Display for JoyPassId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", encode(self.0))
    }
}

impl FromStr for JoyPassId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        text.strip_prefix(PREFIX)
            .and_then(decode)
            .map(Self)
            .ok_or(Error::InvalidId)
    }
}

impl From<JoyPassId> for String {
    fn from(id: JoyPassId) -> Self {
        id.to_string()
    }
}

impl TryFrom<String> for JoyPassId {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        text.parse()
    }
}
