use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::digest::hash;
use crate::id::{decode, encode};
use crate::{Error, JoyPassId, PasskeyCode, SetupAnswer, SetupPasskey};

const DOMAIN: &str = "joypass setup v1";
const PASSKEY_DOMAIN: &str = "joypass setup passkey v1";

#[derive(Clone, PartialEq, Eq)]
pub struct SetupSecret([u8; 16]);

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct SetupTag(#[serde(with = "crate::wire::base64")] pub [u8; 32]);

impl SetupSecret {
    #[cfg(feature = "random")]
    pub fn generate() -> Result<Self, Error> {
        let mut secret = [0; 16];
        getrandom::fill(&mut secret).map_err(|_| Error::RandomUnavailable)?;
        Ok(Self(secret))
    }

    pub fn expose(&self) -> String {
        encode(self.0)
    }

    pub fn mailbox(&self) -> [u8; 32] {
        hash("joypass setup mailbox v1", &[&self.0])
    }

    pub fn tag(&self, id: &JoyPassId) -> Result<SetupTag, Error> {
        let mac = self.mac(DOMAIN, &[id.as_bytes()])?;
        Ok(SetupTag(mac.finalize().into_bytes().into()))
    }

    pub fn passkey(&self, id: &JoyPassId, code: PasskeyCode) -> Result<SetupPasskey, Error> {
        let mac = self.mac(PASSKEY_DOMAIN, &[id.as_bytes(), code.as_bytes()])?;
        Ok(SetupPasskey {
            code,
            tag: SetupTag(mac.finalize().into_bytes().into()),
        })
    }

    fn mac(&self, domain: &str, parts: &[&[u8]]) -> Result<Hmac<Sha256>, Error> {
        let mut mac = Hmac::new_from_slice(&self.0).map_err(|_| Error::InvalidLink)?;
        mac.update(&hash(domain, parts));
        Ok(mac)
    }
}

impl fmt::Debug for SetupSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SetupSecret(hidden)")
    }
}

impl FromStr for SetupSecret {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        decode(text).map(Self).ok_or(Error::InvalidLink)
    }
}

#[derive(Debug)]
pub struct PendingSetup {
    secret: SetupSecret,
    expires_at: Instant,
    used: bool,
}

impl PendingSetup {
    pub fn new(secret: SetupSecret, now: Instant, lifetime: Duration) -> Self {
        Self {
            secret,
            expires_at: now + lifetime,
            used: false,
        }
    }

    pub fn accept(&mut self, answer: &SetupAnswer, now: Instant) -> Result<PasskeyCode, Error> {
        if self.used {
            return Err(Error::AlreadyUsed);
        }
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        let id = &answer.id;
        self.verify(DOMAIN, &[id.as_bytes()], &answer.tag)?;
        let code = match &answer.passkey {
            Some(SetupPasskey { code, tag }) => {
                self.verify(PASSKEY_DOMAIN, &[id.as_bytes(), code.as_bytes()], tag)?;
                *code
            }
            None => PasskeyCode::from(*id),
        };
        self.used = true;
        Ok(code)
    }

    fn verify(&self, domain: &str, parts: &[&[u8]], tag: &SetupTag) -> Result<(), Error> {
        let mac = self.secret.mac(domain, parts)?;
        mac.verify_slice(&tag.0).map_err(|_| Error::InvalidLink)
    }
}
