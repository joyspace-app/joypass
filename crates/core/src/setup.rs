use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::digest::hash;
use crate::id::{decode, encode};
use crate::{Error, JoyPassId};

const DOMAIN: &str = "joypass setup v1";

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
        Ok(SetupTag(self.mac(id)?.finalize().into_bytes().into()))
    }

    fn mac(&self, id: &JoyPassId) -> Result<Hmac<Sha256>, Error> {
        let mut mac = Hmac::new_from_slice(&self.0).map_err(|_| Error::InvalidLink)?;
        mac.update(&hash(DOMAIN, &[id.as_bytes()]));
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

    pub fn accept(&mut self, id: &JoyPassId, tag: &SetupTag, now: Instant) -> Result<(), Error> {
        if self.used {
            return Err(Error::AlreadyUsed);
        }
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        self.secret
            .mac(id)?
            .verify_slice(&tag.0)
            .map_err(|_| Error::InvalidLink)?;
        self.used = true;
        Ok(())
    }
}
