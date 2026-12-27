use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::digest::hash;
use crate::{Assertion, Confirmed, Error, Passkey, Registry, RelyingParty};

const MAX_NAME: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Fields", into = "Fields")]
pub struct LoginRequest {
    server_id: [u8; 32],
    server_name: String,
    user: String,
    source: IpAddr,
    nonce: [u8; 32],
}

impl LoginRequest {
    #[cfg(feature = "random")]
    pub fn new(
        server_id: [u8; 32],
        server_name: &str,
        user: &str,
        source: IpAddr,
    ) -> Result<Self, Error> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| Error::RandomUnavailable)?;
        Fields {
            server_id,
            server_name: server_name.to_owned(),
            user: user.to_owned(),
            source,
            nonce,
        }
        .try_into()
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn source(&self) -> IpAddr {
        self.source
    }

    pub fn challenge(&self) -> [u8; 32] {
        hash(
            "joypass sign-in v1",
            &[
                &self.server_id,
                self.server_name.as_bytes(),
                self.user.as_bytes(),
                self.source.to_string().as_bytes(),
                &self.nonce,
            ],
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    #[serde(with = "crate::wire::base64")]
    server_id: [u8; 32],
    server_name: String,
    user: String,
    source: IpAddr,
    #[serde(with = "crate::wire::base64")]
    nonce: [u8; 32],
}

impl TryFrom<Fields> for LoginRequest {
    type Error = Error;

    fn try_from(fields: Fields) -> Result<Self, Error> {
        if !is_plain(&fields.server_name) || !is_plain(&fields.user) {
            return Err(Error::InvalidRequest);
        }
        Ok(Self {
            server_id: fields.server_id,
            server_name: fields.server_name,
            user: fields.user,
            source: fields.source.to_canonical(),
            nonce: fields.nonce,
        })
    }
}

impl From<LoginRequest> for Fields {
    fn from(request: LoginRequest) -> Self {
        Self {
            server_id: request.server_id,
            server_name: request.server_name,
            user: request.user,
            source: request.source,
            nonce: request.nonce,
        }
    }
}

fn is_plain(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_NAME && text.bytes().all(|c| c.is_ascii_graphic())
}

#[derive(Debug)]
pub struct PendingLogin {
    request: LoginRequest,
    expires_at: Instant,
    used: bool,
}

impl PendingLogin {
    pub fn new(request: LoginRequest, now: Instant, lifetime: Duration) -> Self {
        Self {
            request,
            expires_at: now + lifetime,
            used: false,
        }
    }

    pub fn request(&self) -> &LoginRequest {
        &self.request
    }

    pub fn approve(
        &mut self,
        site: &RelyingParty,
        registry: &Registry,
        confirmed: &Confirmed,
        passkey: &Passkey,
        assertion: &Assertion,
        now: Instant,
    ) -> Result<(), Error> {
        if self.used {
            return Err(Error::AlreadyUsed);
        }
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        if !registry.is_known(passkey) {
            return Err(Error::UnknownPasskey);
        }
        assertion.verify(site, &self.request.challenge(), passkey)?;
        confirmed.check(registry, passkey)?;
        self.used = true;
        Ok(())
    }
}
