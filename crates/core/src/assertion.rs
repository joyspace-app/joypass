use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Passkey};

const MAX_CLIENT_DATA: usize = 4096;
const MAX_AUTHENTICATOR_DATA: usize = 4096;
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const HAS_MORE_DATA: u8 = 0xC0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    pub id: String,
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    #[serde(with = "crate::wire::base64")]
    pub authenticator_data: Vec<u8>,
    #[serde(with = "crate::wire::base64")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "crate::wire::base64")]
    pub signature: Vec<u8>,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
    #[serde(default, rename = "topOrigin")]
    top_origin: Option<String>,
}

impl RelyingParty {
    pub fn joypass() -> Self {
        Self {
            id: "pass.joyspace.app".into(),
            origin: "https://pass.joyspace.app".into(),
        }
    }
}

impl Assertion {
    pub fn verify(
        &self,
        site: &RelyingParty,
        challenge: &[u8],
        passkey: &Passkey,
    ) -> Result<(), Error> {
        self.check_client_data(site, challenge)?;
        self.check_authenticator_data(site)?;
        let mut message = self.authenticator_data.clone();
        message.extend_from_slice(&Sha256::digest(&self.client_data_json));
        passkey.verify(&message, &self.signature)
    }

    fn check_client_data(&self, site: &RelyingParty, challenge: &[u8]) -> Result<(), Error> {
        if self.client_data_json.len() > MAX_CLIENT_DATA {
            return Err(Error::MalformedAssertion);
        }
        let data: ClientData = serde_json::from_slice(&self.client_data_json)
            .map_err(|_| Error::MalformedAssertion)?;
        if data.kind != "webauthn.get" {
            return Err(Error::WrongType);
        }
        if data.challenge != Base64UrlUnpadded::encode_string(challenge) {
            return Err(Error::WrongChallenge);
        }
        if data.origin != site.origin || data.cross_origin || data.top_origin.is_some() {
            return Err(Error::WrongOrigin);
        }
        Ok(())
    }

    fn check_authenticator_data(&self, site: &RelyingParty) -> Result<(), Error> {
        let data = &self.authenticator_data;
        if data.len() > MAX_AUTHENTICATOR_DATA {
            return Err(Error::MalformedAssertion);
        }
        let (site_hash, rest) = data
            .split_first_chunk::<32>()
            .ok_or(Error::MalformedAssertion)?;
        let ([flags, _, _, _, _], more) = rest
            .split_first_chunk::<5>()
            .ok_or(Error::MalformedAssertion)?;
        if *site_hash != <[u8; 32]>::from(Sha256::digest(site.id.as_bytes())) {
            return Err(Error::WrongRelyingParty);
        }
        if flags & USER_PRESENT == 0 {
            return Err(Error::UserNotPresent);
        }
        if flags & USER_VERIFIED == 0 {
            return Err(Error::UserNotVerified);
        }
        let backup_is_impossible = flags & BACKUP_ELIGIBLE == 0 && flags & BACKED_UP != 0;
        if backup_is_impossible || more.is_empty() != (flags & HAS_MORE_DATA == 0) {
            return Err(Error::MalformedAssertion);
        }
        Ok(())
    }
}
