use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use joypass_core::{
    Answer, DeliveryKey, Hello, JoyPassId, LoginMessage, Outcome, PasskeyList, SetupAnswer,
    SetupOffer, Unknown,
};
use ureq::Agent;
use ureq::http::Response;
use ureq::tls::{RootCerts, TlsConfig};

const HOLD: u64 = 25;
const TIMEOUT: Duration = Duration::from_secs(HOLD + 10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ANSWER: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    Unavailable(String),
    Refused(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(reason) => {
                write!(f, "the JoyPass service is not available: {reason}")
            }
            Self::Refused(status) => write!(f, "the JoyPass service refused the request: {status}"),
        }
    }
}

impl std::error::Error for Error {}

fn unavailable(error: impl fmt::Display) -> Error {
    Error::Unavailable(error.to_string())
}

pub enum Reply {
    Answer(Box<Answer>),
    Waiting(Vec<JoyPassId>),
}

#[derive(Clone)]
pub struct Service {
    agent: Agent,
    address: String,
    authorization: String,
}

impl Service {
    pub fn new(address: &str, key: &DeliveryKey) -> Self {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        let agent = Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("joypass/", env!("CARGO_PKG_VERSION")))
            .tls_config(tls)
            .build()
            .into();
        Self {
            agent,
            address: address.trim_end_matches('/').to_owned(),
            authorization: format!("Bearer {}", key.expose()),
        }
    }

    fn send(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        let response = self
            .agent
            .put(format!("{}/v1/server/{path}", self.address))
            .header("Authorization", &self.authorization)
            .content_type("application/json")
            .send(body)
            .map_err(unavailable)?;
        read(response)
    }

    fn tell(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, Error> {
        match self.send(path, body)? {
            (200..300, body) => Ok(body),
            (status, _) => Err(refusal(status)),
        }
    }

    pub fn hello(&self, hello: &Hello) -> Result<Vec<JoyPassId>, Error> {
        let body = self.tell("hello", &encode(hello)?)?;
        decode::<Unknown>(&body).map(|answer| answer.unknown)
    }

    pub fn send_list(&self, list: &PasskeyList) -> Result<(), Error> {
        self.tell("list", &encode(list)?).map(drop)
    }

    pub fn offer_setup(
        &self,
        mailbox: &str,
        offer: &SetupOffer,
        hold: bool,
    ) -> Result<Option<SetupAnswer>, Error> {
        let hold = if hold { HOLD } else { 0 };
        let path = format!("setup/{mailbox}?hold={hold}");
        match self.send(&path, &encode(offer)?)? {
            (200, body) => decode(&body).map(Some),
            (202, _) => Ok(None),
            (status, _) => Err(refusal(status)),
        }
    }

    pub fn cancel_setup(&self, mailbox: &str) -> Result<(), Error> {
        self.tell(&format!("setup/{mailbox}/cancel"), b"").map(drop)
    }

    pub fn sign_in(&self, id: &str, message: &LoginMessage) -> Result<Reply, Error> {
        let path = format!("sign-in/{id}?hold={HOLD}");
        match self.send(&path, &encode(message)?)? {
            (200, body) => decode(&body).map(|answer| Reply::Answer(Box::new(answer))),
            (202, body) => decode::<Unknown>(&body).map(|answer| Reply::Waiting(answer.unknown)),
            (status, _) => Err(refusal(status)),
        }
    }

    pub fn end_sign_in(&self, id: &str, outcome: Outcome) -> Result<(), Error> {
        self.tell(&format!("sign-in/{id}/end"), &encode(&outcome)?)
            .map(drop)
    }
}

fn read(mut response: Response<ureq::Body>) -> Result<(u16, Vec<u8>), Error> {
    let status = response.status().as_u16();
    let body = response.body_mut().with_config().limit(MAX_ANSWER);
    body.read_to_vec()
        .map(|body| (status, body))
        .map_err(unavailable)
}

fn refusal(status: u16) -> Error {
    if status == 429 || status >= 500 {
        Error::Unavailable(format!("status {status}"))
    } else {
        Error::Refused(status)
    }
}

fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(unavailable)
}

fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(unavailable)
}
