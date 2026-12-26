use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{DeliveryKey, JoyPassId};

const CONTINUE_SECONDS: u64 = 55;
const PASSKEY_SECONDS: u64 = 120;
const WAITING_PLACES: usize = 6;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server_id: [u8; 32],
    pub server_name: String,
    pub users: BTreeMap<String, Vec<JoyPassId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continue_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_places: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_key: Option<DeliveryKey>,
}

impl Config {
    pub const PATH: &str = "/etc/joypass/config.json";

    pub fn continue_wait(&self) -> Duration {
        limited(self.continue_seconds, CONTINUE_SECONDS)
    }

    pub fn places(&self) -> usize {
        self.waiting_places.unwrap_or(WAITING_PLACES)
    }

    pub fn passkey_wait(&self) -> Duration {
        limited(self.passkey_seconds, PASSKEY_SECONDS)
    }
}

fn limited(seconds: Option<u64>, limit: u64) -> Duration {
    Duration::from_secs(seconds.unwrap_or(limit).min(limit))
}
