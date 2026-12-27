use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{Error, Passkey, PasskeyCode, Registry};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmed {
    passkeys: BTreeSet<PasskeyCode>,
}

impl Confirmed {
    pub fn contains(&self, passkey: &Passkey) -> bool {
        self.passkeys.contains(&PasskeyCode::of(passkey))
    }

    pub fn add(&mut self, code: PasskeyCode) {
        self.passkeys.insert(code);
    }

    pub fn check(&self, registry: &Registry, passkey: &Passkey) -> Result<(), Error> {
        if !registry.is_known(passkey) {
            return Err(Error::UnknownPasskey);
        }
        match registry.remover(passkey) {
            Some(signer) if self.contains(signer) || !self.contains(passkey) => {
                Err(Error::RemovedPasskey)
            }
            None if !self.contains(passkey) => Err(Error::UnconfirmedPasskey),
            _ => Ok(()),
        }
    }

    pub fn waiting<'a>(&self, registry: &'a Registry) -> Vec<&'a Passkey> {
        let active = registry.active().iter();
        active.filter(|passkey| !self.contains(passkey)).collect()
    }

    pub fn disputed<'a>(&self, registry: &'a Registry) -> Vec<&'a Passkey> {
        let is_disputed = |passkey: &&Passkey| {
            !registry.is_active(passkey) && self.check(registry, passkey).is_ok()
        };
        registry.known().iter().filter(is_disputed).collect()
    }

    pub fn forget(&mut self, code: PasskeyCode) {
        self.passkeys.remove(&code);
    }

    pub fn accept_removals(&mut self, registry: &Registry) {
        for passkey in registry.known() {
            if !registry.is_active(passkey) {
                self.passkeys.remove(&PasskeyCode::of(passkey));
            }
        }
    }
}
