use serde::{Deserialize, Serialize};

use crate::digest::hash;
use crate::{Assertion, Error, JoyPassId, Passkey, RelyingParty};

const MAX_CHANGES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Add(Passkey),
    Remove(Passkey),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedChange {
    pub change: Change,
    pub signer: Passkey,
    pub assertion: Assertion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub changes: usize,
    #[serde(with = "crate::wire::base64")]
    pub head: [u8; 32],
}

#[derive(Clone, Debug)]
struct SignedRemoval {
    passkey: Passkey,
    signer: Passkey,
}

#[derive(Clone, Debug)]
pub struct Registry {
    id: JoyPassId,
    active: Vec<Passkey>,
    known: Vec<Passkey>,
    removed: Vec<SignedRemoval>,
    checkpoint: Checkpoint,
}

impl Registry {
    pub fn new(id: JoyPassId, first: Passkey) -> Result<Self, Error> {
        if JoyPassId::of(&first) != id {
            return Err(Error::PasskeyMismatch);
        }
        Ok(Self {
            id,
            active: vec![first.clone()],
            known: vec![first],
            removed: Vec::new(),
            checkpoint: Checkpoint {
                changes: 0,
                head: hash("joypass passkey list v1", &[id.as_bytes()]),
            },
        })
    }

    pub fn load(
        site: &RelyingParty,
        id: JoyPassId,
        first: Passkey,
        changes: &[SignedChange],
        seen: Option<Checkpoint>,
    ) -> Result<Self, Error> {
        let mut registry = Self::new(id, first)?;
        let mut includes_seen = seen.is_none_or(|seen| seen == registry.checkpoint);
        for change in changes {
            registry.apply(site, change)?;
            includes_seen |= seen == Some(registry.checkpoint);
        }
        if includes_seen {
            Ok(registry)
        } else {
            Err(Error::RolledBack)
        }
    }

    pub fn id(&self) -> JoyPassId {
        self.id
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    pub fn active(&self) -> &[Passkey] {
        &self.active
    }

    pub fn is_active(&self, passkey: &Passkey) -> bool {
        self.active.contains(passkey)
    }

    pub fn known(&self) -> &[Passkey] {
        &self.known
    }

    pub fn is_known(&self, passkey: &Passkey) -> bool {
        self.known.contains(passkey)
    }

    pub(crate) fn remover(&self, passkey: &Passkey) -> Option<&Passkey> {
        let removal = self.removed.iter().find(|one| one.passkey == *passkey);
        removal.map(|one| &one.signer)
    }

    pub fn challenge(&self, change: &Change) -> [u8; 32] {
        let (action, passkey): (&[u8], _) = match change {
            Change::Add(passkey) => (b"add", passkey),
            Change::Remove(passkey) => (b"remove", passkey),
        };
        hash(
            "joypass passkey change v1",
            &[
                self.id.as_bytes(),
                &self.checkpoint.head,
                action,
                passkey.algorithm().name().as_bytes(),
                passkey.as_bytes(),
            ],
        )
    }

    pub fn apply(&mut self, site: &RelyingParty, signed: &SignedChange) -> Result<(), Error> {
        if self.checkpoint.changes >= MAX_CHANGES {
            return Err(Error::TooManyChanges);
        }
        if !self.is_active(&signed.signer) {
            return Err(Error::UnknownPasskey);
        }
        let head = self.challenge(&signed.change);
        signed.assertion.verify(site, &head, &signed.signer)?;
        match &signed.change {
            Change::Add(passkey) => {
                if self.known.contains(passkey) {
                    return Err(Error::DuplicatePasskey);
                }
                self.active.push(passkey.clone());
                self.known.push(passkey.clone());
            }
            Change::Remove(passkey) => {
                if !self.is_active(passkey) {
                    return Err(Error::UnknownPasskey);
                }
                if self.active.len() == 1 {
                    return Err(Error::LastPasskey);
                }
                self.active.retain(|active| active != passkey);
                self.removed.push(SignedRemoval {
                    passkey: passkey.clone(),
                    signer: signed.signer.clone(),
                });
            }
        }
        self.checkpoint = Checkpoint {
            changes: self.checkpoint.changes + 1,
            head,
        };
        Ok(())
    }
}
