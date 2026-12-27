use base64ct::{Base64UrlUnpadded, Encoding};
use joypass_core::{
    Answer, Assertion, Change, Error, JoyPassId, LoginMessage, Passkey, PasskeyAnswer, PasskeyCode,
    Registry, RelyingParty, SetupAnswer, SetupSecret, SignedChange, owner_challenge,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Serialize, Deserialize)]
struct Identity {
    id: JoyPassId,
    first: Passkey,
    changes: Vec<SignedChange>,
}

#[derive(Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
enum Call {
    Mailbox {
        secret: String,
    },
    OwnerChallenge {
        nonce: String,
    },
    ReadPasskey {
        data: String,
    },
    NewIdentity {
        passkey: Passkey,
    },
    CheckIdentity {
        identity: Identity,
        passkey: Passkey,
        challenge: String,
        assertion: Assertion,
    },
    ConnectServer {
        secret: String,
        id: JoyPassId,
        passkey: Option<Passkey>,
    },
    ListPasskeys {
        identity: Identity,
    },
    ReadSignIn {
        id: String,
        message: LoginMessage,
    },
    ApproveSignIn {
        message: LoginMessage,
        identity: Identity,
        passkey: Passkey,
        assertion: Assertion,
    },
    PrepareChange {
        identity: Identity,
        change: Change,
    },
    ApplyChange {
        identity: Identity,
        signed: SignedChange,
    },
}

fn load(identity: &Identity) -> Result<Registry, Error> {
    let site = RelyingParty::joypass();
    Registry::load(
        &site,
        identity.id,
        identity.first.clone(),
        &identity.changes,
        None,
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn check(
    identity: &Identity,
    passkey: &Passkey,
    challenge: &[u8],
    assertion: &Assertion,
) -> Result<(), Error> {
    if !load(identity)?.is_active(passkey) {
        return Err(Error::UnknownPasskey);
    }
    assertion.verify(&RelyingParty::joypass(), challenge, passkey)
}

fn run(call: Call) -> Result<Value, Error> {
    Ok(match call {
        Call::Mailbox { secret } => {
            let secret: SetupSecret = secret.parse()?;
            json!(hex(&secret.mailbox()))
        }
        Call::OwnerChallenge { nonce } => {
            let mut bytes = [0; 32];
            Base64UrlUnpadded::decode(&nonce, &mut bytes).map_err(|_| Error::WrongChallenge)?;
            json!(Base64UrlUnpadded::encode_string(&owner_challenge(&bytes)))
        }
        Call::ReadPasskey { data } => {
            let data = Base64UrlUnpadded::decode_vec(&data).map_err(|_| Error::InvalidPasskey)?;
            json!(Passkey::from_authenticator_data(&data)?)
        }
        Call::NewIdentity { passkey } => json!(Identity {
            id: JoyPassId::of(&passkey),
            first: passkey,
            changes: Vec::new(),
        }),
        Call::CheckIdentity {
            identity,
            passkey,
            challenge,
            assertion,
        } => {
            let challenge = Base64UrlUnpadded::decode_vec(&challenge);
            let challenge = challenge.map_err(|_| Error::WrongChallenge)?;
            check(&identity, &passkey, &challenge, &assertion)?;
            Value::Null
        }
        Call::ListPasskeys { identity } => {
            let registry = load(&identity)?;
            let known = registry.known().iter().map(|passkey| {
                let code = PasskeyCode::of(passkey);
                json!({
                    "passkey": passkey,
                    "code": code,
                    "short": code.short(),
                    "is_active": registry.is_active(passkey),
                })
            });
            json!(known.collect::<Vec<_>>())
        }
        Call::ConnectServer {
            secret,
            id,
            passkey,
        } => {
            let secret: SetupSecret = secret.parse()?;
            let tag = secret.tag(&id)?;
            let passkey = passkey.map(|passkey| secret.passkey(&id, PasskeyCode::of(&passkey)));
            let passkey = passkey.transpose()?;
            json!(SetupAnswer { id, tag, passkey })
        }
        Call::ReadSignIn { id, message } => {
            let request = &message.request;
            let challenge = request.challenge();
            if message.version != 1 || hex(&challenge) != id {
                return Err(Error::InvalidRequest);
            }
            json!({
                "server": request.server_name(),
                "user": request.user(),
                "source": request.source(),
                "challenge": Base64UrlUnpadded::encode_string(&challenge),
            })
        }
        Call::ApproveSignIn {
            message,
            identity,
            passkey,
            assertion,
        } => {
            if !message.owners.contains(&identity.id) {
                return Err(Error::PasskeyMismatch);
            }
            if !load(&identity)?.is_known(&passkey) {
                return Err(Error::UnknownPasskey);
            }
            let challenge = message.request.challenge();
            assertion.verify(&RelyingParty::joypass(), &challenge, &passkey)?;
            json!(Answer::Passkey(Box::new(PasskeyAnswer {
                id: identity.id,
                first: identity.first,
                changes: identity.changes,
                passkey,
                assertion,
            })))
        }
        Call::PrepareChange { identity, change } => {
            let challenge = load(&identity)?.challenge(&change);
            json!(Base64UrlUnpadded::encode_string(&challenge))
        }
        Call::ApplyChange {
            mut identity,
            signed,
        } => {
            load(&identity)?.apply(&RelyingParty::joypass(), &signed)?;
            identity.changes.push(signed);
            json!(identity)
        }
    })
}

pub fn answer(input: &[u8]) -> String {
    let result = match serde_json::from_slice(input) {
        Ok(call) => run(call).map_err(|error| error.to_string()),
        Err(_) => Err("invalid data".to_owned()),
    };
    match result {
        Ok(value) => json!({ "ok": value }),
        Err(error) => json!({ "error": error }),
    }
    .to_string()
}
