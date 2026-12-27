use std::env;
use std::error::Error;
use std::io;

use base64ct::{Base64UrlUnpadded, Encoding};
use joypass_core::{
    Algorithm, Answer, Assertion, Change, JoyPassId, LoginMessage, Passkey, PasskeyAnswer,
    PasskeyCode, Registry, SetupAnswer, SetupSecret, SignedChange,
};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, Signer};
use p256::ecdsa;
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

enum Key {
    Es256(ecdsa::SigningKey),
    MlDsa44(Box<ml_dsa::SigningKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
}

impl Key {
    fn passkey(&self) -> std::result::Result<Passkey, joypass_core::Error> {
        match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                Passkey::new(Algorithm::Es256, point.as_bytes())
            }
            Self::MlDsa44(key) => Passkey::new(Algorithm::MlDsa44, &key.verifying_key().encode()),
            Self::MlDsa65(key) => Passkey::new(Algorithm::MlDsa65, &key.verifying_key().encode()),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let signature: ecdsa::Signature = key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Self::MlDsa44(key) => key.sign(message).encode().to_vec(),
            Self::MlDsa65(key) => key.sign(message).encode().to_vec(),
        }
    }
}

struct Device(Key);

impl Device {
    fn new(seed: &str) -> Result<Self> {
        let (algorithm, seed) = seed.split_once(':').unwrap_or(("es256", seed));
        let seed = [seed.parse()?; 32];
        Ok(Self(match algorithm {
            "es256" => Key::Es256(ecdsa::SigningKey::from_slice(&seed)?),
            "ml-dsa-44" => Key::MlDsa44(Box::new(ml_dsa::SigningKey::from_seed(&seed.into()))),
            "ml-dsa-65" => Key::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(&seed.into()))),
            _ => return Err("unknown passkey algorithm".into()),
        }))
    }

    fn passkey(&self) -> Result<Passkey> {
        Ok(self.0.passkey()?)
    }

    fn sign(&self, challenge: &[u8]) -> Assertion {
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://pass.joyspace.app","crossOrigin":false}}"#,
            Base64UrlUnpadded::encode_string(challenge)
        )
        .into_bytes();
        let mut authenticator_data = Sha256::digest(b"pass.joyspace.app").to_vec();
        authenticator_data.extend([0x1D, 0, 0, 0, 0]);
        let mut message = authenticator_data.clone();
        message.extend_from_slice(&Sha256::digest(&client_data_json));
        Assertion {
            authenticator_data,
            client_data_json,
            signature: self.0.sign(&message),
        }
    }
}

fn read_step(step: &str) -> Option<(Device, Change)> {
    step.match_indices(['+', '-']).find_map(|(place, sign)| {
        let signer = Device::new(&step[..place]).ok()?;
        let target = Device::new(&step[place + 1..]).ok()?.passkey().ok()?;
        let change = if sign == "+" {
            Change::Add
        } else {
            Change::Remove
        };
        Some((signer, change(target)))
    })
}

fn history(owner: &Device, steps: &str) -> Result<Vec<SignedChange>> {
    let first = owner.passkey()?;
    let mut registry = Registry::new(JoyPassId::of(&first), first)?;
    let mut changes = Vec::new();
    for step in steps.split(',').filter(|step| !step.is_empty()) {
        let (signer, change) = read_step(step).ok_or("a step is SIGNER+NEW or SIGNER-OLD")?;
        let signed = SignedChange {
            signer: signer.passkey()?,
            assertion: signer.sign(&registry.challenge(&change)),
            change,
        };
        registry.apply(&joypass_core::RelyingParty::joypass(), &signed)?;
        changes.push(signed);
    }
    Ok(changes)
}

fn answer(owner: &Device, signer: &Device, claimed: &Device, steps: &str) -> Result<Answer> {
    let message: LoginMessage = serde_json::from_reader(io::stdin())?;
    let first = owner.passkey()?;
    Ok(Answer::Passkey(Box::new(PasskeyAnswer {
        id: JoyPassId::of(&first),
        first,
        changes: history(owner, steps)?,
        passkey: claimed.passkey()?,
        assertion: signer.sign(&message.request.challenge()),
    })))
}

fn main() -> Result<()> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let answer = match arguments.as_slice() {
        ["id", seed] => {
            println!("{}", JoyPassId::of(&Device::new(seed)?.passkey()?));
            return Ok(());
        }
        ["code", seed] => {
            println!("{}", PasskeyCode::of(&Device::new(seed)?.passkey()?));
            return Ok(());
        }
        ["connect", seed, link, used @ ..] => {
            let id = JoyPassId::of(&Device::new(seed)?.passkey()?);
            let (_, secret) = link.split_once('#').ok_or("the link has no secret")?;
            let secret: SetupSecret = secret.parse()?;
            let answer = SetupAnswer {
                id,
                tag: secret.tag(&id)?,
                passkey: match used {
                    [used] => {
                        let code = PasskeyCode::of(&Device::new(used)?.passkey()?);
                        Some(secret.passkey(&id, code)?)
                    }
                    _ => None,
                },
            };
            println!("{}", serde_json::to_string(&answer)?);
            return Ok(());
        }
        ["sign", owner] => {
            let owner = Device::new(owner)?;
            answer(&owner, &owner, &owner, "")?
        }
        ["forge", owner, stranger] => {
            let (owner, stranger) = (Device::new(owner)?, Device::new(stranger)?);
            answer(&owner, &stranger, &owner, "")?
        }
        ["list", owner, steps, signer] => {
            let (owner, signer) = (Device::new(owner)?, Device::new(signer)?);
            answer(&owner, &signer, &signer, steps)?
        }
        _ => {
            return Err(
                "usage: joypass-stand id|code|connect|sign|forge|list [ALGORITHM:]SEED [LINK|SEED|STEPS] [SEED]"
                    .into(),
            );
        }
    };
    println!("{}", serde_json::to_string(&answer)?);
    Ok(())
}
