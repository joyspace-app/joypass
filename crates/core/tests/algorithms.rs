#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use common::{Device, site};
use joypass_core::{
    Algorithm, Assertion, Change, Error, JoyPassId, Passkey, Registry, SignedChange,
};
use serde::Deserialize;

const CHALLENGE: [u8; 32] = [7; 32];
const FROM_OPENSSL: [&str; 2] = [
    include_str!("vectors/openssl-ml-dsa-44.json"),
    include_str!("vectors/openssl-ml-dsa-65.json"),
];

#[derive(Deserialize)]
struct Vector {
    passkey: Passkey,
    challenge: String,
    assertion: Assertion,
}

fn devices() -> [Device; 3] {
    [Device::new(1), Device::ml_dsa_44(1), Device::ml_dsa_65(1)]
}

fn created(cose: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 32];
    data.push(0x5D);
    data.extend([0; 20]);
    data.extend([0, 3, 9, 9, 9]);
    data.extend(cose);
    data
}

fn ml_dsa_cose(passkey: &Passkey) -> Vec<u8> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let text = String::from(passkey.clone());
    let key = Base64UrlUnpadded::decode_vec(text.split_once(':').unwrap().1).unwrap();
    let algorithm = match passkey.algorithm() {
        Algorithm::MlDsa44 => 47,
        _ => 48,
    };
    let length = u16::try_from(key.len()).unwrap().to_be_bytes();
    let mut cose = vec![0xA3, 0x01, 0x07, 0x03, 0x38, algorithm, 0x20, 0x59];
    cose.extend(length);
    cose.extend(key);
    cose
}

#[test]
fn signatures_made_by_openssl_are_accepted() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    for text in FROM_OPENSSL {
        let vector: Vector = serde_json::from_str(text).unwrap();
        let challenge = Base64UrlUnpadded::decode_vec(&vector.challenge).unwrap();
        let verify = |assertion: &Assertion| assertion.verify(&site(), &challenge, &vector.passkey);
        assert_eq!(verify(&vector.assertion), Ok(()));
        for i in (0..vector.assertion.signature.len()).step_by(97) {
            let mut bad = vector.assertion.clone();
            bad.signature[i] ^= 0x01;
            assert_eq!(verify(&bad), Err(Error::BadSignature), "byte {i}");
        }
    }
}

#[test]
fn every_algorithm_checks_only_its_own_signatures() {
    let devices = devices();
    for (i, owner) in devices.iter().enumerate() {
        for (j, signer) in devices.iter().enumerate() {
            let result = signer
                .sign(&CHALLENGE)
                .verify(&site(), &CHALLENGE, &owner.passkey());
            let expected = if i == j {
                Ok(())
            } else {
                Err(Error::BadSignature)
            };
            assert_eq!(result, expected);
        }
        let mut cut = owner.sign(&CHALLENGE);
        cut.signature.pop();
        let mut long = owner.sign(&CHALLENGE);
        long.signature.push(0);
        for bad in [cut, long] {
            assert_eq!(
                bad.verify(&site(), &CHALLENGE, &owner.passkey()),
                Err(Error::BadSignature)
            );
        }
    }
    let ids: BTreeSet<_> = devices
        .iter()
        .map(|d| JoyPassId::of(&d.passkey()))
        .collect();
    assert_eq!(ids.len(), 3);
}

#[test]
fn passkey_text_names_its_algorithm() {
    for device in devices() {
        let text = String::from(device.passkey());
        assert_eq!(Passkey::try_from(text.clone()), Ok(device.passkey()));
        let (name, key) = text.split_once(':').unwrap();
        let other = if name == "es256" {
            "ml-dsa-44"
        } else {
            "es256"
        };
        for bad in [
            key.to_owned(),
            format!("{other}:{key}"),
            format!("rs256:{key}"),
            format!("{name}:{}", &key[..key.len() - 4]),
            format!("{text}AAAA"),
        ] {
            assert_eq!(Passkey::try_from(bad), Err(Error::InvalidPasskey));
        }
    }
}

#[test]
fn new_passkey_is_read_from_authenticator_data() {
    for device in [Device::ml_dsa_44(1), Device::ml_dsa_65(1)] {
        let good = created(&ml_dsa_cose(&device.passkey()));
        assert_eq!(
            Passkey::from_authenticator_data(&good),
            Ok(device.passkey())
        );
        let mut with_extensions = good.clone();
        with_extensions.extend([0xA0]);
        assert_eq!(
            Passkey::from_authenticator_data(&with_extensions),
            Ok(device.passkey())
        );
        let mut without_credential = good.clone();
        without_credential[32] = 0x1D;
        let mut other_algorithm = good.clone();
        other_algorithm[63] = 49;
        for bad in [
            &without_credential,
            &other_algorithm,
            &good[..good.len() - 1],
            &good[..54],
            &[][..],
        ] {
            assert_eq!(
                Passkey::from_authenticator_data(bad),
                Err(Error::InvalidPasskey)
            );
        }
    }
}

#[test]
fn ordinary_passkey_can_be_replaced_with_a_post_quantum_one() {
    let (old, new) = (Device::new(1), Device::ml_dsa_65(2));
    let id = JoyPassId::of(&old.passkey());
    let mut registry = Registry::new(id, old.passkey()).unwrap();
    let mut changes = Vec::new();
    for (device, change) in [
        (&old, Change::Add(new.passkey())),
        (&new, Change::Remove(old.passkey())),
    ] {
        let signed = SignedChange {
            signer: device.passkey(),
            assertion: device.sign(&registry.challenge(&change)),
            change,
        };
        registry.apply(&site(), &signed).unwrap();
        changes.push(signed);
    }
    let loaded = Registry::load(&site(), id, old.passkey(), &changes, None).unwrap();
    assert!(loaded.is_active(&new.passkey()));
    assert!(!loaded.is_active(&old.passkey()));
}
