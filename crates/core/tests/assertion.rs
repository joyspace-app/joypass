mod common;

use common::{Device, site};
use joypass_core::{Error, RelyingParty};

const CHALLENGE: [u8; 32] = [7; 32];

#[test]
fn valid_response_is_accepted() {
    let device = Device::new(1);
    let assertion = device.sign(&CHALLENGE);
    assert_eq!(
        assertion.verify(&site(), &CHALLENGE, &device.passkey()),
        Ok(())
    );
}

#[test]
fn every_signed_byte_matters() {
    let device = Device::new(1);
    let good = device.sign(&CHALLENGE);
    for i in 0..good.authenticator_data.len() {
        let mut bad = good.clone();
        bad.authenticator_data[i] ^= 0x20;
        assert!(
            bad.verify(&site(), &CHALLENGE, &device.passkey()).is_err(),
            "authenticator data byte {i}"
        );
    }
    for i in 0..good.client_data_json.len() {
        let mut bad = good.clone();
        bad.client_data_json[i] ^= 0x01;
        assert!(
            bad.verify(&site(), &CHALLENGE, &device.passkey()).is_err(),
            "client data byte {i}"
        );
    }
    for i in 0..good.signature.len() {
        let mut bad = good.clone();
        bad.signature[i] ^= 0x01;
        assert!(
            bad.verify(&site(), &CHALLENGE, &device.passkey()).is_err(),
            "signature byte {i}"
        );
    }
}

#[test]
fn signed_but_wrong_responses_are_rejected() {
    let device = Device::new(1);
    let other_site = RelyingParty {
        id: "pass.joyspace.app.evil.example".into(),
        origin: "https://pass.joyspace.app.evil.example".into(),
    };
    let other_id = RelyingParty {
        id: "evil.example".into(),
        ..site()
    };
    for (assertion, error) in [
        (
            device.sign_with(&site(), "webauthn.create", &CHALLENGE, 0x1D),
            Error::WrongType,
        ),
        (device.sign(&[8; 32]), Error::WrongChallenge),
        (
            device.sign_with(&other_site, "webauthn.get", &CHALLENGE, 0x1D),
            Error::WrongOrigin,
        ),
        (
            device.sign_with(&other_id, "webauthn.get", &CHALLENGE, 0x1D),
            Error::WrongRelyingParty,
        ),
        (
            device.sign_with(&site(), "webauthn.get", &CHALLENGE, 0x04),
            Error::UserNotPresent,
        ),
        (
            device.sign_with(&site(), "webauthn.get", &CHALLENGE, 0x01),
            Error::UserNotVerified,
        ),
        (
            device.sign_with(&site(), "webauthn.get", &CHALLENGE, 0x15),
            Error::MalformedAssertion,
        ),
        (
            device.sign_with(&site(), "webauthn.get", &CHALLENGE, 0x85),
            Error::MalformedAssertion,
        ),
        (Device::new(2).sign(&CHALLENGE), Error::BadSignature),
    ] {
        assert_eq!(
            assertion.verify(&site(), &CHALLENGE, &device.passkey()),
            Err(error)
        );
    }
}

#[test]
fn duplicate_fields_short_and_huge_inputs_are_rejected() {
    let device = Device::new(1);
    let good = device.sign(&CHALLENGE);
    let text = String::from_utf8(good.client_data_json.clone()).unwrap();
    let duplicate = text.replacen('{', r#"{"origin":"https://evil.example","#, 1);
    let padded = format!("{text}{}", " ".repeat(5000));
    for assertion in [
        device.seal(good.authenticator_data.clone(), duplicate.into_bytes()),
        device.seal(good.authenticator_data.clone(), padded.into_bytes()),
        device.seal(good.authenticator_data[..36].to_vec(), text.into_bytes()),
    ] {
        assert_eq!(
            assertion.verify(&site(), &CHALLENGE, &device.passkey()),
            Err(Error::MalformedAssertion)
        );
    }
}
