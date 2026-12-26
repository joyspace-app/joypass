mod common;

use common::unhex;
use joypass_core::{Algorithm, Assertion, Error, Passkey, RelyingParty};

struct Vector {
    passkey: &'static str,
    challenge: &'static str,
    authenticator_data: &'static str,
    client_data_json: &'static str,
    signature: &'static str,
}

const WITHOUT_USER_VERIFICATION: Vector = Vector {
    passkey: "04afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220",
    challenge: "39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408",
    authenticator_data: "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000",
    client_data_json: r#"{"type":"webauthn.get","challenge":"OcDnUhQXulTUPo3JUXT0I97pvzzYBP9tZchXyav01Ag","origin":"https://example.org","crossOrigin":false}"#,
    signature: "3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87",
};

const CROSS_ORIGIN: Vector = Vector {
    passkey: "0422200a473f90b11078851550d03b4e44a2279f8c4eca27b3153dedfe03e4e97dcbd0be95e746ad6f5a8191be11756e4c0420e72f65b466d39bc56b8b123a9c6e",
    challenge: "876aa517ba83fdee65fcffdbca4c84eeae5d54f8041a1fc85c991e5bbb273137",
    authenticator_data: "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50500000000",
    client_data_json: r#"{"type":"webauthn.get","challenge":"h2qlF7qD_e5l_P_bykyE7q5dVPgEGh_IXJkeW7snMTc","origin":"https://example.org","crossOrigin":true,"extraData":"clientDataJSON may be extended with additional fields in the future, such as this: 92pcTVD0Aby-q4dtmj6efg"}"#,
    signature: "3046022100eb12fcf23b12764c0f122e22371fab92e283879fd798f38ee1841c951b6e40e7022100c76237ff9db77b3c56f30837cda6a09acfa2e915544e609c0733b1184036d1cf",
};

const TOP_ORIGIN: Vector = Vector {
    passkey: "04a1c47c1d82da4ebe82cd72207102b380670701993bc35398ae2e5726427fe01d86c1080d82987028c7f54ecb1b01185de243b359294a0ed210cd47480f0adc88",
    challenge: "d54a5c8ca4b62a8e3bb321e3b2bc73856f85a10150db2939ac195739eb1ea066",
    authenticator_data: "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50500000000",
    client_data_json: r#"{"type":"webauthn.get","challenge":"1UpcjKS2Ko47syHjsrxzhW-FoQFQ2yk5rBlXOeseoGY","origin":"https://example.org","crossOrigin":true,"topOrigin":"https://example.com","extraData":"clientDataJSON may be extended with additional fields in the future, such as this: UiFoJMVRQHDAFWFi4vxUpQ"}"#,
    signature: "3045022100b5a70c81780d5fcc9a4f2ae9caae99058f8accaf58b91fb59329646c28ac6ffc022012e101c165db3c8e9957f0c54dd6ca9b56bc3bd2f280bd2faa6c1d02c6e5c171",
};

const USER_VERIFIED: Vector = Vector {
    passkey: "041cf27f25da591208a4239c2e324f104f585525479a29edeedd830f48e77aeae559e4b7da6c0106e206ce390c93ab98a15a5ec3887e57f0cc2bece803b920c423",
    challenge: "b1106fa46a57bef1781511c0557dc898a03413d5f0f17d244630c194c7e1adb5",
    authenticator_data: "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50d00000000",
    client_data_json: r#"{"type":"webauthn.get","challenge":"sRBvpGpXvvF4FRHAVX3ImKA0E9Xw8X0kRjDBlMfhrbU","origin":"https://example.org","crossOrigin":false,"extraData":"clientDataJSON may be extended with additional fields in the future, such as this: AZMwyMxIbD8-uguFNp6r8Q"}"#,
    signature: "30450220694969d3ee928de6f02ef23a9c644d7d779916451734a94b432542f498a1ebe90221008b0819c824218a97152cd099c55bfb1477b29d900a49a64018314f9bfccda163",
};

fn verify(vector: &Vector, signature: &str) -> Result<(), Error> {
    let site = RelyingParty {
        id: "example.org".into(),
        origin: "https://example.org".into(),
    };
    let assertion = Assertion {
        authenticator_data: unhex(vector.authenticator_data),
        client_data_json: vector.client_data_json.as_bytes().to_vec(),
        signature: unhex(signature),
    };
    let passkey = Passkey::new(Algorithm::Es256, &unhex(vector.passkey))?;
    assertion.verify(&site, &unhex(vector.challenge), &passkey)
}

#[test]
fn w3c_user_verified_vector_is_accepted() {
    assert_eq!(verify(&USER_VERIFIED, USER_VERIFIED.signature), Ok(()));
}

#[test]
fn w3c_vector_with_a_foreign_signature_is_rejected() {
    assert_eq!(
        verify(&USER_VERIFIED, WITHOUT_USER_VERIFICATION.signature),
        Err(Error::BadSignature)
    );
}

#[test]
fn w3c_vectors_outside_our_policy_are_rejected() {
    for (vector, error) in [
        (WITHOUT_USER_VERIFICATION, Error::UserNotVerified),
        (CROSS_ORIGIN, Error::WrongOrigin),
        (TOP_ORIGIN, Error::WrongOrigin),
    ] {
        assert_eq!(verify(&vector, vector.signature), Err(error));
    }
}
