#![allow(clippy::unwrap_used)]

mod common;

use std::time::{Duration, Instant};

use common::{Device, site};
use joypass_core::{
    Change, Confirmed, Error, JoyPassId, LoginRequest, PasskeyCode, PendingLogin, PendingSetup,
    Registry, SetupAnswer, SetupSecret, SetupTag, SignedChange,
};

const LIFETIME: Duration = Duration::from_secs(60);

fn registry(device: &Device) -> Registry {
    Registry::new(JoyPassId::of(&device.passkey()), device.passkey()).unwrap()
}

fn signed(registry: &Registry, device: &Device, change: Change) -> SignedChange {
    SignedChange {
        signer: device.passkey(),
        assertion: device.sign(&registry.challenge(&change)),
        change,
    }
}

fn confirmed(devices: &[&Device]) -> Confirmed {
    let mut confirmed = Confirmed::default();
    for device in devices {
        confirmed.add(PasskeyCode::of(&device.passkey()));
    }
    confirmed
}

fn request(server: u8, user: &str) -> LoginRequest {
    LoginRequest::new([server; 32], "web", user, "203.0.113.7".parse().unwrap()).unwrap()
}

#[test]
fn id_survives_text_and_rejects_typos() {
    let id = JoyPassId::of(&Device::new(1).passkey());
    let text = id.to_string();
    assert_eq!(text.len(), "joypass-".len() + 22);
    assert_eq!(text.parse(), Ok(id));
    assert_ne!(id, JoyPassId::of(&Device::new(2).passkey()));
    for bad in [
        "",
        "joypass-",
        &text[1..],
        &text[..29],
        &format!("{text}1"),
        &format!(" {text}"),
        "joypass-zzzzzzzzzzzzzzzzzzzzzz",
        "joypass-0OIl111111111111111111",
    ] {
        assert_eq!(bad.parse::<JoyPassId>(), Err(Error::InvalidId), "{bad}");
    }
}

#[test]
fn backend_cannot_replace_the_first_passkey() {
    let id = JoyPassId::of(&Device::new(1).passkey());
    assert_eq!(
        Registry::new(id, Device::new(2).passkey()).err(),
        Some(Error::PasskeyMismatch)
    );
}

#[test]
fn sign_in_works_once() {
    let device = Device::new(1);
    let registry = registry(&device);
    let now = Instant::now();
    let mut login = PendingLogin::new(request(1, "capybara"), now, LIFETIME);
    let answer = device.sign(&login.request().challenge());
    let mut approve = || {
        login.approve(
            &site(),
            &registry,
            &confirmed(&[&device]),
            &device.passkey(),
            &answer,
            now,
        )
    };
    assert_eq!(approve(), Ok(()));
    assert_eq!(approve(), Err(Error::AlreadyUsed));
}

#[test]
fn answer_fits_only_its_own_request() {
    let device = Device::new(1);
    let registry = registry(&device);
    let now = Instant::now();
    let answer = device.sign(&request(1, "capybara").challenge());
    for other in [
        request(1, "capybara"),
        request(2, "capybara"),
        request(1, "root"),
    ] {
        let mut login = PendingLogin::new(other, now, LIFETIME);
        assert_eq!(
            login.approve(
                &site(),
                &registry,
                &confirmed(&[&device]),
                &device.passkey(),
                &answer,
                now
            ),
            Err(Error::WrongChallenge)
        );
    }
}

#[test]
fn late_answer_is_rejected() {
    let device = Device::new(1);
    let now = Instant::now();
    let mut login = PendingLogin::new(request(1, "capybara"), now, LIFETIME);
    let answer = device.sign(&login.request().challenge());
    assert_eq!(
        login.approve(
            &site(),
            &registry(&device),
            &confirmed(&[&device]),
            &device.passkey(),
            &answer,
            now + LIFETIME
        ),
        Err(Error::Expired)
    );
}

#[test]
fn wrong_answer_does_not_spoil_the_request() {
    let (owner, stranger) = (Device::new(1), Device::new(2));
    let registry = registry(&owner);
    let now = Instant::now();
    let mut login = PendingLogin::new(request(1, "capybara"), now, LIFETIME);
    let challenge = login.request().challenge();
    let mut approve = |key: &Device, signer: &Device| {
        login.approve(
            &site(),
            &registry,
            &confirmed(&[&owner]),
            &key.passkey(),
            &signer.sign(&challenge),
            now,
        )
    };
    assert_eq!(approve(&stranger, &stranger), Err(Error::UnknownPasskey));
    assert_eq!(approve(&owner, &stranger), Err(Error::BadSignature));
    assert_eq!(approve(&owner, &owner), Ok(()));
}

#[test]
fn names_that_could_mislead_are_rejected() {
    let source = "203.0.113.7".parse().unwrap();
    let long = "a".repeat(65);
    for bad in [
        "",
        "capy bara",
        "capybara\n",
        "capybar\u{430}",
        "\u{202e}arabypac",
        &long,
    ] {
        assert_eq!(
            LoginRequest::new([1; 32], "web", bad, source).err(),
            Some(Error::InvalidRequest)
        );
        assert_eq!(
            LoginRequest::new([1; 32], bad, "capybara", source).err(),
            Some(Error::InvalidRequest)
        );
    }
}

#[test]
fn lost_device_is_replaced_without_changing_the_id() {
    let (old, new) = (Device::new(1), Device::new(2));
    let mut registry = registry(&old);
    let id = registry.id();
    let add = signed(&registry, &old, Change::Add(new.passkey()));
    registry.apply(&site(), &add).unwrap();
    let remove = signed(&registry, &new, Change::Remove(old.passkey()));
    registry.apply(&site(), &remove).unwrap();

    let loaded = Registry::load(&site(), id, old.passkey(), &[add, remove], None).unwrap();
    assert_eq!(loaded.id(), id);
    assert_eq!(loaded.checkpoint(), registry.checkpoint());

    let now = Instant::now();
    for (device, result) in [(&old, Err(Error::RemovedPasskey)), (&new, Ok(()))] {
        let mut login = PendingLogin::new(request(1, "capybara"), now, LIFETIME);
        let answer = device.sign(&login.request().challenge());
        assert_eq!(
            login.approve(
                &site(),
                &loaded,
                &confirmed(&[&old, &new]),
                &device.passkey(),
                &answer,
                now
            ),
            result
        );
    }
}

#[test]
fn passkey_list_cannot_be_forged_reordered_or_rolled_back() {
    let (first, second, stranger) = (Device::new(1), Device::new(2), Device::new(3));
    let empty = registry(&first);
    let id = empty.id();
    let mut registry = empty.clone();
    let add = signed(&registry, &first, Change::Add(second.passkey()));
    registry.apply(&site(), &add).unwrap();
    let early = registry.checkpoint();
    let remove = signed(&registry, &first, Change::Remove(second.passkey()));
    registry.apply(&site(), &remove).unwrap();
    let seen = Some(registry.checkpoint());
    let load = |changes: &[SignedChange], seen| {
        Registry::load(&site(), id, first.passkey(), changes, seen).err()
    };

    assert_eq!(load(&[add.clone(), remove.clone()], seen), None);
    assert_eq!(load(&[add.clone(), remove.clone()], Some(early)), None);
    assert_eq!(
        load(std::slice::from_ref(&add), seen),
        Some(Error::RolledBack)
    );
    assert_eq!(load(&[], seen), Some(Error::RolledBack));
    assert_eq!(
        load(std::slice::from_ref(&remove), None),
        Some(Error::WrongChallenge)
    );

    let own = signed(&empty, &stranger, Change::Add(stranger.passkey()));
    assert_eq!(load(&[own], None), Some(Error::UnknownPasskey));
    let mut disguised = signed(&empty, &stranger, Change::Add(stranger.passkey()));
    disguised.signer = first.passkey();
    assert_eq!(load(&[disguised], None), Some(Error::BadSignature));
    let mut swapped = add;
    swapped.change = Change::Add(stranger.passkey());
    assert_eq!(load(&[swapped], None), Some(Error::WrongChallenge));

    let again = signed(&registry, &first, Change::Add(second.passkey()));
    assert_eq!(
        registry.apply(&site(), &again),
        Err(Error::DuplicatePasskey)
    );
    let last = signed(&registry, &first, Change::Remove(first.passkey()));
    assert_eq!(registry.apply(&site(), &last), Err(Error::LastPasskey));
    assert_eq!(Some(registry.checkpoint()), seen);
}

#[test]
fn sign_in_answer_cannot_change_the_passkey_list() {
    let (owner, stranger) = (Device::new(1), Device::new(2));
    let mut registry = registry(&owner);
    let forged = SignedChange {
        change: Change::Add(stranger.passkey()),
        signer: owner.passkey(),
        assertion: owner.sign(&request(1, "capybara").challenge()),
    };
    assert_eq!(registry.apply(&site(), &forged), Err(Error::WrongChallenge));
}

#[test]
fn setup_link_works_once_and_protects_the_id() {
    let secret = SetupSecret::generate().unwrap();
    let page: SetupSecret = secret.expose().parse().unwrap();
    assert_eq!(page.mailbox(), secret.mailbox());
    assert!(!format!("{secret:?}").contains(&secret.expose()));

    let id = JoyPassId::of(&Device::new(1).passkey());
    let replaced = JoyPassId::of(&Device::new(2).passkey());
    let tag = page.tag(&id).unwrap();
    let guess = SetupSecret::generate().unwrap().tag(&replaced).unwrap();
    let now = Instant::now();
    let answer = |id, tag: &SetupTag| SetupAnswer {
        id,
        tag: *tag,
        passkey: None,
    };

    let mut late = PendingSetup::new(secret.clone(), now, LIFETIME);
    assert_eq!(
        late.accept(&answer(id, &tag), now + LIFETIME),
        Err(Error::Expired)
    );

    let mut setup = PendingSetup::new(secret, now, LIFETIME);
    for bad in [answer(replaced, &tag), answer(replaced, &guess)] {
        assert_eq!(setup.accept(&bad, now), Err(Error::InvalidLink));
    }
    assert_eq!(setup.accept(&answer(id, &tag), now), Ok(id.into()));
    assert_eq!(
        setup.accept(&answer(id, &tag), now),
        Err(Error::AlreadyUsed)
    );
}

#[test]
fn setup_link_protects_the_used_passkey() {
    let secret = SetupSecret::generate().unwrap();
    let id = JoyPassId::of(&Device::new(1).passkey());
    let used = PasskeyCode::of(&Device::new(2).passkey());
    let other = PasskeyCode::of(&Device::new(3).passkey());
    let now = Instant::now();
    let mut answer = SetupAnswer {
        id,
        tag: secret.tag(&id).unwrap(),
        passkey: Some(secret.passkey(&id, used).unwrap()),
    };
    let mut setup = PendingSetup::new(secret, now, LIFETIME);
    answer.passkey.as_mut().unwrap().code = other;
    assert_eq!(setup.accept(&answer, now), Err(Error::InvalidLink));
    answer.passkey.as_mut().unwrap().code = used;
    assert_eq!(setup.accept(&answer, now), Ok(used));
}

#[test]
fn code_survives_text_and_rejects_typos() {
    let passkey = Device::new(1).passkey();
    let code = PasskeyCode::of(&passkey);
    let text = code.to_string();
    assert_eq!(text.len(), 22);
    assert_eq!(text.parse(), Ok(code));
    assert_eq!(
        format!("joypass-{text}"),
        JoyPassId::of(&passkey).to_string()
    );
    assert_eq!(code.short().replace('-', ""), text[..12]);
    for bad in ["", &text[1..], &code.short(), &format!("{text}1")] {
        assert_eq!(bad.parse::<PasskeyCode>(), Err(Error::InvalidCode), "{bad}");
    }
}

#[test]
fn server_accepts_a_new_passkey_only_after_confirmation() {
    let (first, second, third) = (Device::new(1), Device::new(2), Device::new(3));
    let mut list = registry(&first);
    let add = signed(&list, &first, Change::Add(second.passkey()));
    list.apply(&site(), &add).unwrap();
    let own = confirmed(&[&first]);
    assert_eq!(own.check(&list, &first.passkey()), Ok(()));
    assert_eq!(
        own.check(&list, &second.passkey()),
        Err(Error::UnconfirmedPasskey)
    );
    assert_eq!(
        own.check(&list, &third.passkey()),
        Err(Error::UnknownPasskey)
    );
    assert_eq!(own.waiting(&list), [&second.passkey()]);
    let both = confirmed(&[&first, &second]);
    assert_eq!(both.check(&list, &second.passkey()), Ok(()));
    assert!(both.waiting(&list).is_empty());

    let now = Instant::now();
    let mut login = PendingLogin::new(request(1, "capybara"), now, LIFETIME);
    let challenge = login.request().challenge();
    let mut approve = |confirmed: &Confirmed, signer: &Device| {
        let answer = signer.sign(&challenge);
        login.approve(&site(), &list, confirmed, &second.passkey(), &answer, now)
    };
    assert_eq!(approve(&own, &third), Err(Error::BadSignature));
    assert_eq!(approve(&own, &second), Err(Error::UnconfirmedPasskey));
    assert_eq!(approve(&both, &second), Ok(()));
}

#[test]
fn unconfirmed_passkey_cannot_remove_a_confirmed_one() {
    let (first, stranger, new) = (Device::new(1), Device::new(2), Device::new(3));
    let mut list = registry(&first);
    for (signer, change) in [
        (&first, Change::Add(stranger.passkey())),
        (&stranger, Change::Remove(first.passkey())),
        (&stranger, Change::Add(new.passkey())),
    ] {
        let change = signed(&list, signer, change);
        list.apply(&site(), &change).unwrap();
    }
    let mut own = confirmed(&[&first]);
    assert_eq!(own.check(&list, &first.passkey()), Ok(()));
    assert_eq!(own.disputed(&list), [&first.passkey()]);
    let trusting = confirmed(&[&first, &stranger]);
    assert_eq!(
        trusting.check(&list, &first.passkey()),
        Err(Error::RemovedPasskey)
    );
    assert!(trusting.disputed(&list).is_empty());

    own.accept_removals(&list);
    own.add(PasskeyCode::of(&new.passkey()));
    assert_eq!(
        own.check(&list, &first.passkey()),
        Err(Error::RemovedPasskey)
    );
    assert_eq!(own.check(&list, &new.passkey()), Ok(()));
}
