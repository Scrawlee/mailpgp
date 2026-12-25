use mailpgp::{Directory, Error, Key, Request, Status, Step, seal_message};
use pgp::composed::{
    ArmorOptions, EncryptionCaps, KeyType, Message, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;

fn secret(encrypts: bool) -> SignedSecretKey {
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id("Bob <bob@proton.me>".into());
    if encrypts {
        let subkey = SubkeyParamsBuilder::default()
            .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            .can_sign(false)
            .can_encrypt(EncryptionCaps::All)
            .can_authenticate(false)
            .build()
            .unwrap();
        params.subkeys(vec![subkey]);
    }
    params.build().unwrap().generate(&mut rand::rng()).unwrap()
}

fn armored(secret: &SignedSecretKey) -> String {
    SignedPublicKey::from(secret.clone())
        .to_armored_string(ArmorOptions::default())
        .unwrap()
}

/// What the recipient reads: the MIME entity inside the encrypted part.
fn open(sealed: &[u8], secret: &SignedSecretKey) -> String {
    let text = std::str::from_utf8(sealed).unwrap();
    let start = text.find("-----BEGIN PGP MESSAGE-----").unwrap();
    let end = text.find("-----END PGP MESSAGE-----").unwrap();
    let (message, _) = Message::from_string(&text[start..end + 27]).unwrap();
    let mut message = message.decrypt(&"".into(), secret).unwrap();
    String::from_utf8(message.as_data_vec().unwrap()).unwrap()
}

const MAIL: &str = "From: Shop <shop@example.com>\r\n\
    To: bob@proton.me\r\n\
    Subject: Your order\r\n\
    MIME-Version: 1.0\r\n\
    Content-Type: multipart/alternative;\r\n\
    \tboundary=\"b\"\r\n\
    X-Long: one\r\n two\r\n\
    \r\n\
    --b\r\n\r\nthe secret link\r\n--b--\r\n";

#[test]
fn the_body_is_encrypted_and_the_envelope_kept() {
    let secret = secret(true);
    let key = Key::from_armored(&armored(&secret)).unwrap();
    let sealed = seal_message(MAIL.as_bytes(), &key).unwrap();
    let text = String::from_utf8(sealed.clone()).unwrap();

    assert!(!text.contains("the secret link") && !text.contains("multipart/alternative"));
    let (headers, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with(
        "From: Shop <shop@example.com>\r\nTo: bob@proton.me\r\nSubject: Your order\r\n\
         X-Long: one\r\n two\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; \
         protocol=\"application/pgp-encrypted\";\r\n boundary=\"sealed-"
    ));
    let boundary = headers
        .rsplit("boundary=")
        .next()
        .unwrap()
        .trim_matches('"');
    assert!(body.starts_with(&format!("--{boundary}\r\n")));
    assert!(body.ends_with(&format!("\r\n--{boundary}--\r\n")));
    assert!(
        !text.replace("\r\n", "").contains(['\r', '\n']),
        "a bare CR or LF"
    );

    assert_eq!(
        open(&sealed, &secret),
        "Content-Type: multipart/alternative;\r\n\tboundary=\"b\"\r\n\r\n\
         --b\r\n\r\nthe secret link\r\n--b--\r\n"
    );
    assert_ne!(seal_message(MAIL.as_bytes(), &key).unwrap(), sealed);
}

#[test]
fn messages_of_other_shapes() {
    let secret = secret(true);
    let key = Key::from_armored(&armored(&secret)).unwrap();
    let inside = |mail: &str| seal_message(mail.as_bytes(), &key).map(|m| open(&m, &secret));

    // Bare LFs, and no Content-Type.
    assert_eq!(
        inside("Subject: a\n\none\ntwo\n").unwrap(),
        "Content-Type: text/plain\r\n\r\none\r\ntwo\r\n"
    );
    // No body.
    assert_eq!(
        inside("Subject: a\r\ncontent-type: text/html\r\n").unwrap(),
        "content-type: text/html\r\n\r\n"
    );
    // Lines that look like headers, in the body.
    assert!(
        inside("A: b\r\n\r\nContent-Type: x\r\n")
            .unwrap()
            .ends_with("\r\nContent-Type: x\r\n")
    );

    for bad in [
        "",
        "hello",
        "hello\r\n\r\nworld",
        "\r\nbody",
        " a: b\r\n\r\n",
        ": b\r\n\r\n",
    ] {
        assert_eq!(inside(bad), Err(Error::InvalidMessage), "{bad:?}");
    }
    let sealed = seal_message(MAIL.as_bytes(), &key).unwrap();
    assert_eq!(seal_message(&sealed, &key), Err(Error::AlreadyEncrypted));
}

#[test]
fn only_usable_keys() {
    let (signing, good) = (armored(&secret(false)), armored(&secret(true)));
    assert_eq!(Key::from_armored(&signing).unwrap_err(), Error::UnusableKey);
    assert_eq!(Key::from_armored("no key").unwrap_err(), Error::UnusableKey);
    let key = Key::from_armored(&good).unwrap();
    let again = Key::from_armored(&key.to_armored().unwrap()).unwrap();
    assert_eq!(key.fingerprint(), again.fingerprint());
}

fn fetch(directory: &mut Directory, address: &str) -> Request {
    match directory.next(address).unwrap() {
        Step::Fetch(request) => request,
        step => panic!("{step:?}"),
    }
}

fn missing(directory: &mut Directory, address: &str) -> Status {
    match directory.next(address).unwrap() {
        Step::Missing(status) => status,
        step => panic!("{step:?}"),
    }
}

const PROTON_MX: &[u8] = br#"{"Status":0,"Answer":[{"type":15,"data":"10 mail.protonmail.ch."}]}"#;
const OTHER_MX: &[u8] = br#"{"Status":0,"Answer":[{"type":15,"data":"1 aspmx.l.google.com."}]}"#;

#[test]
fn a_proton_address_takes_one_request() {
    let mut directory = Directory::default();
    let request = fetch(&mut directory, "Bob@Proton.me");
    assert_eq!(
        request.url,
        "https://mail-api.proton.me/pks/lookup?op=get&search=bob%40proton.me"
    );
    directory.answer(&request, Some((200, armored(&secret(true)).as_bytes())));
    assert!(matches!(
        directory.next("bob@proton.me"),
        Ok(Step::Found(_))
    ));
}

#[test]
fn other_addresses_are_never_sent_to_proton() {
    let mut directory = Directory::default();
    let request = fetch(&mut directory, "ann@example.com");
    assert_eq!(
        request.url,
        "https://cloudflare-dns.com/dns-query?name=example.com&type=MX"
    );
    directory.answer(&request, Some((200, OTHER_MX)));
    assert_eq!(
        missing(&mut directory, "ann@example.com"),
        Status::NotProton
    );
    // The domain is remembered.
    assert_eq!(
        missing(&mut directory, "joe@example.com"),
        Status::NotProton
    );

    // A failure must not send the address either.
    let request = fetch(&mut directory, "ann@example.org");
    directory.answer(&request, None);
    assert_eq!(
        missing(&mut directory, "ann@example.org"),
        Status::LookupFailed
    );
}

#[test]
fn a_custom_domain_at_proton() {
    let mut directory = Directory::default();
    let request = fetch(&mut directory, "ann@example.com");
    directory.answer(&request, Some((200, PROTON_MX)));
    let request = fetch(&mut directory, "ann@example.com");
    assert!(request.url.starts_with("https://mail-api.proton.me/"));
    directory.answer(&request, Some((404, b"No key found")));
    assert_eq!(missing(&mut directory, "ann@example.com"), Status::NoKey);
}

#[test]
fn answers_that_are_no_keys() {
    let huge = vec![b'a'; mailpgp::MAX_ANSWER + 1];
    let signing = armored(&secret(false));
    for (response, status) in [
        (Some((200, &b"<html>"[..])), Status::NoKey),
        (Some((200, signing.as_bytes())), Status::NoKey),
        (Some((200, &huge[..])), Status::LookupFailed),
        (Some((429, &b""[..])), Status::LookupFailed),
        (Some((503, &b""[..])), Status::LookupFailed),
        (None, Status::LookupFailed),
    ] {
        let mut directory = Directory::default();
        let request = fetch(&mut directory, "bob@proton.me");
        directory.answer(&request, response);
        assert_eq!(missing(&mut directory, "bob@proton.me"), status);
    }
}

/// Reaches Proton: `cargo test -- --ignored`.
#[cfg(feature = "client")]
#[tokio::test]
#[ignore]
async fn live() {
    let sealer = mailpgp::Sealer::new().unwrap();
    for (address, status) in [
        ("contact@proton.me", Status::Sealed),
        ("someone@standardnotes.com", Status::Sealed),
        ("someone@gmail.com", Status::NotProton),
        ("someone@does-not-exist.invalid", Status::NotProton),
    ] {
        let mail = sealer.seal(MAIL.as_bytes(), address).await.unwrap();
        assert_eq!(mail.status, status, "{address}");
        assert_eq!(mail.message == MAIL.as_bytes(), status != Status::Sealed);
    }
}
