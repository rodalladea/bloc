#[test]
fn email_policy() {
    let at_limit = format!(
        "{}@{}.{}.{}",
        "A".repeat(64),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(at_limit.len(), 254);
    assert_eq!(normalize_email(&at_limit).unwrap(), at_limit);
    assert!(normalize_email(&(at_limit + "d")).is_err());
    assert_eq!(
        normalize_email(" Owner+tag@EXAMPLE.test ").unwrap(),
        "Owner+tag@example.test"
    );
    for invalid in [
        "a",
        "a@@example.test",
        "a b@example.test",
        "é@example.test",
        "a@-example.test",
        "a@example..test",
    ] {
        assert!(normalize_email(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn password_policy() {
    assert!(validate_password(&"é".repeat(15), &"é".repeat(15)).is_ok());
    assert!(validate_password(&"a".repeat(128), &"a".repeat(128)).is_ok());
    assert!(validate_password(&"😀".repeat(128), &"😀".repeat(128)).is_ok());
    for p in ["a".repeat(14), "a".repeat(129)] {
        assert!(validate_password(&p, &p).is_err());
    }
    assert!(validate_password(" 12345678901234", "12345678901234 ").is_err());
}

#[tokio::test]
async fn password_hash_contract() {
    let worker = PasswordWorker::new();
    let a = worker.hash("a synthetic password".into()).await.unwrap();
    let b = worker.hash("a synthetic password".into()).await.unwrap();
    assert_ne!(a, b);
    assert!(a.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    let fields: Vec<_> = a.split('$').collect();
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    assert_eq!(STANDARD_NO_PAD.decode(fields[4]).unwrap().len(), 16);
    assert_eq!(STANDARD_NO_PAD.decode(fields[5]).unwrap().len(), 32);
    assert!(
        worker
            .verify("a synthetic password".into(), a.clone())
            .await
            .unwrap()
    );
    assert!(!worker.verify("wrong password".into(), a).await.unwrap());
}

#[tokio::test]
async fn password_hash_legacy_compatibility() {
    // Produced by argon2 0.5.3 with bloc's parameters and a synthetic 16-byte salt.
    let phc = "$argon2id$v=19$m=65536,t=3,p=1$c3ludGhldGljLXNhbHQxNg$Zkyx/BYENw0KBYfrGZNKyxb+tYYdmKb7fr8+1iBG/bI";
    let worker = PasswordWorker::new();
    assert!(
        worker
            .verify("a synthetic password".into(), phc.into())
            .await
            .unwrap()
    );
    assert!(
        !worker
            .verify("wrong password".into(), phc.into())
            .await
            .unwrap()
    );
    assert!(
        worker
            .verify("a synthetic password".into(), "invalid PHC".into())
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn email_semantics() {
    let f = Fixture::new("accessemailsem").await;
    let mut b = Browser::with_storage(f.runtime.clone()).await;
    let (_, html, _) = b.request("GET", "/admin/setup", &[]).await;
    assert!(html.contains("No verification email will be sent."));
    assert!(!html.contains("verified email"));
}

#[tokio::test]
#[ignore = "TLS fixture"]
async fn credential_validation_http() {
    let f = Fixture::new("accessvalidatehttp").await;
    let mut browser = Browser::with_storage(f.runtime.clone()).await;
    let code = sec::encode(&[1; 32]);
    f.operator
        .issue_setup_code(&sec::digest(&code))
        .await
        .unwrap();
    let csrf = browser.token("/admin/setup").await;
    for (email, password, confirmation, invalid_field, message) in [
        (
            "invalid",
            "a synthetic password",
            "a synthetic password",
            "email",
            "Enter an email address.",
        ),
        (
            "Owner@example.test",
            "short",
            "short",
            "password",
            "Choose a password with 15–128 characters and matching confirmation.",
        ),
        (
            "Owner@example.test",
            "a synthetic password",
            "a different password",
            "password",
            "Choose a password with 15–128 characters and matching confirmation.",
        ),
    ] {
        let (s, html, _) = browser
            .request(
                "POST",
                "/admin/setup",
                &[
                    ("csrf", &csrf),
                    ("code", &code),
                    ("email", email),
                    ("password", password),
                    ("password_confirmation", confirmation),
                ],
            )
            .await;
        assert_eq!(s, 422);
        assert!(!html.contains("role=\"alert\""));
        assert_eq!(html.matches("aria-invalid=\"true\"").count(), 1);
        let input = html
            .split(&format!("<input id=\"{invalid_field}\""))
            .nth(1)
            .unwrap()
            .split('>')
            .next()
            .unwrap();
        assert!(input.contains("aria-invalid=\"true\""));
        let descriptions = input
            .split_once("aria-describedby=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .split_ascii_whitespace()
            .collect::<Vec<_>>();
        assert!(descriptions.contains(&"field-error"));
        if invalid_field == "password" {
            assert!(descriptions.contains(&"password-help"));
        }
        assert_eq!(html.matches("id=\"field-error\"").count(), 1);
        assert_eq!(html.matches(message).count(), 1);
        assert!(!html.contains(&format!("value=\"{code}\"")));
        assert!(!html.contains(&format!("value=\"{password}\"")));
        assert!(!html.contains(&format!("value=\"{confirmation}\"")));
        assert!(
            f.runtime
                .code_usable("setup", &sec::digest(&code))
                .await
                .unwrap()
        );
        assert_eq!(f.count("installation_administrator").await, 0);
    }
}

#[tokio::test]
async fn passwords_preserve_exact_text() {
    let worker = PasswordWorker::new();
    for (original, different) in [
        (" a synthetic password ", "a synthetic password"),
        ("é synthetic password", "e\u{301} synthetic password"),
    ] {
        assert!(validate_password(original, original).is_ok());
        let phc = worker.hash(original.into()).await.unwrap();
        assert!(worker.verify(original.into(), phc.clone()).await.unwrap());
        assert!(!worker.verify(different.into(), phc).await.unwrap());
    }
}
