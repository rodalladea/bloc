use super::*;
use crate::storage::broker_ownership::{BrowserDecision, NewAuthority};

fn unavailable() -> Failure {
    Failure::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Sign-in is temporarily unavailable. Try again.",
    )
}
fn expired() -> Failure {
    Failure::new(
        StatusCode::BAD_REQUEST,
        "This sign-in has ended. Start again from realm sign-in.",
    )
}

pub(super) async fn decision(
    app: &Application,
    request: Request,
    r: &str,
    id: &str,
    hx: bool,
) -> Result<Response, Failure> {
    let source_ip = source(app, &request)?;
    let headers = request.headers().clone();
    let session = sec::cookie(&headers, &cookie_name(r, None)).map(|s| sec::digest(&s));
    let mut found = None;
    for purpose in ["anonymous", "account"] {
        if let Some(browser) =
            sec::cookie(&headers, &cookie_name(r, Some(purpose))).map(|s| sec::digest(&s))
            && let Some((label, mode)) = app
                .storage
                .broker_decision(r, id, &browser)
                .await
                .map_err(|_| unavailable())?
        {
            found = Some((browser, label, mode, purpose));
            break;
        }
    }
    let (browser, label, mode, purpose) = found.ok_or_else(expired)?;
    let csrf = app
        .storage
        .realm_form(Authority {
            realm: r,
            purpose,
            browser: &browser,
            token: None,
            session: session.as_ref().filter(|_| purpose == "account"),
            link: None,
        })
        .await?
        .ok_or_else(expired)?;
    let mut page = Page::new(r, &format!("/realms/{r}/broker/continue/{id}"));
    page.state = "broker-decision";
    page.title = "Continue sign-in".into();
    page.intro = format!("Identity verified by {label}.");
    page.name = app.storage.realm_name(r).await?.unwrap_or_default();
    page.csrf = sec::encode(&csrf);
    page.purpose = mode;
    if page.purpose == "prove" {
        page.broker_providers = app
            .storage
            .broker_owner_choices(r, id, &browser)
            .await
            .map_err(|_| unavailable())?;
        page.broker_interaction = id.to_owned();
    }
    if let Some(s) = session.as_ref()
        && let Some(target) = app
            .storage
            .broker_owner_target(r, id, &browser, s)
            .await
            .map_err(|_| unavailable())?
    {
        page.purpose = "confirm".into();
        page.confirm = format!("Link {label} to {target}?");
    }
    if purpose == "account" {
        let current = session.as_ref().ok_or_else(expired)?;
        let (action, owner) = app
            .storage
            .broker_account_target(r, id, &browser, current)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(expired)?;
        page.confirm = if action == "reauth" {
            format!("Verify {owner} with {label}?")
        } else {
            format!("Link {label} to {owner}?")
        };
        page.purpose = action;
    }
    let form_origins = page
        .broker_providers
        .iter()
        .filter_map(|p| app.config.broker_bindings.authorization_origin(r, p))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(" ");
    let callback = app
        .storage
        .broker_form_callback(r, Some(id), None, &browser)
        .await
        .map_err(|_| unavailable())?;
    let decision_page = |page: &Page, status| {
        let mut response = render(page, status, hx);
        if !form_origins.is_empty() {
            response
                .extensions_mut()
                .insert(crate::OidcFormOrigin(form_origins.clone()));
        }
        if let Some(url) = callback.as_deref() {
            oidc::attach_callback_origin(&mut response, url);
        }
        response
    };
    if request.method() == Method::GET || request.method() == Method::HEAD {
        return Ok(decision_page(&page, StatusCode::OK));
    }
    let form = post(app, request).await?;
    let token = sec::decode(val(&form, "csrf")).ok_or_else(Failure::csrf)?;
    if csrf.as_slice() != token {
        return Err(Failure::csrf());
    }
    let op = val(&form, "action");
    if op == "cancel" {
        if !app
            .storage
            .broker_cancel(r, id, &browser, &token)
            .await
            .map_err(|_| unavailable())?
        {
            return Err(expired());
        }
        return Ok(nav(
            &format!(
                "/realms/{r}/{}",
                if purpose == "account" {
                    "account/linked-accounts"
                } else {
                    "login"
                }
            ),
            false,
        ));
    }
    if page.purpose == "replacement" {
        if op != "replace" {
            return Err(expired());
        }
        return super::broker_recovery::confirm(app, r, id, &browser, &token).await;
    }
    if op == "prove" {
        page.purpose = "password".into();
        return Ok(decision_page(&page, StatusCode::OK));
    }
    let bearer = random()?;
    let account_browser = random()?;
    let fresh = NewAuthority {
        bearer: sec::digest(&bearer),
        account_browser: sec::digest(&account_browser),
        token: sec::random().map_err(|_| unavailable())?,
        device: device(&headers),
    };
    let decision = BrowserDecision {
        realm: r,
        attempt: id,
        browser: &browser,
        csrf: &token,
        session: session.as_ref(),
    };
    if purpose == "account" {
        if op != page.purpose {
            return Err(expired());
        }
        let result = app
            .storage
            .broker_account_finish(&decision, &fresh.bearer, &fresh.token)
            .await
            .map_err(|_| unavailable())?;
        return match result.as_str() {
            "linked" => Ok(nav(&format!("/realms/{r}/account/linked-accounts"), false)),
            "mfa" | "reauthenticated" => {
                let path = if result == "mfa" {
                    "mfa"
                } else {
                    "account/security/continue"
                };
                let mut response = nav(&format!("/realms/{r}/{path}"), false);
                mfa::flow_cookie(&mut response, r, &bearer);
                Ok(response)
            }
            _ => Err(Failure::new(
                StatusCode::CONFLICT,
                "This provider identity could not complete the account change. Open Linked accounts to start again.",
            )),
        };
    }
    let result = match op {
        "password" => {
            let email = credentials::normalize_email(val(&form, "email")).unwrap_or_default();
            reserve(
                app,
                &[
                    (
                        "credential_source",
                        key(app, "realm-credential-source", &source_ip)?,
                        1,
                    ),
                    (
                        "login_identifier",
                        key(app, "realm-login-identifier", &format!("{r}:{email}"))?,
                        1,
                    ),
                    ("public_work", [0; 32], 1),
                    ("hash_work", [0; 32], 1),
                ],
            )
            .await?;
            let user = app.storage.realm_credentials(r, &email).await?;
            let hash = user
                .as_ref()
                .map(|c| c.phc.clone())
                .unwrap_or_else(|| app.dummy.clone());
            let verified = app
                .worker
                .verify(val(&form, "password").into(), hash)
                .await?;
            match user.filter(|_| verified) {
                Some(credential) => app
                    .storage
                    .broker_password_proof(&decision, &credential, &fresh)
                    .await
                    .map_err(|_| unavailable())?,
                None => "credentials".into(),
            }
        }
        "continue" | "confirm" => app
            .storage
            .broker_sign_in(&decision, op == "confirm", &fresh)
            .await
            .map_err(|_| unavailable())?,
        _ => return Err(expired()),
    };
    match result.as_str() {
        "mfa" => {
            let mut response = nav(&format!("/realms/{r}/mfa"), false);
            clear(&mut response, r);
            mfa::flow_cookie(&mut response, r, &bearer);
            Ok(response)
        }
        "session" | "ok" => Ok(mfa::issued(r, &bearer, &account_browser, false)),
        "credentials" => {
            page.error = true;
            page.feedback = "Email or password is incorrect.".into();
            page.purpose = "password".into();
            Ok(decision_page(&page, StatusCode::UNPROCESSABLE_ENTITY))
        }
        "prove" => {
            page.purpose = "prove".into();
            Ok(decision_page(&page, StatusCode::OK))
        }
        "csrf" => Err(Failure::csrf()),
        "proof" | "conflict" => Err(Failure::new(
            StatusCode::CONFLICT,
            "This account could not be linked. Start again or contact your administrator.",
        )),
        _ => Err(expired()),
    }
}
