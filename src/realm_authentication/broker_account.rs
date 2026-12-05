use super::*;
use crate::storage::broker_account::AccountAction;

pub(super) fn unavailable() -> Failure {
    Failure::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Account sign-in methods are temporarily unavailable.",
    )
}

fn changed() -> Failure {
    Failure::new(
        StatusCode::CONFLICT,
        "This sign-in method or its verification changed. Open Linked accounts and try again.",
    )
}

pub(super) async fn handle(
    app: &Application,
    request: Request,
    r: &str,
    route: &str,
    hx: bool,
) -> Result<Response, Failure> {
    let headers = request.headers().clone();
    let base = format!("/realms/{r}");
    let Some(session) = sec::cookie(&headers, &cookie_name(r, None)).map(|v| sec::digest(&v))
    else {
        return Ok(nav(&format!("{base}/login"), hx));
    };
    let get = matches!(*request.method(), Method::GET | Method::HEAD);
    let Some(account) = app.storage.realm_account(r, &session, get).await? else {
        return Ok(nav(&format!("{base}/login?expired=1"), hx));
    };
    let path = format!("{base}/account/linked-accounts");
    if route == "account/linked-accounts" && get {
        let request_source = source(app, &request)?;
        let mut p = Page::new(r, &path);
        p.title = "Linked accounts".into();
        p.state = "broker-links";
        p.protected = true;
        p.account = account;
        p.name = app.storage.realm_name(r).await?.unwrap_or_default();
        p.broker_links = app
            .storage
            .broker_links(r, &session)
            .await
            .map_err(|_| unavailable())?;
        let new_browser = form_token(
            app,
            &mut p,
            &headers,
            "account",
            Some(&session),
            None,
            &request_source,
        )
        .await?;
        let mut res = render(&p, StatusCode::OK, hx);
        if let Some(value) = new_browser {
            cookie(&mut res, &cookie_name(r, Some("account")), &value);
        }
        return Ok(res);
    }
    if request.method() != Method::POST {
        return Err(Failure::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Use the Linked accounts form to continue.",
        ));
    }
    let parts: Vec<_> = route.split('/').collect();
    let ["account", "linked-accounts", provider, op] = parts.as_slice() else {
        return Err(changed());
    };
    if !directory::uuid(provider) || !matches!(*op, "link" | "unlink" | "verify") {
        return Err(changed());
    }
    let form = post(app, request).await?;
    let csrf = sec::decode(val(&form, "csrf")).ok_or_else(Failure::csrf)?;
    let browser = sec::cookie(&headers, &cookie_name(r, Some("account")))
        .map(|v| sec::digest(&v))
        .ok_or_else(Failure::csrf)?;
    let a = AccountAction {
        realm: r,
        session: &session,
        browser: &browser,
        csrf: &csrf,
        provider,
    };
    if *op == "verify" {
        let operation = val(&form, "operation");
        if operation.len() > 128 || operation.is_empty() {
            return Err(changed());
        }
        return begin(app, &a, &format!("reauth:{operation}")).await;
    }
    if let Some(id) = form.get("intent") {
        if directory::uuid(id) && val(&form, "choice") == "cancel" {
            if !app
                .storage
                .broker_cancel_intent(&a, id)
                .await
                .map_err(|_| unavailable())?
            {
                return Err(changed());
            }
            return Ok(nav(&path, hx));
        }
        if !directory::uuid(id) || val(&form, "confirmed") != "true" {
            return Err(changed());
        }
        if *op == "link" {
            return begin(app, &a, &format!("link:{id}")).await;
        }
        return match app
            .storage
            .broker_unlink(&a, id)
            .await
            .map_err(|_| unavailable())?
            .as_str()
        {
            "ok" => Ok(nav(&path, hx)),
            "ended" => {
                let mut response = nav(&format!("{base}/login"), hx);
                clear(&mut response, r);
                Ok(response)
            }
            "last" => Err(last_method()),
            _ => Err(changed()),
        };
    }
    let id = app
        .storage
        .broker_intent(&a, op)
        .await
        .map_err(|_| unavailable())?;
    match id.as_str() {
        "csrf" => Err(Failure::csrf()),
        "last" => Err(last_method()),
        "capacity" => Err(Failure::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many pending account changes. Try again later.",
        )),
        id if directory::uuid(id) => Ok(nav(
            &format!("{base}/account/security/reauthenticate?operation=broker:{id}"),
            hx,
        )),
        _ => Err(changed()),
    }
}

fn last_method() -> Failure {
    Failure::new(
        StatusCode::CONFLICT,
        "Add another working sign-in method before removing this linked account.",
    )
}
async fn begin(
    app: &Application,
    a: &AccountAction<'_>,
    operation: &str,
) -> Result<Response, Failure> {
    broker::redirect(
        app,
        a.realm,
        a.provider,
        broker::StartContext {
            browser: a.browser,
            csrf: a.csrf,
            parent: None,
            interaction: None,
            interaction_browser: None,
            session: Some(a.session),
            operation: Some(operation),
        },
    )
    .await
}

pub(super) fn origins(app: &Application, page: &Page, response: &mut Response) {
    let origins = page
        .broker_providers
        .iter()
        .filter_map(|p| {
            app.config
                .broker_bindings
                .authorization_origin(&page.realm, p)
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(" ");
    if !origins.is_empty() {
        response
            .extensions_mut()
            .insert(crate::OidcFormOrigin(origins));
    }
}
