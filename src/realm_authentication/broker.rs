use super::*;
use crate::storage::broker::{Provider, Start};

fn unavailable() -> Failure {
    Failure::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "The provider could not complete sign-in. Start again or use local sign-in.",
    )
}
fn invalid() -> Failure {
    Failure::new(
        StatusCode::BAD_REQUEST,
        "This sign-in could not be completed. Start again from realm sign-in.",
    )
}
fn bound(h: &HeaderMap, r: &str, purpose: &str) -> Option<[u8; 32]> {
    sec::cookie(h, &cookie_name(r, Some(purpose))).map(|s| sec::digest(&s))
}
fn callback(app: &Application, r: &str, p: &str) -> String {
    format!(
        "{}/broker/{p}/callback",
        app.config.realm_issuer(&r.to_ascii_lowercase())
    )
}
fn context(r: &str, p: &str, state: &str) -> String {
    format!("broker-pkce/v1/{r}/{p}/{state}")
}
async fn provider(app: &Application, r: &str, p: &str) -> Result<Provider, Failure> {
    app.storage
        .broker_providers(None, r, Some(p))
        .await
        .map_err(|_| unavailable())?
        .pop()
        .ok_or_else(invalid)
}
pub(super) async fn handle(
    app: &Application,
    request: Request,
    r: &str,
    route: &[&str],
    hx: bool,
) -> Result<Response, Failure> {
    match route {
        [p, "start"] if directory::uuid(p) && request.method() == Method::POST => {
            start(app, request, r, p).await
        }
        [p, "callback"] if directory::uuid(p) && request.method() == Method::GET => {
            let correlation = random()?;
            let return_key =
                sec::form_fields_bounded(request.uri().query().unwrap_or("").as_bytes(), 16_384)
                    .ok()
                    .and_then(|q| {
                        q.get("state")
                            .and_then(|s| sec::decode(s).map(|_| sec::digest(s)))
                    })
                    .zip(bound(request.headers(), r, "anonymous"));
            match returned(app, request, r, p, &correlation).await {
                Ok(v) => Ok(v),
                Err(f) => {
                    tracing::warn!(correlation_id=%correlation,realm=%r,provider=%p,status=f.status.as_u16(),"broker return refused");
                    let mut page = Page::new(r, &format!("/realms/{r}/login"));
                    page.hidden = true;
                    page.error = true;
                    page.state = "broker-restart";
                    page.title = "Start sign-in again".into();
                    page.intro = f.message.into();
                    page.feedback = format!("Reference {correlation}");
                    page.link = page.path.clone();
                    if let Some((state, browser)) = return_key
                        && let Ok(Some((label, callback, original))) = app
                            .storage
                            .broker_expired_application(r, p, &state, &browser)
                            .await
                        && let Ok(mut url) = url::Url::parse(&callback)
                    {
                        url.query_pairs_mut()
                            .append_pair("error", "login_required")
                            .append_pair("state", &original)
                            .append_pair("iss", &app.config.realm_issuer(r));
                        page.link = url.to_string();
                        page.purpose = label;
                        page.state = "broker-app-restart";
                        page.intro="The application sign-in expired. Return to the application to start a new sign-in.".into();
                    }
                    Ok(render(&page, f.status, false))
                }
            }
        }
        ["continue", id] if directory::uuid(id) => {
            super::broker_ownership::decision(app, request, r, id, hx).await
        }
        _ => Err(invalid()),
    }
}
pub(super) async fn start(
    app: &Application,
    request: Request,
    r: &str,
    p: &str,
) -> Result<Response, Failure> {
    let h = request.headers().clone();
    let browser = bound(&h, r, "anonymous").ok_or_else(Failure::csrf)?;
    let f = post(app, request).await?;
    if f.keys()
        .any(|k| !matches!(k.as_str(), "csrf" | "interaction" | "owner_attempt"))
    {
        return Err(invalid());
    }
    let csrf = sec::decode(val(&f, "csrf")).ok_or_else(Failure::csrf)?;
    let token = app
        .storage
        .realm_form(Authority {
            realm: r,
            purpose: "anonymous",
            browser: &browser,
            token: None,
            session: None,
            link: None,
        })
        .await?;
    if !token.is_some_and(|t| bool::from(t.as_slice().ct_eq(&csrf))) {
        return Err(Failure::csrf());
    }
    let interaction = f.get("interaction").map(String::as_str);
    let interaction_browser = if let Some(id) = interaction {
        if !directory::uuid(id) {
            return Err(invalid());
        }
        Some(bound(&h, r, &format!("oidc-{id}")).ok_or_else(invalid)?)
    } else {
        None
    };
    let parent = f.get("owner_attempt").map(String::as_str);
    if parent.is_some_and(|id| !directory::uuid(id)) || (parent.is_some() && interaction.is_some())
    {
        return Err(invalid());
    }
    redirect(
        app,
        r,
        p,
        StartContext {
            browser: &browser,
            csrf: &csrf,
            parent,
            interaction,
            interaction_browser: interaction_browser.as_ref(),
            session: None,
            operation: None,
        },
    )
    .await
}

pub(super) struct StartContext<'a> {
    pub browser: &'a [u8; 32],
    pub csrf: &'a [u8; 32],
    pub parent: Option<&'a str>,
    pub interaction: Option<&'a str>,
    pub interaction_browser: Option<&'a [u8; 32]>,
    pub session: Option<&'a [u8; 32]>,
    pub operation: Option<&'a str>,
}

pub(super) async fn redirect(
    app: &Application,
    r: &str,
    p: &str,
    request: StartContext<'_>,
) -> Result<Response, Failure> {
    let p = provider(app, r, p).await?;
    let b = app
        .config
        .broker_bindings
        .get(r, &p)
        .ok_or_else(unavailable)?;
    let state = random()?;
    let state_digest = sec::digest(&state);
    let nonce = random()?;
    let verifier = zeroize::Zeroizing::new(random()?);
    let envelope = app
        .config
        .broker_bindings
        .seal(context(r, &p.id, &state).as_bytes(), &verifier)
        .map_err(|_| unavailable())?;
    let challenge = sec::encode(&sec::digest(&verifier));
    let result = app
        .storage
        .broker_start(Start {
            realm: r,
            provider: &p,
            browser: request.browser,
            csrf: request.csrf,
            state: &state_digest,
            nonce: &sec::digest(&nonce),
            envelope: &envelope,
            parent: request.parent,
            interaction: request.interaction,
            interaction_browser: request.interaction_browser,
            session: request.session,
            operation: request.operation,
        })
        .await
        .map_err(|_| unavailable())?;
    match result.as_str() {
        "ok" | "ok_fresh" => {
            let target = b.metadata().await.and_then(|metadata| {
                let target = b.authorization(
                    &metadata,
                    &callback(app, r, &p.id),
                    &state,
                    &nonce,
                    &challenge,
                    result == "ok_fresh",
                )?;
                Ok((
                    target,
                    metadata.authorization_response_iss_parameter_supported,
                ))
            });
            let requires_iss = target.as_ref().ok().map(|(_, issuer)| *issuer);
            let armed = app
                .storage
                .broker_discovered(r, &p.id, &state_digest, request.browser, requires_iss)
                .await
                .map_err(|_| unavailable())?;
            let (target, _) = target.map_err(|_| unavailable())?;
            if !armed {
                return Err(invalid());
            }
            Ok(axum::response::Redirect::to(target.as_str()).into_response())
        }
        "throttled" | "capacity" => Err(Failure {
            status: if result == "throttled" {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            state: "throttled",
            message: "Sign-in attempts are full. Wait before trying again.",
            retry: Some(60),
        }),
        _ => Err(invalid()),
    }
}
async fn returned(
    app: &Application,
    request: Request,
    r: &str,
    p: &str,
    correlation: &str,
) -> Result<Response, Failure> {
    let q = sec::form_fields_bounded(request.uri().query().unwrap_or("").as_bytes(), 16_384)
        .map_err(|_| invalid())?;
    let state = val(&q, "state");
    if sec::decode(state).is_none() {
        return Err(invalid());
    }
    let digest = sec::digest(state);
    let mut found = None;
    for purpose in ["anonymous", "account"] {
        if let Some(browser) = bound(request.headers(), r, purpose)
            && let Some(c) = app
                .storage
                .broker_claim(r, p, &digest, &browser)
                .await
                .map_err(|_| unavailable())?
        {
            found = Some((c, browser));
            break;
        }
    }
    let (c, browser) = found.ok_or_else(invalid)?;
    let p = provider(app, r, p).await?;
    let code = val(&q, "code");
    if c.version != p.version
        || code.is_empty()
        || code.len() > 8192
        || q.contains_key("error")
        || q.get("iss").is_some_and(|v| v != &p.issuer)
        || c.require_iss && !q.contains_key("iss")
    {
        return Err(invalid());
    }
    let binding = app
        .config
        .broker_bindings
        .get(r, &p)
        .ok_or_else(unavailable)?;
    let verifier = app
        .config
        .broker_bindings
        .open(context(r, &p.id, state).as_bytes(), &c.envelope)
        .map_err(|_| unavailable())?;
    let identity = match binding
        .exchange(&callback(app, r, &p.id), code, &verifier, &c.nonce)
        .await
    {
        Ok(identity) => identity,
        Err(error) => {
            let (failure, status) = match error {
                crate::broker::ExchangeError::Refused => ("upstream_exchange_refused", invalid()),
                crate::broker::ExchangeError::Unavailable => {
                    ("upstream_exchange_unavailable", unavailable())
                }
            };
            tracing::warn!(correlation_id=%correlation,realm=%r,provider_id=%p.id,failure,"broker exchange failed");
            return Err(status);
        }
    };
    if c.require_fresh && !identity.auth_time.is_some_and(|t| t >= c.started) {
        let failure = if identity.auth_time.is_some() {
            "upstream_auth_time_predates_attempt"
        } else {
            "upstream_auth_time_missing"
        };
        tracing::warn!(correlation_id=%correlation,realm=%r,provider_id=%p.id,failure,"broker return refused");
        return Err(invalid());
    }
    if !app
        .storage
        .broker_verified(r, &c.attempt, &browser, &identity)
        .await
        .map_err(|_| unavailable())?
    {
        tracing::warn!(correlation_id=%correlation,realm=%r,provider_id=%p.id,failure="verified_identity_rejected","broker return refused");
        return Err(invalid());
    }
    Ok(nav(
        &format!("/realms/{r}/broker/continue/{}", c.attempt),
        false,
    ))
}
