//! Realm-bound authorization request validation.
use super::{Failure, Page, cookie, cookie_name, form_token, key, nav, post, render, source};
use crate::{
    Application, directory, request_security as sec,
    storage::oidc_applications::{
        AdministrativeIssue, ConsentFinalization, ConsentStart, LoginStart,
    },
};
use askama::Template;
use axum::{
    Json,
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};

#[derive(Template)]
#[template(path = "realm/oidc_consent.html")]
struct ConsentTemplate<'a> {
    realm: &'a str,
    realm_name: &'a str,
    app_name: &'a str,
    user_email: &'a str,
    interaction: &'a str,
    csrf: &'a str,
    profile: bool,
    email: bool,
}

pub(super) fn attach_callback_origin(response: &mut Response, callback: &str) {
    let Ok(url) = url::Url::parse(callback) else {
        return;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return;
    }
    let origin = url.origin().ascii_serialization();
    if origin.starts_with("https://") {
        if let Some(allowed) = response.extensions_mut().get_mut::<crate::OidcFormOrigin>() {
            if !allowed.0.split_whitespace().any(|item| item == origin) {
                allowed.0.push(' ');
                allowed.0.push_str(&origin);
            }
        } else {
            response
                .extensions_mut()
                .insert(crate::OidcFormOrigin(origin));
        }
    }
}

pub(super) async fn metadata(
    app: &Application,
    request: Request,
    realm: &str,
    jwks: bool,
) -> Result<Response, Failure> {
    if request.method() != Method::GET {
        return Err(Failure::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Use GET to read issuer metadata.",
        ));
    }
    if app.storage.realm_name(realm).await?.is_none() {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "This realm is unavailable.",
        ));
    }
    let issuer = app.config.realm_issuer(realm);
    let body = if jwks {
        let keys = app
            .storage
            .oidc_public_keys(realm)
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The issuer is temporarily unavailable.",
                )
            })?
            .iter()
            .map(|s| serde_json::from_str::<serde_json::Value>(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The issuer is temporarily unavailable.",
                )
            })?;
        serde_json::json!({"keys":keys})
    } else {
        serde_json::json!({
            "issuer":issuer,
            "authorization_endpoint":format!("{issuer}/oidc/authorize"),
            "token_endpoint":format!("{issuer}/oidc/token"),
            "jwks_uri":format!("{issuer}/oidc/jwks"),
            "userinfo_endpoint":format!("{issuer}/oidc/userinfo"),
            "response_types_supported":["code"],
            "response_modes_supported":["query"],
            "grant_types_supported":["authorization_code"],
            "subject_types_supported":["pairwise"],
            "id_token_signing_alg_values_supported":["RS256"],
            "scopes_supported":["openid","profile","email"],
            "claims_supported":["iss","sub","aud","iat","exp","auth_time","nonce","name","email","email_verified"],
            "token_endpoint_auth_methods_supported":["client_secret_basic"],
            "code_challenge_methods_supported":["S256"],
            "authorization_response_iss_parameter_supported":true
        })
    };
    Ok(Json(body).into_response())
}

pub(super) async fn authorize(
    app: &Application,
    request: Request,
    realm: &str,
) -> Result<Response, Failure> {
    let source = source(app, &request)?;
    if !matches!(*request.method(), Method::GET | Method::POST) {
        return Err(Failure::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Use the application to sign in.",
        ));
    }
    let subject = key(app, "oidc-authorize-source", &source)?;
    let admission = app
        .storage
        .oidc_reserve("oidc_authorize", &subject, app.config.oidc_limits[0])
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?;
    if admission < 0 {
        return Err(Failure {
            status: StatusCode::SERVICE_UNAVAILABLE,
            state: "service-unavailable",
            message: "Sign-in is temporarily unavailable.",
            retry: Some(60),
        });
    }
    if admission > 0 {
        return Err(Failure {
            status: StatusCode::TOO_MANY_REQUESTS,
            state: "throttled",
            message: "Too many attempts. Wait before trying again.",
            retry: Some(admission),
        });
    }
    // Cross-site initiation is allowed. Only the subsequent, browser-bound
    // decision uses the same-origin and CSRF checks in post().
    let (parts, body) = request.into_parts();
    let invalid = || Failure::new(StatusCode::BAD_REQUEST, "The sign-in request is invalid.");
    let fields = if parts.method == Method::POST {
        let form = sec::one(&parts.headers, "content-type")
            .and_then(|value| value.split(';').next())
            .is_some_and(|mime| {
                mime.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        if !form || parts.uri.query().is_some_and(|query| !query.is_empty()) {
            return Err(invalid());
        }
        let bytes = axum::body::to_bytes(body, 16_384)
            .await
            .map_err(|_| invalid())?;
        sec::form_fields(&bytes)
    } else {
        sec::form_fields(parts.uri.query().unwrap_or_default().as_bytes())
    }
    .map_err(|_| invalid())?;
    let client = fields.get("client_id").map(String::as_str).unwrap_or("");
    let callback = fields.get("redirect_uri").map(String::as_str).unwrap_or("");
    if !directory::uuid(client) {
        return Err(Failure::new(
            StatusCode::BAD_REQUEST,
            "The sign-in request is invalid.",
        ));
    }
    let scopes = app
        .storage
        .oidc_authorization_client(realm, client, callback)
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?
        .ok_or_else(|| Failure::new(StatusCode::BAD_REQUEST, "The sign-in request is invalid."))?;
    let challenge = fields
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("");
    if fields.get("response_type").map(String::as_str) != Some("code")
        || fields.get("code_challenge_method").map(String::as_str) != Some("S256")
        || sec::decode(challenge).is_none()
    {
        return protocol_error(app, realm, callback, "invalid_request", fields.get("state"));
    }
    let requested = fields.get("scope").map(String::as_str).unwrap_or("");
    let items: Vec<_> = requested.split_ascii_whitespace().collect();
    if !items.contains(&"openid") || items.iter().any(|scope| !scopes.iter().any(|s| s == scope)) {
        return protocol_error(app, realm, callback, "invalid_scope", fields.get("state"));
    }
    if fields
        .get("prompt")
        .is_some_and(|p| !matches!(p.as_str(), "none" | "login" | "consent"))
        || fields
            .get("max_age")
            .is_some_and(|s| s.parse::<u32>().is_err())
    {
        return protocol_error(app, realm, callback, "invalid_request", fields.get("state"));
    }
    let session = sec::cookie(&parts.headers, &cookie_name(realm, None)).map(|s| sec::digest(&s));
    let reuse_allowed = if let Some(max_age) = fields.get("max_age") {
        let max_age: u32 = max_age
            .parse()
            .map_err(|_| Failure::new(StatusCode::BAD_REQUEST, "Invalid authentication age."))?;
        if max_age == 0 {
            false
        } else if let Some(session) = session.as_ref() {
            app.storage
                .oidc_auth_age(realm, session)
                .await
                .map_err(|_| {
                    Failure::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Sign-in is temporarily unavailable.",
                    )
                })?
                .is_some_and(|age| age >= 0 && age <= i64::from(max_age))
        } else {
            false
        }
    } else {
        true
    };
    if fields.get("prompt").map(String::as_str) == Some("none") {
        let requested: Vec<String> = items.iter().map(|scope| (*scope).to_owned()).collect();
        let status = app
            .storage
            .oidc_silent_prerequisite(realm, client, callback, &requested, session.as_ref())
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?;
        if matches!(status.as_str(), "login_required" | "consent_required") {
            return protocol_error(app, realm, callback, &status, fields.get("state"));
        }
        if status == "invalid_client" {
            return Err(Failure::new(
                StatusCode::BAD_REQUEST,
                "The sign-in request is invalid.",
            ));
        }
        if !reuse_allowed {
            return protocol_error(app, realm, callback, "login_required", fields.get("state"));
        }
    }
    if reuse_allowed
        && matches!(
            fields.get("prompt").map(String::as_str),
            None | Some("none")
        )
        && let Some(session) = session
    {
        let requested: Vec<String> = items.iter().map(|scope| (*scope).to_owned()).collect();
        let code = sec::encode(&sec::random().map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?);
        let browser = sec::random().map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?;
        let issued = app
            .storage
            .oidc_issue_existing(AdministrativeIssue {
                realm,
                client,
                callback,
                scopes: &requested,
                challenge,
                state: fields.get("state").map(String::as_str),
                nonce: fields.get("nonce").map(String::as_str),
                session: &session,
                browser: &sec::digest(&sec::encode(&browser)),
                code: &sec::digest(&code),
            })
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?;
        if issued {
            let mut destination = url::Url::parse(callback).map_err(|_| {
                Failure::new(StatusCode::BAD_REQUEST, "The sign-in request is invalid.")
            })?;
            {
                let mut query = destination.query_pairs_mut();
                query.append_pair("code", &code);
                query.append_pair("iss", &app.config.realm_issuer(realm));
                if let Some(state) = fields.get("state") {
                    query.append_pair("state", state);
                }
            }
            return Ok(Redirect::to(destination.as_str()).into_response());
        }
    }
    if fields.get("prompt").map(String::as_str) != Some("none") {
        let requested: Vec<String> = items.iter().map(|scope| (*scope).to_owned()).collect();
        let status = app
            .storage
            .oidc_silent_prerequisite(realm, client, callback, &requested, session.as_ref())
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?;
        if status == "invalid_client" {
            return Err(Failure::new(
                StatusCode::BAD_REQUEST,
                "The sign-in request is invalid.",
            ));
        }
        if status == "login_required"
            || fields.get("prompt").map(String::as_str) == Some("login")
            || fields.contains_key("max_age")
        {
            let browser_value = sec::encode(&sec::random().map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?);
            let ok = app
                .storage
                .oidc_begin_login(LoginStart {
                    realm,
                    client,
                    callback,
                    scopes: &requested,
                    challenge,
                    state: fields.get("state").map(String::as_str),
                    nonce: fields.get("nonce").map(String::as_str),
                    browser: &sec::digest(&browser_value),
                    forced: fields.get("prompt").map(String::as_str) == Some("consent"),
                })
                .await
                .map_err(|_| {
                    Failure::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Sign-in is temporarily unavailable.",
                    )
                })?;
            if !ok {
                return Err(Failure::new(
                    StatusCode::BAD_REQUEST,
                    "The sign-in request is invalid.",
                ));
            }
            let mut login = format!("/realms/{realm}/login");
            let broker_available = !app
                .storage
                .broker_providers(None, realm, None)
                .await
                .map_err(|_| {
                    Failure::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Sign-in is temporarily unavailable.",
                    )
                })?
                .is_empty();
            let mut scoped = None;
            if broker_available {
                let id = app
                    .storage
                    .broker_interaction(
                        realm,
                        &sec::digest(&browser_value),
                        fields.contains_key("max_age")
                            || fields.get("prompt").is_some_and(|v| v == "login"),
                    )
                    .await
                    .map_err(|_| {
                        Failure::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "Sign-in is temporarily unavailable.",
                        )
                    })?
                    .ok_or_else(Failure::csrf)?;
                login.push_str(&format!("?interaction={id}"));
                scoped = Some(cookie_name(realm, Some(&format!("oidc-{id}"))));
            }
            let mut response = nav(&login, false);
            if let Some(name) = scoped {
                let value = format!(
                    "{name}={browser_value}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=900"
                );
                response.headers_mut().append(
                    header::SET_COOKIE,
                    HeaderValue::from_str(&value).map_err(|_| Failure::csrf())?,
                );
            }
            cookie(
                &mut response,
                &cookie_name(realm, Some("oidc")),
                &browser_value,
            );
            return Ok(response);
        }
    }
    if !fields.contains_key("max_age")
        && matches!(
            fields.get("prompt").map(String::as_str),
            None | Some("consent")
        )
        && let Some(session) = session
    {
        let browser_name = cookie_name(realm, Some("oidc"));
        let browser_value = match sec::cookie(&parts.headers, &browser_name) {
            Some(value) => value,
            None => sec::encode(&sec::random().map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?),
        };
        let csrf = sec::encode(&sec::random().map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?);
        let requested: Vec<String> = items.iter().map(|scope| (*scope).to_owned()).collect();
        let result = app
            .storage
            .oidc_begin_consent(ConsentStart {
                realm,
                client,
                callback,
                scopes: &requested,
                challenge,
                state: fields.get("state").map(String::as_str),
                nonce: fields.get("nonce").map(String::as_str),
                session: &session,
                browser: &sec::digest(&browser_value),
                csrf: &sec::digest(&csrf),
                forced: fields.get("prompt").map(String::as_str) == Some("consent"),
            })
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?;
        if let Some((interaction, app_name, realm_name, user_email)) = result {
            let template = ConsentTemplate {
                realm,
                realm_name: &realm_name,
                app_name: &app_name,
                user_email: &user_email,
                interaction: &interaction,
                csrf: &csrf,
                profile: items.contains(&"profile"),
                email: items.contains(&"email"),
            };
            let rendered = template.render().map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sign-in is temporarily unavailable.",
                )
            })?;
            let mut response = Html(rendered).into_response();
            attach_callback_origin(&mut response, callback);
            cookie(&mut response, &browser_name, &browser_value);
            return Ok(response);
        }
    }
    Err(Failure::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Sign-in is temporarily unavailable.",
    ))
}

pub(super) fn protocol_error(
    app: &Application,
    realm: &str,
    callback: &str,
    error: &str,
    state: Option<&String>,
) -> Result<Response, Failure> {
    let mut destination = url::Url::parse(callback)
        .map_err(|_| Failure::new(StatusCode::BAD_REQUEST, "The sign-in request is invalid."))?;
    {
        let mut query = destination.query_pairs_mut();
        query.append_pair("error", error);
        query.append_pair("iss", &app.config.realm_issuer(realm));
        if let Some(state) = state {
            query.append_pair("state", state);
        }
    }
    Ok(Redirect::to(destination.as_str()).into_response())
}

pub(super) async fn interaction(
    app: &Application,
    request: Request,
    realm: &str,
    interaction: &str,
) -> Result<Response, Failure> {
    if request.method() == Method::GET {
        return resume(app, request, realm, interaction).await;
    }
    if request.method() != Method::POST {
        return Err(Failure::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Use the approval form to continue.",
        ));
    }
    let session = sec::cookie(request.headers(), &cookie_name(realm, None))
        .map(|s| sec::digest(&s))
        .ok_or_else(Failure::csrf)?;
    let browser = sec::cookie(
        request.headers(),
        &cookie_name(realm, Some(&format!("oidc-{interaction}"))),
    )
    .or_else(|| sec::cookie(request.headers(), &cookie_name(realm, Some("oidc"))))
    .map(|s| sec::digest(&s))
    .ok_or_else(Failure::csrf)?;
    let form = post(app, request).await?;
    let csrf = form
        .get("csrf")
        .filter(|s| sec::decode(s).is_some())
        .map(|s| sec::digest(s))
        .ok_or_else(Failure::csrf)?;
    let decision = form
        .get("decision")
        .map(String::as_str)
        .filter(|s| matches!(*s, "allow" | "decline"))
        .ok_or_else(Failure::csrf)?;
    let code = sec::encode(&sec::random().map_err(|_| {
        Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in is temporarily unavailable.",
        )
    })?);
    let result = app
        .storage
        .oidc_finalize_consent(ConsentFinalization {
            realm,
            interaction,
            session: &session,
            browser: &browser,
            csrf: &csrf,
            decision,
            code: &sec::digest(&code),
        })
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?;
    let Some((outcome, callback, state)) = result else {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "Start again from the application.",
        ));
    };
    if outcome == "declined" {
        return protocol_error(app, realm, &callback, "access_denied", state.as_ref());
    }
    if outcome != "allowed" {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "Start again from the application.",
        ));
    }
    let mut destination = url::Url::parse(&callback)
        .map_err(|_| Failure::new(StatusCode::BAD_REQUEST, "The sign-in request is invalid."))?;
    {
        let mut query = destination.query_pairs_mut();
        query.append_pair("code", &code);
        query.append_pair("iss", &app.config.realm_issuer(realm));
        if let Some(state) = state {
            query.append_pair("state", &state);
        }
    }
    Ok(Redirect::to(destination.as_str()).into_response())
}

async fn resume(
    app: &Application,
    request: Request,
    realm: &str,
    interaction: &str,
) -> Result<Response, Failure> {
    let session = sec::cookie(request.headers(), &cookie_name(realm, None))
        .map(|s| sec::digest(&s))
        .ok_or_else(Failure::csrf)?;
    let browser = sec::cookie(
        request.headers(),
        &cookie_name(realm, Some(&format!("oidc-{interaction}"))),
    )
    .or_else(|| sec::cookie(request.headers(), &cookie_name(realm, Some("oidc"))))
    .map(|s| sec::digest(&s))
    .ok_or_else(Failure::csrf)?;
    let csrf = sec::encode(&sec::random().map_err(|_| {
        Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in is temporarily unavailable.",
        )
    })?);
    let code = sec::encode(&sec::random().map_err(|_| {
        Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in is temporarily unavailable.",
        )
    })?);
    let result = app
        .storage
        .oidc_resume_login(
            realm,
            interaction,
            &browser,
            &session,
            &sec::digest(&csrf),
            &sec::digest(&code),
        )
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?
        .ok_or_else(|| Failure::new(StatusCode::CONFLICT, "Start again from the application."))?;
    if result.outcome == "consent" {
        let template = ConsentTemplate {
            realm,
            realm_name: result.realm_name.as_deref().ok_or_else(Failure::csrf)?,
            app_name: result.app_name.as_deref().ok_or_else(Failure::csrf)?,
            user_email: result.user_email.as_deref().ok_or_else(Failure::csrf)?,
            interaction,
            csrf: &csrf,
            profile: result.scopes.iter().any(|scope| scope == "profile"),
            email: result.scopes.iter().any(|scope| scope == "email"),
        };
        let rendered = template.render().map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is temporarily unavailable.",
            )
        })?;
        let mut response = Html(rendered).into_response();
        attach_callback_origin(&mut response, &result.callback);
        return Ok(response);
    }
    if result.outcome != "issued" {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "Start again from the application.",
        ));
    }
    let mut destination = url::Url::parse(&result.callback)
        .map_err(|_| Failure::new(StatusCode::BAD_REQUEST, "The sign-in request is invalid."))?;
    {
        let mut query = destination.query_pairs_mut();
        query.append_pair("code", &code);
        query.append_pair("iss", &app.config.realm_issuer(realm));
        if let Some(state) = result.state {
            query.append_pair("state", &state);
        }
    }
    Ok(Redirect::to(destination.as_str()).into_response())
}

pub(super) async fn account(
    app: &Application,
    request: Request,
    realm: &str,
    client: Option<&str>,
    request_source: &str,
    hx: bool,
) -> Result<Response, Failure> {
    let get = request.method() == Method::GET;
    if !get && (request.method() != Method::POST || client.is_none()) {
        return Err(Failure::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Use the page link or form to continue.",
        ));
    }
    let headers = request.headers().clone();
    let session = sec::cookie(&headers, &cookie_name(realm, None)).map(|s| sec::digest(&s));
    let account = match session.as_ref() {
        Some(session) => app.storage.realm_account(realm, session, get).await?,
        None => None,
    };
    let Some(account) = account else {
        return Ok(nav(&format!("/realms/{realm}/login?expired=1"), hx));
    };
    let session = session.ok_or_else(Failure::csrf)?;
    let path = request.uri().path().to_owned();
    let mut p = Page::new(realm, &path);
    p.name = app.storage.realm_name(realm).await?.unwrap_or_default();
    p.protected = true;
    p.account = account;
    if !get {
        let browser = sec::cookie(&headers, &cookie_name(realm, Some("account")))
            .map(|s| sec::digest(&s))
            .ok_or_else(Failure::csrf)?;
        let form = post(app, request).await?;
        if form.get("confirmed").map(String::as_str) != Some("true")
            || form
                .keys()
                .any(|s| !matches!(s.as_str(), "csrf" | "confirmed"))
        {
            return Err(Failure::csrf());
        }
        let token = form
            .get("csrf")
            .and_then(|s| sec::decode(s))
            .ok_or_else(Failure::csrf)?;
        let revoked = app
            .storage
            .oidc_revoke(
                realm,
                client.ok_or_else(Failure::csrf)?,
                &session,
                &browser,
                &token,
            )
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The approval could not be changed.",
                )
            })?;
        if !revoked {
            return Err(Failure::csrf());
        }
        return Ok(nav(&format!("/realms/{realm}/account/applications"), hx));
    }
    let new_browser = form_token(
        app,
        &mut p,
        &headers,
        "account",
        Some(&session),
        None,
        request_source,
    )
    .await?;
    p.oidc_grants = app
        .storage
        .oidc_grants(realm, &session)
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Approvals are temporarily unavailable.",
            )
        })?;
    if let Some(client) = client {
        let grant = p
            .oidc_grants
            .iter()
            .find(|grant| grant.client == client)
            .ok_or_else(|| Failure::new(StatusCode::NOT_FOUND, "This approval is unavailable."))?;
        p.title = format!("Revoke access for {}?", grant.name);
        p.state = "oidc-revoke";
    } else {
        p.title = "Connected applications".into();
        p.intro = format!("Manage approvals you have given in the {} realm.", p.name);
        p.state = "oidc-applications";
    }
    let mut response = render(&p, StatusCode::OK, hx);
    if let Some(browser) = new_browser {
        cookie(
            &mut response,
            &cookie_name(realm, Some("account")),
            &browser,
        );
    }
    Ok(response)
}

fn token_error(status: StatusCode, error: &str) -> Response {
    let mut response = (status, Json(serde_json::json!({"error":error}))).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    if error == "invalid_client" {
        response.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Basic realm=\"token\""),
        );
    }
    response
}

fn token_rate_limit(admitted: i32) -> Response {
    let status = if admitted > 0 {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let retry = if admitted > 0 { admitted } else { 60 };
    let mut response = token_error(status, "temporarily_unavailable");
    if let Ok(value) = axum::http::HeaderValue::from_str(&retry.to_string()) {
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    response
}

pub(super) async fn token(
    app: &Application,
    request: Request,
    realm: &str,
) -> Result<Response, Failure> {
    use crate::storage::oidc_applications::Exchange;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, encode};
    use sha2::{Digest, Sha256};
    if request.method() != Method::POST {
        return Ok(token_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "invalid_request",
        ));
    }
    let source = source(app, &request)?;
    let subject = key(app, "oidc-token-source", &source)?;
    let admitted = app
        .storage
        .oidc_reserve("oidc_token", &subject, app.config.oidc_limits[1])
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Token service unavailable.",
            )
        })?;
    if admitted != 0 {
        return Ok(token_rate_limit(admitted));
    }
    let Some(raw) = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|v| String::from_utf8(v).ok())
    else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    };
    let Some((encoded_id, encoded_secret)) = raw.split_once(':') else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    };
    let decode_form = |value: &str| -> Option<String> {
        let data = format!("value={value}");
        sec::form_fields(data.as_bytes()).ok()?.remove("value")
    };
    let (Some(client), Some(secret)) = (decode_form(encoded_id), decode_form(encoded_secret))
    else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    };
    if !directory::uuid(&client) || secret.len() > 512 {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client"));
    }
    if request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| {
            !v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let body = match axum::body::to_bytes(request.into_body(), 16_384).await {
        Ok(b) => b,
        Err(_) => return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request")),
    };
    let fields = match sec::form_fields(&body) {
        Ok(f) => f,
        Err(_) => return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request")),
    };
    if fields.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
        ));
    }
    let (Some(code), Some(callback), Some(verifier)) = (
        fields.get("code"),
        fields.get("redirect_uri"),
        fields.get("code_verifier"),
    ) else {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    if verifier.len() < 43
        || verifier.len() > 128
        || !verifier
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~'))
    {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    let secret_digest = sec::digest(&secret);
    let code_digest = sec::digest(code);
    let challenge = sec::encode(&Sha256::digest(verifier.as_bytes()));
    let exchange = Exchange {
        realm,
        client: &client,
        secret: &secret_digest,
        code: &code_digest,
        callback,
        challenge: &challenge,
    };
    let snapshot = app
        .storage
        .oidc_exchange_snapshot(&exchange)
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Token service unavailable.",
            )
        })?;
    match snapshot.outcome.as_str() {
        "invalid_client" => return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client")),
        "invalid_grant" => return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_grant")),
        "ok" => {}
        _ => {
            return Ok(token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
            ));
        }
    };
    let (
        Some(kid),
        Some(generation),
        Some(jwk),
        Some(sub),
        Some(auth_time),
        Some(now),
        Some(session_end),
    ) = (
        snapshot.kid,
        snapshot.generation,
        snapshot.jwk,
        snapshot.subject,
        snapshot.authentication_time,
        snapshot.now,
        snapshot.session_end,
    )
    else {
        return Ok(token_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ));
    };
    let Some(key) = app
        .config
        .oidc_keyring
        .as_ref()
        .and_then(|keys| keys.get(realm, &kid))
    else {
        return Ok(token_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ));
    };
    let expires = (now + 300).min(session_end);
    if expires <= now {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    let mut claims = serde_json::json!({"iss":app.config.realm_issuer(realm),"sub":sub,"aud":client,"iat":now,"exp":expires,"auth_time":auth_time});
    if let Some(nonce) = snapshot.nonce {
        claims["nonce"] = serde_json::Value::String(nonce);
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.clone());
    let jwt = match encode(&header, &claims, key) {
        Ok(jwt) => jwt,
        Err(_) => {
            return Ok(token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
            ));
        }
    };
    let material: serde_json::Value = match serde_json::from_str(&jwk) {
        Ok(v) => v,
        Err(_) => {
            return Ok(token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
            ));
        }
    };
    let (Some(n), Some(e)) = (material["n"].as_str(), material["e"].as_str()) else {
        return Ok(token_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ));
    };
    let verify = match DecodingKey::from_rsa_components(n, e) {
        Ok(k) => k,
        Err(_) => {
            return Ok(token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
            ));
        }
    };
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_aud = false;
    if decode::<serde_json::Value>(&jwt, &verify, &validation).is_err() {
        return Ok(token_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ));
    }
    let bearer = sec::encode(&sec::random().map_err(|_| {
        Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Token service unavailable.",
        )
    })?);
    let bearer_digest = sec::digest(&bearer);
    let committed = app
        .storage
        .oidc_exchange_commit(
            &exchange,
            &kid,
            generation,
            &sub,
            now,
            expires,
            &bearer_digest,
        )
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Token service unavailable.",
            )
        })?;
    if !committed {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    let mut response=Json(serde_json::json!({"id_token":jwt,"access_token":bearer,"token_type":"Bearer","expires_in":expires-now})).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    Ok(response)
}

pub(super) async fn userinfo(
    app: &Application,
    request: Request,
    realm: &str,
) -> Result<Response, Failure> {
    if !matches!(*request.method(), Method::GET | Method::POST) {
        return Ok(token_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "invalid_request",
        ));
    }
    let source = source(app, &request)?;
    let subject = key(app, "oidc-userinfo-source", &source)?;
    let admitted = app
        .storage
        .oidc_reserve("oidc_userinfo", &subject, app.config.oidc_limits[2])
        .await
        .map_err(|_| Failure::new(StatusCode::SERVICE_UNAVAILABLE, "UserInfo unavailable."))?;
    if admitted != 0 {
        return Ok(token_rate_limit(admitted));
    }
    let bearer = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let info = if let Some(bearer) = bearer {
        app.storage
            .oidc_userinfo(realm, &sec::digest(bearer))
            .await
            .map_err(|_| Failure::new(StatusCode::SERVICE_UNAVAILABLE, "UserInfo unavailable."))?
    } else {
        None
    };
    let Some(info) = info else {
        let mut response = token_error(StatusCode::UNAUTHORIZED, "invalid_token");
        response.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        return Ok(response);
    };
    let mut claims = serde_json::json!({"sub":info.subject});
    if info.scopes.iter().any(|s| s == "profile")
        && let Some(name) = info.display_name
    {
        claims["name"] = serde_json::Value::String(name);
    }
    if info.scopes.iter().any(|s| s == "email") {
        claims["email"] = serde_json::Value::String(info.email);
        claims["email_verified"] = serde_json::Value::Bool(false);
    }
    Ok(Json(claims).into_response())
}
