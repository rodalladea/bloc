use super::*;

pub(super) async fn exchange(
    app: &Application,
    r: &str,
    browser: &[u8; 32],
    csrf: &[u8; 32],
    digest: &[u8; 32],
) -> Result<Option<Response>, Failure> {
    let Some((grant, provider)) = app
        .storage
        .broker_recovery_exchange(r, browser, csrf, digest)
        .await?
    else {
        return Ok(None);
    };
    broker::redirect(
        app,
        r,
        &provider,
        broker::StartContext {
            browser,
            csrf,
            operation: Some(&format!("recovery:{grant}")),
            parent: None,
            interaction: None,
            interaction_browser: None,
            session: None,
        },
    )
    .await
    .map(Some)
}

pub(super) async fn confirm(
    app: &Application,
    r: &str,
    id: &str,
    browser: &[u8; 32],
    csrf: &[u8; 32],
) -> Result<Response, Failure> {
    let bearer = random()?;
    let new_csrf = sec::random().map_err(|_| realm_storage::Error::Storage)?;
    if !app
        .storage
        .broker_recovery_confirm(r, id, browser, csrf, &sec::digest(&bearer), &new_csrf)
        .await?
    {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "This replacement is unavailable. Contact your administrator.",
        ));
    }
    let mut response = nav(&format!("/realms/{r}/mfa"), false);
    mfa::clear_session(&mut response, r);
    mfa::flow_cookie(&mut response, r, &bearer);
    Ok(response)
}

pub(super) fn completed(r: &str) -> Response {
    let mut response = nav(&format!("/realms/{r}/login"), false);
    mfa::clear_session(&mut response, r);
    mfa::flow_cookie(&mut response, r, "");
    response
}
