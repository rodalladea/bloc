use super::{
    field, name,
    resource::Resource,
    uuid, version,
    view::{Page, failure, storage_failure},
};
use crate::{
    administrator::navigation,
    credentials,
    storage::{Storage, directory::Mutation},
};
use axum::{http::StatusCode, response::Response};
use std::collections::BTreeMap;
use std::ops::ControlFlow::{self, Break, Continue};

fn valid_submission(route: &Resource<'_>, p: &mut Page, form: &BTreeMap<String, String>) -> bool {
    let creating = p.list;
    p.list = false;
    p.create = creating;
    if creating {
        p.title = if p.user {
            "Create user".into()
        } else {
            "Create realm".into()
        };
    }
    let allowed: &[&str] = if route.status {
        &["csrf", "version", "status"]
    } else if p.user {
        if creating {
            &["csrf", "creation_id", "email", "display_name"]
        } else {
            &[
                "csrf",
                "version",
                "email",
                "display_name",
                "email_confirmed",
            ]
        }
    } else if creating {
        &["csrf", "creation_id", "name"]
    } else {
        &["csrf", "version", "name"]
    };
    let original_email = p.record.email.clone();
    let mut invalid = false;
    if form.keys().any(|k| !allowed.contains(&k.as_str())) {
        p.fail(
            "This form contains unsupported fields. Nothing was changed.",
            &p.form_path(),
            "Reload form",
        );
        invalid = true;
    }
    p.creation = field(form, "creation_id").into();
    p.version = field(form, "version").into();
    p.status = field(form, "status").into();
    if creating && !uuid(&p.creation)
        || !creating && version(&p.version).is_none()
        || route.status && !matches!(p.status.as_str(), "active" | "suspended")
    {
        p.fail(
            "This form contains an invalid value. Reload the form to continue.",
            &p.form_path(),
            "Reload form",
        );
        invalid = true;
    }
    if !route.status {
        if p.user {
            p.record.email = field(form, "email").into();
            p.record.display_name = field(form, "display_name").into();
            match credentials::normalize_email(&p.record.email) {
                Ok(e) => p.record.email = e,
                Err(_) => {
                    p.invalid = "email";
                    p.error = "Enter a valid ASCII email address, up to 254 bytes.";
                    invalid = true;
                }
            }
            match name(&p.record.display_name, true) {
                Ok(n) => p.record.display_name = n,
                Err(_) => {
                    p.invalid = "display-name";
                    p.error = "Up to 128 characters and 512 UTF-8 bytes. Control characters are not allowed.";
                    invalid = true;
                }
            }
        } else {
            p.record.name = field(form, "name").into();
            match name(&p.record.name, false) {
                Ok(n) => p.record.name = n,
                Err(_) => {
                    p.invalid = "name";
                    p.error = "Enter a name without control characters, within both limits.";
                    invalid = true;
                }
            }
        }
    }
    if !invalid
        && p.user
        && !creating
        && !route.status
        && p.record.email != original_email
        && field(form, "email_confirmed") != "true"
    {
        p.invalid = "email";
        p.error = "Confirm the email change. Existing sessions and access links will end; the new email remains unverified.";
        invalid = true;
    }
    !invalid
}

pub(super) async fn submit(
    storage: &Storage,
    session: &[u8; 32],
    route: &Resource<'_>,
    p: &mut Page,
    form: &BTreeMap<String, String>,
    hx: bool,
) -> ControlFlow<Response, StatusCode> {
    if !valid_submission(route, p, form) {
        return Continue(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let creating = p.create;
    let id = if creating {
        p.creation.as_str()
    } else if p.user {
        route.user_id.unwrap_or("")
    } else {
        route.realm_id.unwrap_or("")
    };
    let realm = if p.user {
        route.realm_id.unwrap_or("")
    } else {
        id
    };
    let operation = match (p.user, creating, route.status) {
        (true, true, _) => "user_create",
        (true, false, true) => "user_status",
        (true, false, false) => "user_update",
        (false, true, _) => "realm_create",
        (false, false, true) => "realm_status",
        _ => "realm_update",
    };
    let result = storage
        .directory_mutate(
            session,
            Mutation {
                operation,
                realm,
                user: p.user.then_some(id),
                version: version(&p.version).unwrap_or(0),
                profile: if p.user {
                    &p.record.email
                } else {
                    &p.record.name
                },
                display: if p.record.display_name.is_empty() {
                    None
                } else {
                    Some(&p.record.display_name)
                },
                status: &p.status,
            },
        )
        .await;
    let target = if p.user {
        format!("{}/{id}", p.list_path)
    } else {
        format!("/admin/realms/{id}")
    };
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(e) => return Break(storage_failure(e, route.path, hx)),
    };
    match outcome.as_str() {
        "ok" => return Break(navigation(&target, hx)),
        "missing" => return Break(failure(route.path, StatusCode::NOT_FOUND, hx)),
        "stale" => p.fail(
            "This record changed after you opened the form. Nothing was saved. Reload the current record before editing again.",
            &target,
            "Reload current record",
        ),
        "email_conflict" => p.fail(
            if creating {
                "This email is already used in this realm. Choose another email address."
            } else {
                "This email is already used in this realm. Nothing was changed."
            },
            "",
            "",
        ),
        "foreign_creation" => {
            p.creation.clear();
            p.fail(
                "This creation form cannot be used. Nothing was created. Open a new form to continue.",
                &format!("{}/new", p.list_path),
                "Open new form",
            );
        }
        "reused" => p.fail(
            if p.user {
                "This creation form has already been used. No second user was created."
            } else {
                "This creation form has already been used. No second realm was created."
            },
            &target,
            if p.user { "Review existing user" } else { "Review existing realm" },
        ),
        _ => return Break(failure(route.path, StatusCode::SERVICE_UNAVAILABLE, hx)),
    }
    Continue(StatusCode::CONFLICT)
}
