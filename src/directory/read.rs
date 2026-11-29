use super::{
    field,
    resource::Resource,
    uuid, version,
    view::{Page, failure, render, storage_failure},
};
use crate::{request_security as sec, storage::Storage};
use axum::{http::StatusCode, response::Response};
use std::collections::BTreeMap;
use std::ops::ControlFlow::{self, Break, Continue};

pub(super) enum LoadError {
    Missing,
    Storage(crate::storage::directory::DirectoryError),
}

impl LoadError {
    pub(super) fn response(self, path: &str, hx: bool) -> Response {
        match self {
            Self::Missing => failure(path, StatusCode::NOT_FOUND, hx),
            Self::Storage(error) => storage_failure(error, path, hx),
        }
    }
}

pub(super) async fn load_records(
    storage: &Storage,
    session: &[u8; 32],
    route: &Resource<'_>,
    p: &mut Page,
    hx: bool,
) -> Result<(), LoadError> {
    if let Some(id) = route.realm_id {
        p.realm = storage
            .directory_realms(session, Some(id), None)
            .await
            .map_err(LoadError::Storage)?
            .into_iter()
            .next()
            .ok_or(LoadError::Missing)?;
    }
    if p.user {
        if let Some(id) = route.user_id {
            p.record = storage
                .directory_users(session, route.realm_id.unwrap_or(""), Some(id), None)
                .await
                .map_err(LoadError::Storage)?
                .into_iter()
                .next()
                .ok_or(LoadError::Missing)?;
        }
    } else {
        p.record = p.realm.clone();
    }
    if !hx {
        p.workspace = crate::workspace::Workspace::load(storage, session, p.realm.clone())
            .await
            .map_err(LoadError::Storage)?;
    }
    Ok(())
}

pub(super) async fn populate(
    storage: &Storage,
    session: &[u8; 32],
    route: &Resource<'_>,
    p: &mut Page,
    query: &str,
    hx: bool,
) -> ControlFlow<Response, StatusCode> {
    let params = match if query.is_empty() {
        Ok(BTreeMap::new())
    } else {
        sec::form_fields(query.as_bytes())
    } {
        Ok(q) => q,
        Err(s) => return Break(failure(route.path, s, hx)),
    };
    if p.list {
        let cursor = if let Some(c) = params.get("cursor") {
            let parsed = c.split_once('.').and_then(|(t, id)| {
                t.parse::<i64>()
                    .ok()
                    .filter(|n| *n >= 0)
                    .filter(|_| uuid(id))
                    .map(|n| (n, id))
            });
            if parsed.is_none() {
                p.fail(
                    "This page link is invalid. Return to the first page.",
                    &p.list_path.clone(),
                    "First page",
                );
                return Break(render(p, StatusCode::UNPROCESSABLE_ENTITY, hx));
            }
            parsed
        } else {
            None
        };
        p.continued = cursor.is_some();
        let result = if p.user {
            storage
                .directory_users(session, route.realm_id.unwrap_or(""), None, cursor)
                .await
        } else {
            storage.directory_realms(session, None, cursor).await
        };
        p.rows = match result {
            Ok(rows) => rows,
            Err(e) => return Break(storage_failure(e, route.path, hx)),
        };
        if p.rows.len() > 50 {
            p.rows.truncate(50);
            if let Some(last) = p.rows.last() {
                p.next = format!("{}?cursor={}.{}", p.list_path, last.cursor, last.id);
            }
        }
    } else if route.status {
        let v = field(&params, "version");
        let s = field(&params, "status");
        if version(v).is_none() || !matches!(s, "active" | "suspended") {
            p.fail(
                "This form contains an invalid value. Reload the form to continue.",
                &p.detail_path.clone(),
                "Reload current record",
            );
            return Continue(StatusCode::UNPROCESSABLE_ENTITY);
        } else {
            p.confirm = true;
            p.status = s.into();
            p.version = v.into();
        }
    } else {
        p.cancel_focus = field(&params, "cancel") == "1";
    }
    Continue(StatusCode::OK)
}
