use crate::{
    administrator::expired,
    storage::directory::{DirectoryError, Record},
};
use askama::Template;
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
pub(super) struct Page {
    pub(super) workspace: crate::workspace::Workspace,
    pub(super) title: String,
    intro: String,
    pub(super) list_path: String,
    pub(super) detail_path: String,
    pub(super) realm_path: String,
    pub(super) user: bool,
    pub(super) list: bool,
    pub(super) create: bool,
    pub(super) realm: Record,
    pub(super) record: Record,
    pub(super) rows: Vec<Record>,
    pub(super) csrf: String,
    pub(super) email: String,
    pub(super) creation: String,
    pub(super) version: String,
    pub(super) next: String,
    pub(super) continued: bool,
    feedback: String,
    recovery: String,
    recovery_label: &'static str,
    pub(super) invalid: &'static str,
    pub(super) error: &'static str,
    pub(super) hidden: bool,
    pub(super) confirm: bool,
    pub(super) status: String,
    combined: &'static str,
    pub(super) cancel_focus: bool,
}
impl Page {
    pub(super) fn new() -> Self {
        Self {
            workspace: crate::workspace::Workspace::default(),
            title: "Directory access".into(),
            intro: String::new(),
            list_path: "/admin/realms".into(),
            detail_path: String::new(),
            realm_path: String::new(),
            user: false,
            list: false,
            create: false,
            realm: Record::default(),
            record: Record::default(),
            rows: vec![],
            csrf: String::new(),
            email: String::new(),
            creation: String::new(),
            version: String::new(),
            next: String::new(),
            continued: false,
            feedback: String::new(),
            recovery: "/admin/realms".into(),
            recovery_label: "Back to realms",
            invalid: "",
            error: "",
            hidden: false,
            confirm: false,
            status: String::new(),
            combined: "Active",
            cancel_focus: false,
        }
    }
    pub(super) fn describe(&mut self, reading: bool) {
        self.title = if self.list {
            if self.user {
                "Users".into()
            } else {
                "Realms".into()
            }
        } else if self.create {
            if self.user {
                "Create user".into()
            } else {
                "Create realm".into()
            }
        } else if self.user {
            "User details".into()
        } else {
            self.realm.name.clone()
        };
        self.intro = if self.list && reading {
            ""
        } else if self.create || self.list {
            if self.user {
                "Add an independent user to this realm."
            } else {
                "Give this directory a name. Its identity stays fixed when the name changes."
            }
        } else if self.user {
            self.record.email.as_str()
        } else {
            "Manage this directory’s name, users and status."
        }
        .into();
        self.combined = match (self.realm.status.as_str(), self.record.status.as_str()) {
            ("suspended", "suspended") => "Realm suspended and user suspended",
            ("suspended", _) => "Realm suspended",
            (_, "suspended") => "User suspended",
            _ => "Active",
        };
    }

    pub(super) fn form_path(&self) -> String {
        if self.create {
            format!("{}/new", self.list_path)
        } else {
            self.detail_path.clone()
        }
    }
    pub(super) fn fail(&mut self, feedback: &str, recovery: &str, label: &'static str) {
        self.feedback = feedback.into();
        self.recovery = recovery.into();
        self.recovery_label = label;
    }
}
#[derive(Template)]
#[template(path = "directory/page.html")]
struct Full<'a> {
    p: &'a Page,
}
#[derive(Template)]
#[template(path = "directory/content.html")]
struct Fragment<'a> {
    p: &'a Page,
}
pub(super) fn render(p: &Page, status: StatusCode, hx: bool) -> Response {
    let result = if hx {
        Fragment { p }.render()
    } else {
        Full { p }.render()
    };
    let mut response = match result {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    response
}
pub(super) fn failure(path: &str, status: StatusCode, hx: bool) -> Response {
    let mut p = Page::new();
    p.hidden = true;
    let reload = if path == "/admin/realms" || path.ends_with("/users") {
        format!("{path}/new")
    } else {
        path.trim_end_matches("/status").to_owned()
    };
    match status {
        StatusCode::SERVICE_UNAVAILABLE => p.fail(
            "bloc cannot access the information needed for this request. Try again shortly.",
            path,
            "Try again",
        ),
        StatusCode::NOT_FOUND => {
            p.title = "Record not found".into();
            p.fail(
                "This record is not available at this address.",
                "/admin/realms",
                "Back to realms",
            )
        }
        StatusCode::FORBIDDEN => p.fail(
            "This form cannot be submitted. Nothing was changed. Reload the form to continue.",
            &reload,
            "Reload form",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => {
            p.fail("The submitted form is too large.", path, "Reload form")
        }
        StatusCode::UNSUPPORTED_MEDIA_TYPE => p.fail(
            "Submit this form using the supported format.",
            &reload,
            "Reload form",
        ),
        _ => p.fail("The request could not be read.", path, "Reload form"),
    };
    render(&p, status, hx)
}
pub(super) fn storage_failure(e: DirectoryError, path: &str, hx: bool) -> Response {
    match e {
        DirectoryError::Authority => expired(hx),
        DirectoryError::Storage => failure(path, StatusCode::SERVICE_UNAVAILABLE, hx),
    }
}

#[cfg(test)]
mod tests;
