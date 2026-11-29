use askama::Template;
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
struct Field {
    name: &'static str,
    label: &'static str,
    kind: &'static str,
    autocomplete: &'static str,
}
pub(super) struct Page {
    pub(super) workspace: crate::workspace::Workspace,
    pub(super) title: &'static str,
    intro: &'static str,
    pub(super) path: String,
    pub(super) home: bool,
    pub(super) closed: bool,
    pub(super) unavailable: bool,
    pub(super) reload: bool,
    pub(super) email: String,
    pub(super) csrf: String,
    pub(super) feedback: String,
    pub(super) invalid: &'static str,
    pub(super) field_error: &'static str,
    fields: Vec<Field>,
    command: &'static str,
    action: &'static str,
    change: bool,
    secondary: &'static str,
    secondary_path: &'static str,
    version: &'static str,
}
impl Page {
    pub(super) fn setup_closed(mut self, hx: bool) -> Response {
        self.closed = true;
        self.title = "Setup is complete";
        self.intro = "This installation already has an administrator.";
        render(&self, StatusCode::CONFLICT, hx)
    }

    pub(super) fn new(path: &str) -> Self {
        let path = path.split('?').next().unwrap_or(path);
        let (title, intro, action, names, command) = match path {
            "/admin/setup" => (
                "Set up bloc",
                "Create the installation administrator using a code generated through deployment access.",
                "Create administrator",
                vec!["code", "email", "password", "password_confirmation"],
                "bloc admin setup-code",
            ),
            "/admin/recovery" => (
                "Recover administrator access",
                "Generate a recovery code through deployment access, then choose a new password.",
                "Reset password",
                vec!["code", "password", "password_confirmation"],
                "bloc admin recovery-code",
            ),
            "/admin/password" => (
                "Change password",
                "Enter your current password and choose a replacement.",
                "Change password",
                vec!["current_password", "password", "password_confirmation"],
                "",
            ),
            "/admin" | "/admin/logout" => (
                "Installation",
                "Manage realms and installation details.",
                "Sign out",
                vec![],
                "",
            ),
            _ => (
                "Sign in to bloc",
                "Use your installation administrator account.",
                "Sign in",
                vec!["email", "password"],
                "",
            ),
        };
        let fields = names
            .into_iter()
            .map(|name| {
                let (label, kind, autocomplete) = match name {
                    "code" => ("Operator code", "text", "off"),
                    "email" => ("Email address", "email", "username"),
                    "current_password" => ("Current password", "password", "current-password"),
                    "password_confirmation" => ("Confirm password", "password", "new-password"),
                    _ => (
                        if matches!(path, "/admin/recovery" | "/admin/password") {
                            "New password"
                        } else {
                            "Password"
                        },
                        "password",
                        if path == "/admin/login" {
                            "current-password"
                        } else {
                            "new-password"
                        },
                    ),
                };
                Field {
                    name,
                    label,
                    kind,
                    autocomplete,
                }
            })
            .collect();
        Self {
            workspace: crate::workspace::Workspace::default(),
            title,
            intro,
            action,
            fields,
            command,
            path: if path == "/admin" {
                "/admin/logout".into()
            } else {
                path.into()
            },
            home: matches!(path, "/admin" | "/admin/logout"),
            closed: false,
            unavailable: false,
            reload: false,
            email: String::new(),
            csrf: String::new(),
            feedback: String::new(),
            invalid: "",
            field_error: "",
            change: matches!(path, "/admin/password" | "/admin/recovery"),
            secondary: if path == "/admin/login" {
                "Recover access"
            } else if path == "/admin/password" {
                "Back to administration"
            } else {
                "Back to sign in"
            },
            secondary_path: if path == "/admin/login" {
                "/admin/recovery"
            } else if path == "/admin/password" {
                "/admin"
            } else {
                "/admin/login"
            },
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}
#[derive(Template)]
#[template(path = "administrator/page.html")]
pub(super) struct Full<'a> {
    pub(super) page: &'a Page,
}
#[derive(Template)]
#[template(path = "administrator/content.html")]
pub(super) struct Fragment<'a> {
    pub(super) page: &'a Page,
}
pub(super) fn render(page: &Page, status: StatusCode, hx: bool) -> Response {
    let html = if hx {
        Fragment { page }.render()
    } else {
        Full { page }.render()
    };
    let mut response = match html {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "Temporarily unavailable").into_response(),
    };
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    response
}
pub(super) fn unavailable(path: &str, hx: bool) -> Response {
    let mut page = Page::new(path);
    page.title = "Temporarily unavailable";
    page.unavailable = true;
    render(&page, StatusCode::SERVICE_UNAVAILABLE, hx)
}
