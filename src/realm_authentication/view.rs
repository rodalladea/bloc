use super::*;
pub(super) struct Field {
    pub(super) name: String,
    pub(super) label: String,
    pub(super) kind: &'static str,
    pub(super) value: String,
    pub(super) help: String,
    pub(super) error: String,
    pub(super) autocomplete: &'static str,
}
impl Field {
    fn placeholder(&self) -> &str {
        match self.name.as_str() {
            "email" => "you@example.com",
            "code" => "Enter your access code",
            "current_password" => "Enter your current password",
            "password" if self.autocomplete == "current-password" => "Enter your password",
            "password" => "Choose a password",
            "password_confirmation" => "Re-enter your password",
            "display_name" => "e.g. Alex Morgan",
            _ => &self.label,
        }
    }
}

pub(super) struct Toggle {
    pub(super) name: &'static str,
    pub(super) label: &'static str,
    pub(super) checked: bool,
}
pub(super) struct Lifetime {
    pub(super) name: &'static str,
    pub(super) label: &'static str,
    pub(super) value: String,
    pub(super) unit: &'static str,
    pub(super) help: &'static str,
    pub(super) error: String,
}
pub(super) struct Page {
    pub(super) broker_links: Vec<crate::storage::broker_account::AccountLink>,
    pub(super) broker_providers: Vec<crate::storage::broker::Provider>,
    pub(super) broker_interaction: String,
    pub(super) oidc_grants: Vec<crate::storage::oidc_applications::PersonalGrant>,
    pub(super) shell_csrf: String,
    pub(super) mfa_factors: Vec<crate::storage::realm::mfa::account::Factor>,
    pub(super) mfa_epoch: i64,
    pub(super) mfa_operation: String,
    pub(super) mfa_unused_codes: i64,
    pub(super) mfa_has_totp: bool,
    pub(super) mfa_pending_totp: bool,
    pub(super) mfa_has_webauthn: bool,
    pub(super) mfa_codes_available: bool,
    pub(super) mfa_default: String,
    pub(super) mfa_active_count: i64,
    pub(super) mfa_codes: zeroize::Zeroizing<String>,
    pub(super) mfa_setup_key: zeroize::Zeroizing<String>,
    pub(super) mfa_policy: crate::mfa::policy::Policy,
    pub(super) workspace: crate::workspace::Workspace,
    pub(super) title: String,
    pub(super) intro: String,
    pub(super) state: &'static str,
    pub(super) realm: String,
    pub(super) name: String,
    pub(super) path: String,
    pub(super) base: String,
    pub(super) account: Account,
    pub(super) admin: bool,
    pub(super) protected: bool,
    pub(super) csrf: String,
    pub(super) fields: Vec<Field>,
    pub(super) toggles: Vec<Toggle>,
    pub(super) lifetimes: Vec<Lifetime>,
    pub(super) feedback: String,
    pub(super) error: bool,
    pub(super) hidden: bool,
    pub(super) action: &'static str,
    pub(super) version: i64,
    pub(super) registration: bool,
    pub(super) sessions: Vec<Session>,
    pub(super) confirm: String,
    pub(super) confirm_values: Vec<(String, String)>,
    pub(super) hidden_fields: Vec<(String, String)>,
    pub(super) secret: String,
    pub(super) link: String,
    pub(super) expiry: String,
    pub(super) purpose: String,
}
impl Page {
    fn user_detail_path(&self) -> Option<&str> {
        let (user, operation) = self.path.rsplit_once('/')?;
        matches!(operation, "access-links" | "mfa-recovery").then_some(user)
    }

    pub(super) fn new(r: &str, path: &str) -> Self {
        Self {
            broker_links: vec![],
            broker_providers: vec![],
            broker_interaction: String::new(),
            oidc_grants: vec![],
            shell_csrf: String::new(),
            mfa_factors: vec![],
            mfa_epoch: 0,
            mfa_operation: String::new(),
            mfa_unused_codes: 0,
            mfa_has_totp: false,
            mfa_pending_totp: false,
            mfa_has_webauthn: false,
            mfa_codes_available: false,
            mfa_default: String::new(),
            mfa_active_count: 0,
            mfa_codes: zeroize::Zeroizing::new(String::new()),
            mfa_setup_key: zeroize::Zeroizing::new(String::new()),
            mfa_policy: crate::mfa::policy::Policy::default(),
            workspace: crate::workspace::Workspace::default(),
            title: String::new(),
            intro: String::new(),
            state: "login",
            realm: r.into(),
            name: String::new(),
            path: path.into(),
            base: format!("/realms/{r}"),
            account: Account::default(),
            admin: false,
            protected: false,
            csrf: String::new(),
            fields: vec![],
            toggles: vec![],
            lifetimes: vec![],
            feedback: String::new(),
            error: false,
            hidden: false,
            action: "Continue",
            version: 0,
            registration: false,
            sessions: vec![],
            confirm: String::new(),
            confirm_values: vec![],
            hidden_fields: vec![],
            secret: String::new(),
            link: String::new(),
            expiry: String::new(),
            purpose: String::new(),
        }
    }
    pub(super) fn field(
        &mut self,
        name: &str,
        label: &str,
        kind: &'static str,
        value: &str,
        help: &str,
    ) {
        self.fields.push(Field {
            name: name.into(),
            label: label.into(),
            kind,
            value: if kind == "password" {
                String::new()
            } else {
                value.into()
            },
            help: help.into(),
            error: String::new(),
            autocomplete: if name == "current_password"
                || name == "password" && self.state == "login"
            {
                "current-password"
            } else if kind == "password" && name != "code" {
                "new-password"
            } else if name == "email" {
                "username"
            } else {
                "off"
            },
        })
    }
    pub(super) fn invalid(&mut self, name: &str, message: &str) {
        self.error = true;
        if let Some(field) = self.fields.iter_mut().find(|field| field.name == name) {
            field.error = message.into();
        } else if let Some(lifetime) = self.lifetimes.iter_mut().find(|field| field.name == name) {
            lifetime.error = message.into();
        } else {
            self.feedback = message.into();
        }
    }
    pub(super) fn passwords(&mut self, p: &Policy) {
        self.field(
            "password",
            if self.state == "password" {
                "New password"
            } else {
                "Password"
            },
            "password",
            "",
            &p.requirements(),
        );
        self.field(
            "password_confirmation",
            "Confirm password",
            "password",
            "",
            "",
        );
    }
}
#[derive(Template)]
#[template(path = "realm/page.html")]
pub(super) struct Full<'a> {
    pub(super) p: &'a Page,
}
#[derive(Template)]
#[template(path = "realm/content.html")]
pub(super) struct Fragment<'a> {
    pub(super) p: &'a Page,
}
pub(super) fn render(p: &Page, status: StatusCode, hx: bool) -> Response {
    let html = if hx {
        Fragment { p }.render()
    } else {
        Full { p }.render()
    };
    let mut r = match html {
        Ok(h) => (status, Html(h)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    r.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}
