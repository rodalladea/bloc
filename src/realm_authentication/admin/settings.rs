use super::{Form, Lifetime, Page, Policy, Toggle, val};

pub(super) fn settings_fields(p: &mut Page, policy: &Policy) {
    p.mfa_policy = policy.mfa.clone();
    p.field(
        "password_min_length",
        "Minimum length",
        "number",
        &policy.minimum.to_string(),
        "16–128 characters. Maximum password length is 128 characters.",
    );
    p.field(
        "session_limit",
        "Active sessions per user",
        "number",
        &policy.limit.to_string(),
        "1–100. New sign-ins end the oldest session at this limit.",
    );
    p.toggles = vec![
        Toggle {
            name: "registration_enabled",
            label: "Allow users to create accounts",
            checked: policy.registration,
        },
        Toggle {
            name: "require_uppercase",
            label: "Require an uppercase letter",
            checked: policy.upper,
        },
        Toggle {
            name: "require_lowercase",
            label: "Require a lowercase letter",
            checked: policy.lower,
        },
        Toggle {
            name: "require_number",
            label: "Require a number",
            checked: policy.number,
        },
        Toggle {
            name: "require_special",
            label: "Require a special character",
            checked: policy.special,
        },
    ];
    for (name, label, seconds, help) in [
        (
            "activation_ttl_seconds",
            "Activation link lifetime",
            policy.activation,
            "5 minutes–7 days.",
        ),
        (
            "reset_ttl_seconds",
            "Password-reset link lifetime",
            policy.reset,
            "5 minutes–24 hours.",
        ),
        (
            "session_idle_seconds",
            "Inactivity timeout",
            policy.idle,
            "1 minute–24 hours. Cannot exceed the total lifetime.",
        ),
        (
            "session_absolute_seconds",
            "Total session lifetime",
            policy.absolute,
            "5 minutes–30 days.",
        ),
    ] {
        let (value, unit) = if seconds % 86400 == 0 {
            (seconds / 86400, "days")
        } else if seconds % 3600 == 0 {
            (seconds / 3600, "hours")
        } else if seconds % 60 == 0 {
            (seconds / 60, "minutes")
        } else {
            (seconds, "seconds")
        };
        p.lifetimes.push(Lifetime {
            name,
            label,
            value: value.to_string(),
            unit,
            help,
            error: String::new(),
        })
    }
}
pub(super) fn settings_values(form: &Form) -> Result<Vec<String>, String> {
    let mut values = vec![];
    for n in [
        "registration_enabled",
        "password_min_length",
        "require_uppercase",
        "require_lowercase",
        "require_number",
        "require_special",
        "activation_ttl_seconds",
        "reset_ttl_seconds",
        "session_idle_seconds",
        "session_absolute_seconds",
        "session_limit",
    ] {
        if matches!(
            n,
            "registration_enabled"
                | "require_uppercase"
                | "require_lowercase"
                | "require_number"
                | "require_special"
        ) {
            let v = val(form, n);
            if !matches!(v, "" | "true" | "false" | "on") {
                return Err(n.into());
            }
            values.push(matches!(v, "true" | "on").to_string());
        } else {
            let v = val(form, n).parse::<i32>().map_err(|_| n.to_owned())?;
            let multiplier = match val(form, &format!("{n}_unit")) {
                "" | "seconds" => 1,
                "minutes" => 60,
                "hours" => 3600,
                "days" => 86400,
                _ => return Err(n.into()),
            };
            values.push(
                v.checked_mul(multiplier)
                    .ok_or_else(|| n.to_owned())?
                    .to_string(),
            );
        }
    }
    for (index, name, minimum, maximum) in [
        (1, "password_min_length", 16, 128),
        (6, "activation_ttl_seconds", 300, 604800),
        (7, "reset_ttl_seconds", 300, 86400),
        (8, "session_idle_seconds", 60, 86400),
        (9, "session_absolute_seconds", 300, 2592000),
        (10, "session_limit", 1, 100),
    ] {
        let v = values[index].parse::<i32>().map_err(|_| name.to_owned())?;
        if !(minimum..=maximum).contains(&v) {
            return Err(name.into());
        }
    }
    if values[8].parse::<i32>().unwrap_or(0) > values[9].parse::<i32>().unwrap_or(0) {
        return Err("session_idle_seconds".into());
    }
    Ok(values)
}

pub(super) fn parse_mfa_policy(
    form: &Form,
    current: &crate::mfa::policy::Policy,
) -> Result<crate::mfa::policy::Policy, ()> {
    if !form.contains_key("mfa_mode") {
        return Ok(current.clone());
    }
    let mode = crate::mfa::policy::Mode::parse(val(form, "mfa_mode")).ok_or(())?;
    let checkbox = |name: &str| -> Result<bool, ()> {
        match val(form, name) {
            "true" | "on" => Ok(true),
            "" | "false" => Ok(false),
            _ => Err(()),
        }
    };
    let mut methods = vec![];
    for (name, method) in [
        ("mfa_totp_allowed", "totp"),
        ("mfa_webauthn_allowed", "webauthn"),
    ] {
        if checkbox(name)? {
            methods.push(method.to_owned());
        }
    }
    if mode != crate::mfa::policy::Mode::Disabled && methods.is_empty() {
        return Err(());
    }
    let preferred = match val(form, "mfa_preferred_method") {
        "" => None,
        value if methods.iter().any(|m| m == value) => Some(value.to_owned()),
        _ => return Err(()),
    };
    let ttl = val(form, "mfa_flow_ttl_seconds")
        .parse::<i32>()
        .map_err(|_| ())?;
    let recovery_ttl = val(form, "mfa_admin_recovery_ttl_seconds")
        .parse::<i32>()
        .map_err(|_| ())?;
    if !(120..=600).contains(&ttl) || !(300..=3600).contains(&recovery_ttl) {
        return Err(());
    }
    Ok(crate::mfa::policy::Policy {
        mode,
        methods,
        preferred,
        codes: checkbox("mfa_recovery_codes_enabled")?,
        assisted: checkbox("mfa_admin_recovery_enabled")?,
        ttl,
        recovery_ttl,
    })
}
