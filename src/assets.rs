use crate::Application;
use axum::{
    Router,
    http::header,
    routing::{MethodRouter, get},
};

const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";

fn asset(content_type: &'static str, body: &'static str) -> MethodRouter<Application> {
    get(move || async move { ([(header::CONTENT_TYPE, content_type)], body) })
}

pub(crate) fn routes() -> Router<Application> {
    Router::new()
        .route(
            "/assets/favicon.svg",
            asset("image/svg+xml", include_str!("../assets/favicon.svg")),
        )
        .route(
            "/assets/ui.css",
            asset(CSS, include_str!("../assets/ui.css")),
        )
        .route("/assets/ui.js", asset(JS, include_str!("../assets/ui.js")))
        .route(
            "/assets/webauthn.js",
            asset(JS, include_str!("../assets/webauthn.js")),
        )
        .route(
            "/assets/directory.css",
            asset(CSS, include_str!("../assets/directory.css")),
        )
        .route(
            "/assets/applications.js",
            asset(JS, include_str!("../assets/applications.js")),
        )
        .route(
            "/assets/directory.js",
            asset(JS, include_str!("../assets/directory.js")),
        )
        .route(
            "/assets/realm.css",
            asset(CSS, include_str!("../assets/realm.css")),
        )
        .route(
            "/assets/realm.js",
            asset(JS, include_str!("../assets/realm.js")),
        )
        .route(
            "/assets/admin.css",
            asset(CSS, include_str!("../assets/admin.css")),
        )
        .route(
            "/assets/navigation.js",
            asset(JS, include_str!("../assets/navigation.js")),
        )
        .route(
            "/assets/admin.js",
            asset(JS, include_str!("../assets/admin.js")),
        )
        .route(
            "/assets/htmx.min.js",
            asset(JS, include_str!("../assets/vendor/htmx-2.0.8.min.js")),
        )
}
