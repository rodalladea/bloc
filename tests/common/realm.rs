use super::{Fixture, browser::Browser};

pub const REALM: &str = "11111111-1111-4111-8111-111111111111";
pub const OTHER: &str = "33333333-3333-4333-8333-333333333333";
pub const USER: &str = "22222222-2222-4222-8222-222222222222";
pub async fn signed(name: &str) -> (Fixture, Browser) {
    let f = Fixture::new(name).await;
    let mut b = Browser::new(&f).await;
    b.setup(&f).await;
    b.login().await;
    (f, b)
}
pub async fn create_realm(b: &mut Browser, id: &str, name: &str) {
    let csrf = b.token("/admin/realms/new").await;
    let (s, h, r) = b
        .request(
            "POST",
            "/admin/realms",
            &[("csrf", &csrf), ("creation_id", id), ("name", name)],
        )
        .await;
    assert_eq!(s, 303, "{h}");
    assert_eq!(r["location"], format!("/admin/realms/{id}"));
}
