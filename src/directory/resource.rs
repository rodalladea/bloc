use super::uuid;

pub(super) struct Resource<'a> {
    pub(super) path: &'a str,
    pub(super) realm_id: Option<&'a str>,
    pub(super) user_id: Option<&'a str>,
    pub(super) user: bool,
    pub(super) status: bool,
    pub(super) create: bool,
    pub(super) list: bool,
}

impl<'a> Resource<'a> {
    pub(super) fn parse(path: &'a str) -> Option<Self> {
        let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
        let user = parts.get(3) == Some(&"users");
        let status_route = parts.last() == Some(&"status");
        let realm_id = parts
            .get(2)
            .copied()
            .filter(|v| !(*v == "new" && parts.len() == 3));
        let user_id = parts
            .get(4)
            .copied()
            .filter(|v| !(*v == "new" && parts.len() == 5));
        if realm_id.is_some_and(|v| !uuid(v))
            || user_id.is_some_and(|v| !uuid(v))
            || parts.len() > if user { 6 } else { 4 }
            || parts.len() == 4 && !user && !status_route
            || parts.len() == 6 && !status_route
        {
            return None;
        }

        Some(Self {
            path,
            realm_id,
            user_id,
            user,
            status: status_route,
            create: parts.last() == Some(&"new"),
            list: parts.len() == if user { 4 } else { 2 },
        })
    }
}
