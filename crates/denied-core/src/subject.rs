use std::fmt;

/// The identity whose access is being diagnosed.
#[derive(Debug, Clone)]
pub struct Subject {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    pub name: String,
    /// True when this is the calling process's own identity, in which case
    /// the credentials are the live ones rather than the user database's.
    pub is_current: bool,
    /// Things worth telling the user about this identity.
    pub notes: Vec<String>,
}

#[derive(Debug)]
pub enum SubjectError {
    UnknownUser(String),
}

impl fmt::Display for SubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SubjectError::UnknownUser(spec) => write!(f, "no such user: {spec}"),
        }
    }
}

impl std::error::Error for SubjectError {}

impl Subject {
    /// The calling process's effective identity.
    pub fn current() -> Self {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let groups: Vec<u32> = rustix::process::getgroups()
            .map(|gs| gs.into_iter().map(|g| g.as_raw()).collect())
            .unwrap_or_default();
        let name = user_name(uid);

        // A user added to a group keeps their old group list until they log
        // in again. That is a classic source of "but I'm in the group!".
        let mut notes = Vec::new();
        let stale: Vec<String> = database_groups(&name, gid)
            .into_iter()
            .filter(|g| *g != gid && !groups.contains(g))
            .map(group_name)
            .collect();
        if !stale.is_empty() {
            notes.push(format!(
                "{name} is listed in group(s) {} but this session does not hold them yet; \
                 log out and back in to pick them up",
                stale.join(", ")
            ));
        }

        Self {
            uid,
            gid,
            groups,
            name,
            is_current: true,
            notes,
        }
    }

    /// Look up a user by name or numeric uid.
    pub fn lookup(spec: &str) -> Result<Self, SubjectError> {
        let user = match spec.parse::<u32>() {
            Ok(uid) => uzers::get_user_by_uid(uid),
            Err(_) => uzers::get_user_by_name(spec),
        }
        .ok_or_else(|| SubjectError::UnknownUser(spec.to_string()))?;

        if user.uid() == rustix::process::geteuid().as_raw() {
            return Ok(Self::current());
        }

        let name = user.name().to_string_lossy().into_owned();
        let gid = user.primary_group_id();
        let groups = database_groups(&name, gid)
            .into_iter()
            .filter(|g| *g != gid)
            .collect();
        Ok(Self {
            uid: user.uid(),
            gid,
            groups,
            name,
            is_current: false,
            notes: Vec::new(),
        })
    }

    pub fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }
}

fn database_groups(name: &str, gid: u32) -> Vec<u32> {
    uzers::get_user_groups(name, gid)
        .map(|gs| gs.iter().map(|g| g.gid()).collect())
        .unwrap_or_default()
}

pub(crate) fn user_name(uid: u32) -> String {
    uzers::get_user_by_uid(uid)
        .map(|u| u.name().to_string_lossy().into_owned())
        .unwrap_or_else(|| uid.to_string())
}

pub(crate) fn group_name(gid: u32) -> String {
    uzers::get_group_by_gid(gid)
        .map(|g| g.name().to_string_lossy().into_owned())
        .unwrap_or_else(|| gid.to_string())
}
