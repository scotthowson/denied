use std::fmt;

use crate::idmap::IdMap;
use crate::procfs::ProcStatus;

/// The identity whose access is being diagnosed. All IDs are host IDs.
#[derive(Debug, Clone)]
pub struct Subject {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    /// How to refer to this identity in a sentence.
    pub name: String,
    pub privilege: Privilege,
    /// True when this is the calling process's own identity, in which case
    /// the credentials are the live ones rather than the user database's.
    pub is_current: bool,
    /// Set when the identity belongs to a process inside a container.
    pub in_container: bool,
    /// Things worth telling the user about this identity.
    pub notes: Vec<String>,
}

/// Capabilities that let a process ignore permission bits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Privilege {
    /// CAP_DAC_OVERRIDE: bypass read, write and directory search checks.
    pub dac_override: bool,
    /// CAP_DAC_READ_SEARCH: bypass read and directory search checks.
    pub dac_read_search: bool,
    /// In a user namespace, capabilities only apply to files whose owner and
    /// group are both mapped into it. `None` means the host namespace.
    pub scope: Option<(IdMap, IdMap)>,
}

impl Privilege {
    /// Root on the host with a full capability set.
    pub fn host_root() -> Self {
        Self {
            dac_override: true,
            dac_read_search: true,
            scope: None,
        }
    }

    /// Whether these capabilities apply to a file with this owner and group.
    pub(crate) fn covers(&self, uid: u32, gid: u32) -> bool {
        match &self.scope {
            None => true,
            Some((uids, gids)) => uids.to_inside(uid).is_some() && gids.to_inside(gid).is_some(),
        }
    }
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
        let privilege = match ProcStatus::read(std::process::id()) {
            Some(status) => Privilege {
                dac_override: status.dac_override(),
                dac_read_search: status.dac_read_search(),
                scope: None,
            },
            None if uid == 0 => Privilege::host_root(),
            None => Privilege::default(),
        };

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
            privilege,
            is_current: true,
            in_container: false,
            notes,
        }
    }

    /// Look up a host user by name or numeric uid.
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
            privilege: if user.uid() == 0 {
                Privilege::host_root()
            } else {
                Privilege::default()
            },
            is_current: false,
            in_container: false,
            notes: Vec::new(),
        })
    }

    pub fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }

    /// How to name this identity in a `setfacl` argument. A container's user
    /// names mean nothing on the host, so those are always numeric.
    pub(crate) fn acl_name(&self) -> String {
        if self.in_container {
            self.uid.to_string()
        } else {
            self.name.clone()
        }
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
