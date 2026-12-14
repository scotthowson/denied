//! Discretionary access control: owner, group, mode bits and POSIX ACLs,
//! evaluated for every directory on the way to the target and then the
//! target itself, the way the kernel walks a path.

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::Check;
use super::acl::Acl;
use crate::model::{R, W, X, perm_letters, perm_string, shell_quote};
use crate::subject::{group_name, user_name};
use crate::{Outcome, Request, Subject, Verdict};

pub(crate) struct Dac;

impl Check for Dac {
    fn id(&self) -> &'static str {
        "dac"
    }

    fn title(&self) -> &'static str {
        "Ownership, mode and ACLs"
    }

    fn run(&self, request: &Request) -> Outcome {
        let subject = &request.subject;
        let steps = prefixes(&request.path, &request.boundary);
        let mut evidence = Vec::new();

        for (i, path) in steps.iter().enumerate() {
            let is_target = i + 1 == steps.len();
            let facts = match Facts::read(path) {
                Ok(facts) => facts,
                Err(e) => return unreadable(path, &e).evidence(evidence),
            };
            let want = if is_target { request.access.bits() } else { X };
            let decision = evaluate(subject, &facts, want);
            evidence.push(format!(
                "{} {}:{} {}  ({})",
                facts.mode_string(),
                user_name(facts.uid),
                group_name(facts.gid),
                path.display(),
                decision.describe()
            ));

            if !decision.allowed(want) {
                let summary = if is_target {
                    format!(
                        "{} needs {} on {}, but {}",
                        subject.name,
                        perm_string(want),
                        path.display(),
                        decision.describe()
                    )
                } else {
                    format!(
                        "{} cannot pass through {}: that needs x, but {}",
                        subject.name,
                        path.display(),
                        decision.describe()
                    )
                };
                let outcome = Outcome::new(Verdict::Fail, summary).evidence(evidence);
                // Permissions under /proc and /sys are set by the kernel.
                return if path.starts_with("/proc") || path.starts_with("/sys") {
                    outcome
                } else {
                    outcome.fix(suggest(subject, &facts, path, want, &decision))
                };
            }
        }

        Outcome::new(
            Verdict::Pass,
            format!(
                "every directory on the path can be passed through and the target grants {}",
                request.access
            ),
        )
        .evidence(evidence)
    }
}

fn unreadable(path: &Path, error: &std::io::Error) -> Outcome {
    match error.kind() {
        ErrorKind::NotFound => {
            Outcome::new(Verdict::Fail, format!("{} does not exist", path.display()))
        }
        ErrorKind::PermissionDenied => Outcome::new(
            Verdict::Unknown,
            format!(
                "denied itself is not allowed to inspect {}; re-run it with sudo",
                path.display()
            ),
        ),
        _ => Outcome::new(
            Verdict::Unknown,
            format!("cannot inspect {}: {error}", path.display()),
        ),
    }
}

/// `/`, `/a`, `/a/b` for `/a/b`, leaving out anything above `boundary`.
fn prefixes(path: &Path, boundary: &Path) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = path
        .ancestors()
        .filter(|p| p.starts_with(boundary))
        .map(Path::to_path_buf)
        .collect();
    all.reverse();
    all
}

/// What the permission decision needs to know about one file.
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub is_dir: bool,
    pub acl: Option<Acl>,
}

impl Facts {
    fn read(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode(),
            is_dir: meta.is_dir(),
            acl: Acl::read(path),
        })
    }

    fn class_bits(&self, shift: u32) -> u8 {
        ((self.mode >> shift) & 7) as u8
    }

    /// `ls -l` style, with a trailing `+` when an ACL is present.
    fn mode_string(&self) -> String {
        format!(
            "{}{}{}{}{}",
            if self.is_dir { 'd' } else { '-' },
            perm_string(self.class_bits(6)),
            perm_string(self.class_bits(3)),
            perm_string(self.class_bits(0)),
            if self.acl.is_some() { "+" } else { "" }
        )
    }
}

/// Which rule decided the access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Class {
    /// CAP_DAC_OVERRIDE.
    Root,
    /// CAP_DAC_READ_SEARCH.
    ReadSearch,
    Owner,
    AclUser,
    Group(u32),
    AclGroup(u32),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decision {
    pub class: Class,
    /// Effective permission bits for the subject.
    pub granted: u8,
    /// Bits an ACL entry offered but the ACL mask removed.
    pub stripped: u8,
}

impl Decision {
    fn new(class: Class, granted: u8) -> Self {
        Self {
            class,
            granted,
            stripped: 0,
        }
    }

    fn masked(class: Class, perm: u8, mask: u8) -> Self {
        Self {
            class,
            granted: perm & mask,
            stripped: perm & !mask,
        }
    }

    pub(crate) fn allowed(&self, want: u8) -> bool {
        self.granted & want == want
    }

    fn describe(&self) -> String {
        let granted = perm_string(self.granted);
        let who = match &self.class {
            Class::Root => {
                return format!("CAP_DAC_OVERRIDE bypasses permission bits, giving {granted}");
            }
            Class::ReadSearch => {
                return format!("CAP_DAC_READ_SEARCH bypasses read checks, giving {granted}");
            }
            Class::Owner => "the owner class".to_string(),
            Class::AclUser => "this user's ACL entry".to_string(),
            Class::Group(gid) => format!("group {}", group_name(*gid)),
            Class::AclGroup(gid) => format!("the ACL entry for group {}", group_name(*gid)),
            Class::Other => "the other class".to_string(),
        };
        if self.stripped != 0 {
            format!(
                "{who} grants only {granted} after the ACL mask removes {}",
                perm_string(self.stripped)
            )
        } else {
            format!("{who} grants {granted}")
        }
    }
}

/// The kernel's owner / ACL / group / other decision for one file.
pub(crate) fn evaluate(subject: &Subject, facts: &Facts, want: u8) -> Decision {
    let privilege = &subject.privilege;
    let privileged = privilege.covers(facts.uid, facts.gid);
    if privileged && privilege.dac_override {
        // Read and write always; execute needs a directory or at least one
        // execute bit somewhere in the mode.
        let exec = facts.is_dir || facts.mode & 0o111 != 0;
        return Decision::new(Class::Root, R | W | if exec { X } else { 0 });
    }
    let decision = classify(subject, facts, want);
    if privileged && privilege.dac_read_search && !decision.allowed(want) {
        let bypass = R | if facts.is_dir { X } else { 0 };
        let combined = Decision::new(Class::ReadSearch, decision.granted | bypass);
        if combined.allowed(want) {
            return combined;
        }
    }
    decision
}

/// The owner / ACL / group / other decision, ignoring capabilities.
fn classify(subject: &Subject, facts: &Facts, want: u8) -> Decision {
    if subject.uid == facts.uid {
        return Decision::new(Class::Owner, facts.class_bits(6));
    }

    let Some(acl) = &facts.acl else {
        return if subject.in_group(facts.gid) {
            Decision::new(Class::Group(facts.gid), facts.class_bits(3))
        } else {
            Decision::new(Class::Other, facts.class_bits(0))
        };
    };

    let mask = acl.mask.unwrap_or(7);
    if let Some((_, perm)) = acl.users.iter().find(|(uid, _)| *uid == subject.uid) {
        return Decision::masked(Class::AclUser, *perm, mask);
    }

    // Every group entry the subject matches is tried; one must grant the
    // whole request on its own. If any matched, "other" is never consulted.
    let owning = [(facts.gid, acl.group_obj)];
    let mut matched = owning
        .iter()
        .map(|(gid, perm)| (Class::Group(*gid), *perm))
        .chain(
            acl.groups
                .iter()
                .map(|(gid, perm)| (Class::AclGroup(*gid), *perm)),
        )
        .filter(|(class, _)| match class {
            Class::Group(gid) | Class::AclGroup(gid) => subject.in_group(*gid),
            _ => false,
        })
        .map(|(class, perm)| Decision::masked(class, perm, mask))
        .peekable();

    if matched.peek().is_some() {
        let all: Vec<Decision> = matched.collect();
        return all
            .iter()
            .find(|d| d.allowed(want))
            .or_else(|| all.iter().max_by_key(|d| d.granted.count_ones()))
            .cloned()
            .expect("at least one group entry matched");
    }

    Decision::new(Class::Other, facts.class_bits(0))
}

/// The least invasive change that would let this step succeed.
fn suggest(subject: &Subject, facts: &Facts, path: &Path, want: u8, decision: &Decision) -> String {
    let quoted = shell_quote(path);
    let user = &subject.acl_name();
    let letters = perm_letters(want);

    if decision.class == Class::Root {
        return format!("No execute bit is set at all. Add one: chmod +x {quoted}");
    }
    if decision.stripped & want != 0 {
        return format!(
            "The ACL mask is removing access the entry would grant. Widen the mask:\n\
             sudo setfacl -m m::{} {quoted}",
            perm_letters(decision.granted | decision.stripped)
        );
    }
    if decision.class == Class::Owner {
        return format!("{user} owns this. Add the missing bits: chmod u+{letters} {quoted}");
    }

    let grant = format!("sudo setfacl -m u:{user}:{letters} {quoted}");
    if subject.in_container {
        return suggest_for_container(subject, facts, want, &grant);
    }
    let group_bits = match &facts.acl {
        Some(acl) => acl.group_obj & acl.mask.unwrap_or(7),
        None => facts.class_bits(3),
    };
    if !subject.in_group(facts.gid) && group_bits & want == want {
        let group = group_name(facts.gid);
        return format!(
            "Group {group} already has the access. Add {user} to it (applies at next login):\n\
             sudo usermod -aG {group} {user}\n\
             Or grant only this user:\n\
             {grant}"
        );
    }
    format!("Grant only this user the access:\n{grant}")
}

/// Fixes for a container are made on the host or in the container's
/// configuration; host user management does not apply to its processes.
fn suggest_for_container(subject: &Subject, facts: &Facts, want: u8, grant: &str) -> String {
    let on_host = format!("Grant the container's user the access on the host:\n{grant}");
    let group_bits = match &facts.acl {
        Some(acl) => acl.group_obj & acl.mask.unwrap_or(7),
        None => facts.class_bits(3),
    };
    // Host IDs only mean the same thing inside when there is no remapping.
    if subject.privilege.scope.is_some() {
        return on_host;
    }
    if !subject.in_group(facts.gid) && group_bits & want == want {
        return format!(
            "Group {} (gid {gid}) already has the access. Give it to the container with \
             --group-add {gid} (compose: group_add: [\"{gid}\"]) and recreate it.\n\
             Or grant only the container's user on the host:\n{grant}",
            group_name(facts.gid),
            gid = facts.gid
        );
    }
    format!(
        "{on_host}\nOr run the container as the owner with --user {}:{} (compose: user:).",
        facts.uid, facts.gid
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subject::Privilege;

    fn subject(uid: u32, gid: u32, groups: &[u32]) -> Subject {
        Subject {
            uid,
            gid,
            groups: groups.to_vec(),
            name: "test".into(),
            privilege: if uid == 0 {
                Privilege::host_root()
            } else {
                Privilege::default()
            },
            is_current: false,
            in_container: false,
            notes: Vec::new(),
        }
    }

    fn file(uid: u32, gid: u32, mode: u32) -> Facts {
        Facts {
            uid,
            gid,
            mode,
            is_dir: false,
            acl: None,
        }
    }

    #[test]
    fn owner_class_wins_even_when_group_would_grant_more() {
        let d = evaluate(&subject(1000, 50, &[]), &file(1000, 50, 0o070), R);
        assert_eq!(d.class, Class::Owner);
        assert!(!d.allowed(R));
    }

    #[test]
    fn supplementary_group_uses_group_bits() {
        let d = evaluate(&subject(1000, 1000, &[50]), &file(0, 50, 0o640), R);
        assert_eq!(d.class, Class::Group(50));
        assert!(d.allowed(R));
        assert!(!d.allowed(W));
    }

    #[test]
    fn stranger_uses_other_bits() {
        let d = evaluate(&subject(1000, 1000, &[]), &file(0, 50, 0o640), R);
        assert_eq!(d.class, Class::Other);
        assert!(!d.allowed(R));
    }

    #[test]
    fn root_needs_an_execute_bit_to_execute_a_file() {
        let root = subject(0, 0, &[]);
        assert!(evaluate(&root, &file(1000, 1000, 0o000), R | W).allowed(R | W));
        assert!(!evaluate(&root, &file(1000, 1000, 0o644), X).allowed(X));
        assert!(evaluate(&root, &file(1000, 1000, 0o744), X).allowed(X));
    }

    #[test]
    fn acl_mask_strips_a_named_user_entry() {
        let mut f = file(0, 50, 0o650);
        f.acl = Some(Acl {
            users: vec![(1000, 7)],
            group_obj: 5,
            groups: vec![],
            mask: Some(5),
        });
        let d = evaluate(&subject(1000, 1000, &[]), &f, W);
        assert_eq!(d.class, Class::AclUser);
        assert_eq!(d.granted, 5);
        assert_eq!(d.stripped, W);
        assert!(!d.allowed(W));
    }

    #[test]
    fn acl_group_match_blocks_fallthrough_to_other() {
        let mut f = file(0, 50, 0o607);
        f.acl = Some(Acl {
            users: vec![],
            group_obj: 0,
            groups: vec![(60, 0)],
            mask: Some(7),
        });
        let d = evaluate(&subject(1000, 1000, &[60]), &f, R);
        assert_eq!(d.class, Class::AclGroup(60));
        assert!(!d.allowed(R));
    }

    #[test]
    fn any_one_matching_acl_group_can_grant() {
        let mut f = file(0, 50, 0o670);
        f.acl = Some(Acl {
            users: vec![],
            group_obj: 0,
            groups: vec![(60, 4), (61, 6)],
            mask: Some(7),
        });
        let d = evaluate(&subject(1000, 1000, &[60, 61]), &f, R | W);
        assert_eq!(d.class, Class::AclGroup(61));
        assert!(d.allowed(R | W));
    }

    #[test]
    fn root_without_capabilities_is_an_ordinary_user() {
        let mut root = subject(0, 0, &[]);
        root.privilege = Privilege::default();
        let d = evaluate(&root, &file(1000, 1000, 0o600), R);
        assert_eq!(d.class, Class::Other);
        assert!(!d.allowed(R));
    }

    #[test]
    fn namespaced_root_only_bypasses_mapped_owners() {
        use crate::idmap::IdMap;
        let map = IdMap::parse("0 100000 65536").unwrap();
        let mut root = subject(100000, 100000, &[]);
        root.privilege = Privilege {
            dac_override: true,
            dac_read_search: false,
            scope: Some((map.clone(), map)),
        };
        assert!(evaluate(&root, &file(100500, 100500, 0o600), R).allowed(R));
        assert!(!evaluate(&root, &file(1000, 1000, 0o600), R).allowed(R));
    }

    #[test]
    fn read_search_grants_read_and_traversal_but_not_write() {
        let mut backup = subject(1000, 1000, &[]);
        backup.privilege.dac_read_search = true;
        let d = evaluate(&backup, &file(0, 0, 0o600), R);
        assert_eq!(d.class, Class::ReadSearch);
        assert!(d.allowed(R));
        assert!(!evaluate(&backup, &file(0, 0, 0o600), W).allowed(W));
    }

    #[test]
    fn boundary_trims_the_walk() {
        let p = prefixes(Path::new("/mnt/media/a"), Path::new("/mnt/media"));
        assert_eq!(p, [Path::new("/mnt/media"), Path::new("/mnt/media/a")]);
    }

    #[test]
    fn prefixes_run_from_root_to_target() {
        let p: Vec<String> = prefixes(Path::new("/a/b"), Path::new("/"))
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(p, ["/", "/a", "/a/b"]);
    }
}
