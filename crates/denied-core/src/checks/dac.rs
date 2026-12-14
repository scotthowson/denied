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
        let steps = prefixes(&request.path);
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

/// `/`, `/a`, `/a/b` for `/a/b`.
fn prefixes(path: &Path) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = path.ancestors().map(Path::to_path_buf).collect();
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
    Root,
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
            Class::Root => return format!("root bypasses permission bits, giving {granted}"),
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
    if subject.uid == 0 {
        // CAP_DAC_OVERRIDE: read and write always; execute needs a directory
        // or at least one execute bit somewhere in the mode.
        let exec = facts.is_dir || facts.mode & 0o111 != 0;
        return Decision::new(Class::Root, R | W | if exec { X } else { 0 });
    }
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
    let user = &subject.name;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(uid: u32, gid: u32, groups: &[u32]) -> Subject {
        Subject {
            uid,
            gid,
            groups: groups.to_vec(),
            name: "test".into(),
            is_current: false,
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
    fn prefixes_run_from_root_to_target() {
        let p: Vec<String> = prefixes(Path::new("/a/b"))
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(p, ["/", "/a", "/a/b"]);
    }
}
