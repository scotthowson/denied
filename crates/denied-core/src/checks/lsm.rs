//! Mandatory access control. These checks currently detect whether SELinux
//! or AppArmor is in play and gather the labels; they do not yet evaluate
//! policy, and say so rather than guessing.

use std::path::Path;

use super::Check;
use crate::{Outcome, Request, Verdict};

pub(crate) struct SeLinux;

impl Check for SeLinux {
    fn id(&self) -> &'static str {
        "selinux"
    }

    fn title(&self) -> &'static str {
        "SELinux"
    }

    fn run(&self, request: &Request) -> Outcome {
        let Ok(enforce) = std::fs::read_to_string("/sys/fs/selinux/enforce") else {
            return Outcome::new(Verdict::Skipped, "not enabled on this system");
        };
        if enforce.trim() == "0" {
            return Outcome::new(
                Verdict::Pass,
                "permissive mode: violations are logged but not blocked",
            );
        }

        if let Some(container) = &request.container
            && (container.privileged || container.label_disabled)
        {
            return Outcome::new(
                Verdict::Pass,
                "label separation is switched off for this container",
            );
        }

        let mut evidence = vec!["SELinux is enforcing".to_string()];
        let mut buf = [0u8; 512];
        if let Ok(len) = rustix::fs::getxattr(&request.path, "security.selinux", &mut buf[..]) {
            let label = String::from_utf8_lossy(&buf[..len]);
            evidence.push(format!(
                "{} is labelled {}",
                request.path.display(),
                label.trim_end_matches('\0')
            ));
        }
        let unlabelled_mount = request
            .container
            .as_ref()
            .and_then(|c| c.mount.as_ref())
            .is_some_and(|m| !m.mode.split(',').any(|o| o == "z" || o == "Z"));
        let summary = if unlabelled_mount {
            "enforcing, and this mount has no :z or :Z option, a frequent cause of container \
             denials; policy is not evaluated yet, so confirm with: \
             sudo ausearch -m avc -ts recent"
        } else {
            "enforcing, and policy evaluation is not implemented yet; \
             look for a denial with: sudo ausearch -m avc -ts recent"
        };
        Outcome::new(Verdict::Unknown, summary).evidence(evidence)
    }
}

pub(crate) struct AppArmor;

impl Check for AppArmor {
    fn id(&self) -> &'static str {
        "apparmor"
    }

    fn title(&self) -> &'static str {
        "AppArmor"
    }

    fn run(&self, _request: &Request) -> Outcome {
        if !Path::new("/sys/kernel/security/apparmor").exists() {
            return Outcome::new(Verdict::Skipped, "not enabled on this system");
        }
        Outcome::new(
            Verdict::Unknown,
            "active; profiles confine individual programs and are not evaluated yet; \
             look for a denial with: sudo journalctl -k -g 'apparmor=\"DENIED\"'",
        )
    }
}
