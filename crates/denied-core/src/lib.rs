//! Diagnostic engine for `denied`.
//!
//! A [`Request`] asks "can this subject access this path this way?". Each
//! [`Check`] models one layer that can say no, and reports a [`Verdict`] with
//! the evidence it read from the system. Nothing in this crate modifies the
//! system.

mod checks;
mod container;
mod idmap;
mod kernel;
mod model;
mod procfs;
mod subject;

use std::path::{Path, PathBuf};

pub use checks::Check;
pub use container::{
    ContainerContext, ContainerError, ContainerMount, ContainerQuery, resolve as resolve_container,
};
pub use idmap::IdMap;
pub use kernel::KernelAnswer;
pub use model::{Access, Finding, Outcome, Report, Verdict};
pub use subject::{Privilege, Subject, SubjectError};

/// One question for the engine.
#[derive(Debug, Clone)]
pub struct Request {
    /// Absolute path, with symlinks resolved when the caller could resolve them.
    pub path: PathBuf,
    /// Directories above this one are not on the subject's route to the
    /// path. `/` on the host; the mount source for a container, whose
    /// processes enter the tree at the mount rather than from the host root.
    pub boundary: PathBuf,
    pub access: Access,
    pub subject: Subject,
    /// Present when the question was asked about a path inside a container.
    pub container: Option<ContainerContext>,
}

impl Request {
    pub fn new(path: &Path, access: Access, subject: Subject) -> Self {
        let path = std::fs::canonicalize(path)
            .or_else(|_| std::path::absolute(path))
            .unwrap_or_else(|_| path.to_path_buf());
        Self {
            path,
            boundary: PathBuf::from("/"),
            access,
            subject,
            container: None,
        }
    }
}

/// Run every check and, when possible, ask the kernel for the real answer.
pub fn diagnose(request: &Request) -> Report {
    // A container path that is not backed by a host mount has no host path
    // for the filesystem checks to look at.
    let off_host = request
        .container
        .as_ref()
        .is_some_and(|c| c.mount.is_none());
    let findings = checks::all(request)
        .iter()
        .map(|check| {
            let outcome = if off_host && check.id() != "container" {
                Outcome::new(Verdict::Skipped, "the path is not on a host mount")
            } else {
                check.run(request)
            };
            Finding {
                id: check.id(),
                title: check.title(),
                outcome,
            }
        })
        .collect();
    Report {
        findings,
        kernel: kernel::confirm(request),
    }
}
