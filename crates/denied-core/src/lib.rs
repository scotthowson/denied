//! Diagnostic engine for `denied`.
//!
//! A [`Request`] asks "can this subject access this path this way?". Each
//! [`Check`] models one layer that can say no, and reports a [`Verdict`] with
//! the evidence it read from the system. Nothing in this crate modifies the
//! system.

mod checks;
mod kernel;
mod model;
mod subject;

use std::path::{Path, PathBuf};

pub use checks::Check;
pub use kernel::KernelAnswer;
pub use model::{Access, Finding, Outcome, Report, Verdict};
pub use subject::{Subject, SubjectError};

/// One question for the engine.
#[derive(Debug, Clone)]
pub struct Request {
    /// Absolute path, with symlinks resolved when the caller could resolve them.
    pub path: PathBuf,
    pub access: Access,
    pub subject: Subject,
}

impl Request {
    pub fn new(path: &Path, access: Access, subject: Subject) -> Self {
        let path = std::fs::canonicalize(path)
            .or_else(|_| std::path::absolute(path))
            .unwrap_or_else(|_| path.to_path_buf());
        Self {
            path,
            access,
            subject,
        }
    }
}

/// Run every check and, when possible, ask the kernel for the real answer.
pub fn diagnose(request: &Request) -> Report {
    let findings = checks::all()
        .iter()
        .map(|check| {
            let outcome = check.run(request);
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
