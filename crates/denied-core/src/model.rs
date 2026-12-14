use std::fmt;

use crate::kernel::KernelAnswer;

pub(crate) const R: u8 = 4;
pub(crate) const W: u8 = 2;
pub(crate) const X: u8 = 1;

/// The kind of access being asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Access {
    /// Parse a string such as `r`, `rw` or `rwx`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut access = Access {
            read: false,
            write: false,
            execute: false,
        };
        for c in text.chars() {
            match c {
                'r' => access.read = true,
                'w' => access.write = true,
                'x' => access.execute = true,
                '-' => {}
                other => return Err(format!("unknown access letter '{other}' (use r, w, x)")),
            }
        }
        if access.bits() == 0 {
            return Err("no access requested (use some of r, w, x)".into());
        }
        Ok(access)
    }

    pub(crate) fn bits(self) -> u8 {
        (if self.read { R } else { 0 })
            | (if self.write { W } else { 0 })
            | (if self.execute { X } else { 0 })
    }

    /// Words for a sentence: "read and write".
    pub fn describe(self) -> String {
        let mut words = Vec::new();
        if self.read {
            words.push("read");
        }
        if self.write {
            words.push("write");
        }
        if self.execute {
            words.push("execute");
        }
        words.join(" and ")
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&perm_string(self.bits()))
    }
}

/// `rwx`-style rendering of three permission bits.
pub(crate) fn perm_string(bits: u8) -> String {
    let mut s = String::with_capacity(3);
    s.push(if bits & R != 0 { 'r' } else { '-' });
    s.push(if bits & W != 0 { 'w' } else { '-' });
    s.push(if bits & X != 0 { 'x' } else { '-' });
    s
}

/// The letters only, for use in a `chmod`/`setfacl` argument: `rx`.
pub(crate) fn perm_letters(bits: u8) -> String {
    perm_string(bits).replace('-', "")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// This layer allows the access.
    Pass,
    /// This layer denies the access.
    Fail,
    /// This layer does not apply here.
    Skipped,
    /// This layer applies but could not be evaluated.
    Unknown,
}

/// What one check concluded, and what it read to conclude it.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub verdict: Verdict,
    pub summary: String,
    pub evidence: Vec<String>,
    pub fix: Option<String>,
}

impl Outcome {
    pub(crate) fn new(verdict: Verdict, summary: impl Into<String>) -> Self {
        Self {
            verdict,
            summary: summary.into(),
            evidence: Vec::new(),
            fix: None,
        }
    }

    pub(crate) fn evidence(mut self, evidence: Vec<String>) -> Self {
        self.evidence = evidence;
        self
    }

    pub(crate) fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: &'static str,
    pub title: &'static str,
    pub outcome: Outcome,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// The kernel's own answer, when the subject is the calling user.
    pub kernel: Option<KernelAnswer>,
}

impl Report {
    /// The first layer that denies the access.
    pub fn root_cause(&self) -> Option<&Finding> {
        self.findings
            .iter()
            .find(|f| f.outcome.verdict == Verdict::Fail)
    }

    /// Layers that apply but were not evaluated.
    pub fn unknown(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.outcome.verdict == Verdict::Unknown)
    }
}

/// Quote a path for pasting into a shell.
pub(crate) fn shell_quote(path: &std::path::Path) -> String {
    let text = path.to_string_lossy();
    let safe = text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c));
    if safe && !text.is_empty() {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}
