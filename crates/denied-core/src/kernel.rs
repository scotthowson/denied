use rustix::fs::{Access as SysAccess, AtFlags, CWD, accessat};
use rustix::io::Errno;

use crate::Request;

/// What the kernel itself says about the access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelAnswer {
    Allowed,
    /// Denied, with the kernel's error text.
    Denied(String),
}

/// Ask the kernel directly. Only possible when the subject is the calling
/// user, because the check runs with this process's own credentials.
pub(crate) fn confirm(request: &Request) -> Option<KernelAnswer> {
    if !request.subject.is_current {
        return None;
    }
    let mut mode = SysAccess::empty();
    if request.access.read {
        mode |= SysAccess::READ_OK;
    }
    if request.access.write {
        mode |= SysAccess::WRITE_OK;
    }
    if request.access.execute {
        mode |= SysAccess::EXEC_OK;
    }
    match accessat(CWD, &request.path, mode, AtFlags::EACCESS) {
        Ok(()) => Some(KernelAnswer::Allowed),
        // A missing path is not a permission answer.
        Err(Errno::NOENT) | Err(Errno::NOTDIR) => None,
        Err(e) => Some(KernelAnswer::Denied(e.to_string())),
    }
}
