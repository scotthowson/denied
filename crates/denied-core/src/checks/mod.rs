//! One module per layer that can deny an access.

mod acl;
mod attrs;
mod container;
mod dac;
mod lsm;
mod mount;

use crate::{Outcome, Request};

/// A single layer of the permission stack.
pub trait Check {
    /// Stable machine-readable name.
    fn id(&self) -> &'static str;
    /// Name shown to the user.
    fn title(&self) -> &'static str;
    /// Read-only evaluation of this layer.
    fn run(&self, request: &Request) -> Outcome;
}

pub(crate) fn all(request: &Request) -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = Vec::new();
    if request.container.is_some() {
        checks.push(Box::new(container::ContainerMapping));
    }
    checks.extend(host_checks());
    checks
}

fn host_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(dac::Dac),
        Box::new(mount::MountOptions),
        Box::new(attrs::Attributes),
        Box::new(lsm::SeLinux),
        Box::new(lsm::AppArmor),
    ]
}
