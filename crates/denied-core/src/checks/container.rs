//! How a path inside a container maps onto the host.

use super::Check;
use crate::{Outcome, Request, Verdict};

pub(crate) struct ContainerMapping;

impl Check for ContainerMapping {
    fn id(&self) -> &'static str {
        "container"
    }

    fn title(&self) -> &'static str {
        "Container mount"
    }

    fn run(&self, request: &Request) -> Outcome {
        let Some(container) = &request.container else {
            return Outcome::new(Verdict::Skipped, "not a container request");
        };
        let inside = container.path.display();

        let Some(mount) = &container.mount else {
            if request.access.write && container.readonly_rootfs {
                return Outcome::new(
                    Verdict::Fail,
                    format!("{inside} is on the container's own filesystem, which is read-only"),
                )
                .fix(
                    "Mount a volume or a tmpfs at that path, or drop the read-only root \
                     filesystem setting, then recreate the container.",
                );
            }
            return Outcome::new(
                Verdict::Unknown,
                format!(
                    "{inside} is on the container's own filesystem, not a host mount; \
                     image filesystems are not inspected yet"
                ),
            );
        };

        let evidence = vec![
            format!(
                "{} is a {} mount of host {} ({}{})",
                mount.destination.display(),
                mount.kind,
                mount.source.display(),
                if mount.rw { "read-write" } else { "read-only" },
                if mount.mode.is_empty() {
                    String::new()
                } else {
                    format!(", mode {}", mount.mode)
                }
            ),
            format!("{inside} is host path {}", request.path.display()),
        ];

        if request.access.write && !mount.rw {
            return Outcome::new(
                Verdict::Fail,
                format!(
                    "{} is mounted read-only into the container",
                    mount.destination.display()
                ),
            )
            .evidence(evidence)
            .fix(
                "Remove the read-only flag (:ro or read_only: true) from this mount in the \
                 container's configuration, then recreate the container.",
            );
        }
        Outcome::new(
            Verdict::Pass,
            format!("maps to host path {}", request.path.display()),
        )
        .evidence(evidence)
    }
}
