//! Mount-level restrictions: read-only and noexec mounts, and FUSE mounts
//! that only their owner may enter.

use std::path::{Path, PathBuf};

use super::Check;
use crate::{Outcome, Request, Verdict};

pub(crate) struct MountOptions;

impl Check for MountOptions {
    fn id(&self) -> &'static str {
        "mount"
    }

    fn title(&self) -> &'static str {
        "Mount options"
    }

    fn run(&self, request: &Request) -> Outcome {
        let text = match std::fs::read_to_string("/proc/self/mountinfo") {
            Ok(text) => text,
            Err(e) => {
                return Outcome::new(
                    Verdict::Unknown,
                    format!("cannot read /proc/self/mountinfo: {e}"),
                );
            }
        };
        let mounts = parse_mountinfo(&text);
        let Some(mount) = find(&mounts, &request.path) else {
            return Outcome::new(Verdict::Unknown, "no mount found for this path");
        };

        let evidence = vec![format!(
            "{} is on {} ({}) with options {}",
            request.path.display(),
            mount.point.display(),
            mount.fstype,
            mount.all_options().collect::<Vec<_>>().join(",")
        )];
        let point = mount.point.display();
        let is_dir = std::fs::metadata(&request.path).is_ok_and(|m| m.is_dir());

        if mount.fstype.starts_with("fuse") && !mount.has("allow_other") {
            let owner = mount
                .all_options()
                .find_map(|o| o.strip_prefix("user_id="))
                .and_then(|v| v.parse::<u32>().ok());
            if owner.is_some_and(|uid| uid != request.subject.uid) {
                return Outcome::new(
                    Verdict::Fail,
                    format!(
                        "{point} is a FUSE mount without allow_other, so only the user who \
                         mounted it can enter, not even root"
                    ),
                )
                .evidence(evidence)
                .fix(
                    "Remount with the allow_other option (it must be enabled with \
                     user_allow_other in /etc/fuse.conf for non-root mounts).",
                );
            }
        }
        if request.access.write && mount.has("ro") {
            return Outcome::new(Verdict::Fail, format!("{point} is mounted read-only"))
                .evidence(evidence)
                .fix(format!(
                    "Remount it read-write if that is intended:\nsudo mount -o remount,rw {point}"
                ));
        }
        if request.access.execute && !is_dir && mount.has("noexec") {
            return Outcome::new(
                Verdict::Fail,
                format!("{point} is mounted noexec, so nothing on it can be executed"),
            )
            .evidence(evidence)
            .fix(format!(
                "Move the program to a filesystem that allows execution, or remount:\n\
                 sudo mount -o remount,exec {point}"
            ));
        }

        Outcome::new(
            Verdict::Pass,
            format!("{point} does not restrict this access"),
        )
        .evidence(evidence)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mount {
    pub point: PathBuf,
    pub fstype: String,
    /// Per-mount options (field 6).
    pub options: Vec<String>,
    /// Per-superblock options (last field).
    pub super_options: Vec<String>,
}

impl Mount {
    fn all_options(&self) -> impl Iterator<Item = &str> {
        self.options
            .iter()
            .chain(&self.super_options)
            .map(String::as_str)
    }

    fn has(&self, option: &str) -> bool {
        self.all_options().any(|o| o == option)
    }
}

/// Parse `/proc/<pid>/mountinfo`. Malformed lines are skipped.
pub(crate) fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<Mount> {
    // "36 35 98:0 /root /mnt rw,noatime shared:1 - ext3 /dev/sda1 rw,errors=continue"
    let (left, right) = line.split_once(" - ")?;
    let left: Vec<&str> = left.split(' ').collect();
    let right: Vec<&str> = right.split(' ').collect();
    let split = |s: &str| s.split(',').map(str::to_string).collect();
    Some(Mount {
        point: PathBuf::from(unescape(left.get(4)?)),
        options: split(left.get(5)?),
        fstype: right.first()?.to_string(),
        super_options: right.get(2).map(|s| split(s)).unwrap_or_default(),
    })
}

/// mountinfo writes space, tab, newline and backslash as `\NNN` octal.
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes.get(i + 1..i + 4).filter(|_| bytes[i] == b'\\');
        match octal.and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mount a path lives on: the deepest mount point containing it, and the
/// most recent one when several are stacked on the same point.
pub(crate) fn find<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| path.starts_with(&m.point))
        .max_by_key(|m| m.point.components().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
40 22 8:3 / /mnt/media ro,noexec,relatime shared:5 - ext4 /dev/sda3 rw
41 22 0:50 / /mnt/my\\040drive rw,nosuid - fuse.rclone remote rw,user_id=1000,group_id=1000
42 22 8:4 / /mnt/media rw,relatime shared:6 - xfs /dev/sda4 rw
";

    #[test]
    fn parses_fields_and_unescapes_spaces() {
        let mounts = parse_mountinfo(SAMPLE);
        assert_eq!(mounts.len(), 4);
        assert_eq!(mounts[2].point, Path::new("/mnt/my drive"));
        assert_eq!(mounts[2].fstype, "fuse.rclone");
        assert!(mounts[2].has("user_id=1000"));
        assert!(mounts[1].has("ro") && mounts[1].has("noexec"));
    }

    #[test]
    fn deepest_mount_wins_and_later_mount_shadows_earlier() {
        let mounts = parse_mountinfo(SAMPLE);
        assert_eq!(
            find(&mounts, Path::new("/etc/passwd")).unwrap().fstype,
            "ext4"
        );
        assert_eq!(
            find(&mounts, Path::new("/mnt/media/a")).unwrap().fstype,
            "xfs"
        );
        // "/mnt/mediafiles" is not inside "/mnt/media".
        assert_eq!(
            find(&mounts, Path::new("/mnt/mediafiles")).unwrap().point,
            Path::new("/")
        );
    }

    #[test]
    fn skips_malformed_lines() {
        assert!(parse_mountinfo("nonsense\n\n").is_empty());
    }
}
