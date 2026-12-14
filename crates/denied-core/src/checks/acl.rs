//! POSIX ACLs, read from the `system.posix_acl_access` extended attribute.

use std::path::Path;

const XATTR: &str = "system.posix_acl_access";
const VERSION: u32 = 2;

const TAG_USER_OBJ: u16 = 0x01;
const TAG_USER: u16 = 0x02;
const TAG_GROUP_OBJ: u16 = 0x04;
const TAG_GROUP: u16 = 0x08;
const TAG_MASK: u16 = 0x10;
const TAG_OTHER: u16 = 0x20;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Acl {
    pub users: Vec<(u32, u8)>,
    pub group_obj: u8,
    pub groups: Vec<(u32, u8)>,
    pub mask: Option<u8>,
}

impl Acl {
    /// Parse the kernel's on-disk xattr format: a little-endian u32 version
    /// followed by 8-byte entries of (u16 tag, u16 perm, u32 id).
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let (header, body) = bytes.split_first_chunk::<4>()?;
        if u32::from_le_bytes(*header) != VERSION || body.len() % 8 != 0 {
            return None;
        }
        let mut acl = Acl::default();
        for entry in body.chunks_exact(8) {
            let tag = u16::from_le_bytes([entry[0], entry[1]]);
            let perm = (u16::from_le_bytes([entry[2], entry[3]]) & 7) as u8;
            let id = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
            match tag {
                TAG_USER => acl.users.push((id, perm)),
                TAG_GROUP_OBJ => acl.group_obj = perm,
                TAG_GROUP => acl.groups.push((id, perm)),
                TAG_MASK => acl.mask = Some(perm),
                TAG_USER_OBJ | TAG_OTHER => {} // mirrored in the mode bits
                _ => return None,
            }
        }
        Some(acl)
    }

    /// The ACL on `path`, or `None` when it has none or it cannot be read.
    pub(crate) fn read(path: &Path) -> Option<Self> {
        let mut buf = [0u8; 4096];
        let len = rustix::fs::getxattr(path, XATTR, &mut buf[..]).ok()?;
        Self::parse(buf.get(..len)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn encode(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut out = VERSION.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(perm.to_le_bytes());
            out.extend(id.to_le_bytes());
        }
        out
    }

    #[test]
    fn parses_named_entries_and_mask() {
        let bytes = encode(&[
            (TAG_USER_OBJ, 7, u32::MAX),
            (TAG_USER, 7, 1001),
            (TAG_GROUP_OBJ, 5, u32::MAX),
            (TAG_GROUP, 6, 2002),
            (TAG_MASK, 5, u32::MAX),
            (TAG_OTHER, 0, u32::MAX),
        ]);
        let acl = Acl::parse(&bytes).unwrap();
        assert_eq!(acl.users, vec![(1001, 7)]);
        assert_eq!(acl.groups, vec![(2002, 6)]);
        assert_eq!(acl.group_obj, 5);
        assert_eq!(acl.mask, Some(5));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(Acl::parse(&[]), None);
        assert_eq!(Acl::parse(&[9, 0, 0, 0]), None);
        assert_eq!(Acl::parse(&[2, 0, 0, 0, 1, 2, 3]), None);
    }
}
