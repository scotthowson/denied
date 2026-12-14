//! The parts of `/proc/<pid>/status` that describe a process's identity.
//! Read from the host, every ID in it is already a host ID.

use crate::idmap::IdMap;

const CAP_DAC_OVERRIDE: u64 = 1 << 1;
const CAP_DAC_READ_SEARCH: u64 = 1 << 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcStatus {
    pub pid: u32,
    pub name: String,
    pub ppid: u32,
    /// Filesystem uid and gid: the ones permission checks use.
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub cap_eff: u64,
}

impl ProcStatus {
    pub(crate) fn parse(pid: u32, text: &str) -> Option<Self> {
        let field = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
                .map(str::trim)
        };
        // "Uid: real effective saved filesystem"
        let fs_id = |key: &str| field(key)?.split_whitespace().nth(3)?.parse::<u32>().ok();
        Some(Self {
            pid,
            name: field("Name")?.to_string(),
            ppid: field("PPid")?.parse().ok()?,
            uid: fs_id("Uid")?,
            gid: fs_id("Gid")?,
            groups: field("Groups")
                .unwrap_or("")
                .split_whitespace()
                .filter_map(|g| g.parse().ok())
                .collect(),
            cap_eff: u64::from_str_radix(field("CapEff")?, 16).ok()?,
        })
    }

    pub(crate) fn read(pid: u32) -> Option<Self> {
        Self::parse(
            pid,
            &std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?,
        )
    }

    pub(crate) fn dac_override(&self) -> bool {
        self.cap_eff & CAP_DAC_OVERRIDE != 0
    }

    pub(crate) fn dac_read_search(&self) -> bool {
        self.cap_eff & CAP_DAC_READ_SEARCH != 0
    }
}

/// `root` and every process descended from it.
pub(crate) fn process_tree(root: u32) -> Vec<ProcStatus> {
    let all: Vec<ProcStatus> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(ProcStatus::read)
        .collect();
    descendants(root, &all)
}

fn descendants(root: u32, all: &[ProcStatus]) -> Vec<ProcStatus> {
    let mut tree: Vec<ProcStatus> = all.iter().filter(|p| p.pid == root).cloned().collect();
    let mut next = 0;
    while let Some(parent) = tree.get(next).map(|p| p.pid) {
        tree.extend(all.iter().filter(|p| p.ppid == parent).cloned());
        next += 1;
    }
    tree
}

/// The uid and gid maps of the user namespace a process lives in.
pub(crate) fn id_maps(pid: u32) -> Option<(IdMap, IdMap)> {
    let read =
        |file: &str| IdMap::parse(&std::fs::read_to_string(format!("/proc/{pid}/{file}")).ok()?);
    Some((read("uid_map")?, read("gid_map")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "\
Name:\tjellyfin
Umask:\t0022
State:\tS (sleeping)
Pid:\t4242
PPid:\t4200
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Groups:\t44 105 1000
CapEff:\t0000000000000000
";

    fn proc(pid: u32, ppid: u32) -> ProcStatus {
        ProcStatus {
            pid,
            ppid,
            ..ProcStatus::parse(0, STATUS).unwrap()
        }
    }

    #[test]
    fn parses_identity_fields() {
        let status = ProcStatus::parse(4242, STATUS).unwrap();
        assert_eq!(status.name, "jellyfin");
        assert_eq!(status.ppid, 4200);
        assert_eq!((status.uid, status.gid), (1000, 1000));
        assert_eq!(status.groups, vec![44, 105, 1000]);
        assert!(!status.dac_override());
    }

    #[test]
    fn reads_capability_bits() {
        let root = STATUS.replace("0000000000000000", "00000000a80425fb");
        let status = ProcStatus::parse(1, &root).unwrap();
        assert!(status.dac_override());
        assert!(!status.dac_read_search());
    }

    #[test]
    fn collects_descendants_but_not_siblings() {
        let all = [
            proc(1, 0),
            proc(10, 1),
            proc(11, 10),
            proc(12, 11),
            proc(20, 1),
        ];
        let pids: Vec<u32> = descendants(10, &all).iter().map(|p| p.pid).collect();
        assert_eq!(pids, [10, 11, 12]);
    }
}
