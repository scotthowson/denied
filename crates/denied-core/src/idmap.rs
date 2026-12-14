//! User-namespace ID mappings, as found in `/proc/<pid>/uid_map`.

/// One namespace's mapping between inside IDs and host IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdMap {
    /// (first inside ID, first host ID, count)
    ranges: Vec<(u32, u32, u32)>,
}

impl IdMap {
    /// The mapping of a process that is not in a user namespace.
    pub fn identity() -> Self {
        Self {
            ranges: vec![(0, 0, u32::MAX)],
        }
    }

    /// Parse the `inside outside count` lines of a `uid_map` or `gid_map`.
    pub fn parse(text: &str) -> Option<Self> {
        let mut ranges = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut fields = line.split_whitespace().map(str::parse::<u32>);
            let (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(count))) =
                (fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            ranges.push((inside, outside, count));
        }
        (!ranges.is_empty()).then_some(Self { ranges })
    }

    pub fn is_identity(&self) -> bool {
        self.ranges
            .iter()
            .any(|&(inside, outside, count)| inside == 0 && outside == 0 && count >= u32::MAX - 1)
    }

    /// The host ID for an ID inside the namespace.
    pub fn to_host(&self, inside_id: u32) -> Option<u32> {
        self.ranges.iter().find_map(|&(inside, outside, count)| {
            let offset = inside_id.checked_sub(inside)?;
            (offset < count).then(|| outside.checked_add(offset))?
        })
    }

    /// The ID inside the namespace for a host ID, if it is mapped at all.
    pub fn to_inside(&self, host_id: u32) -> Option<u32> {
        self.ranges.iter().find_map(|&(inside, outside, count)| {
            let offset = host_id.checked_sub(outside)?;
            (offset < count).then(|| inside.checked_add(offset))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_map_is_recognised() {
        let map = IdMap::parse("         0          0 4294967295\n").unwrap();
        assert!(map.is_identity());
        assert_eq!(map.to_host(1000), Some(1000));
    }

    #[test]
    fn remapped_ranges_translate_both_ways() {
        let map = IdMap::parse("0 1000 1\n1 100000 65536\n").unwrap();
        assert!(!map.is_identity());
        assert_eq!(map.to_host(0), Some(1000));
        assert_eq!(map.to_host(33), Some(100032));
        assert_eq!(map.to_host(70000), None);
        assert_eq!(map.to_inside(100032), Some(33));
        assert_eq!(map.to_inside(1000), Some(0));
        assert_eq!(map.to_inside(5), None);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(IdMap::parse(""), None);
        assert_eq!(IdMap::parse("0 x 1"), None);
    }
}
