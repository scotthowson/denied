//! Inode attributes set with `chattr`: an immutable file cannot be written
//! by anyone, root included.

use rustix::fs::{AtFlags, CWD, StatxAttributes, StatxFlags, statx};

use super::Check;
use crate::model::shell_quote;
use crate::{Outcome, Request, Verdict};

pub(crate) struct Attributes;

impl Check for Attributes {
    fn id(&self) -> &'static str {
        "attributes"
    }

    fn title(&self) -> &'static str {
        "File attributes"
    }

    fn run(&self, request: &Request) -> Outcome {
        if !request.access.write {
            return Outcome::new(Verdict::Skipped, "only affects write access");
        }
        let stat = match statx(
            CWD,
            &request.path,
            AtFlags::empty(),
            StatxFlags::BASIC_STATS,
        ) {
            Ok(stat) => stat,
            Err(e) => {
                return Outcome::new(Verdict::Unknown, format!("cannot read attributes: {e}"));
            }
        };
        let attrs = stat.stx_attributes;
        let supported = stat.stx_attributes_mask;
        let quoted = shell_quote(&request.path);

        if attrs.contains(StatxAttributes::IMMUTABLE) {
            return Outcome::new(
                Verdict::Fail,
                "the immutable attribute is set, which blocks all writes, even by root",
            )
            .evidence(vec![format!("{} has attribute i", request.path.display())])
            .fix(format!(
                "Clear it if that is intended:\nsudo chattr -i {quoted}"
            ));
        }
        if attrs.contains(StatxAttributes::APPEND) {
            return Outcome::new(
                Verdict::Fail,
                "the append-only attribute is set: data can be added but existing \
                 content cannot be changed or truncated",
            )
            .evidence(vec![format!("{} has attribute a", request.path.display())])
            .fix(format!(
                "Open the file in append mode, or clear the attribute:\nsudo chattr -a {quoted}"
            ));
        }
        if !supported.contains(StatxAttributes::IMMUTABLE) {
            return Outcome::new(
                Verdict::Unknown,
                "this filesystem does not report the immutable attribute",
            );
        }
        Outcome::new(Verdict::Pass, "not immutable or append-only")
    }
}
