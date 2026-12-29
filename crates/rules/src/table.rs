use crate::kind::RuleKind;

/// Per-rule columns of one rule list. Payload text lives in a single arena.
#[derive(Default)]
pub(crate) struct RuleTable {
    kinds: Box<[RuleKind]>,
    targets: Targets,
    offsets: Offsets,
    arena: Box<str>,
}

enum Targets {
    Narrow(Box<[u8]>),
    Wide(Box<[u32]>),
}

impl Default for Targets {
    fn default() -> Self {
        Self::Narrow(Box::default())
    }
}

impl From<Vec<u32>> for Targets {
    fn from(ids: Vec<u32>) -> Self {
        if ids.iter().all(|&id| u8::try_from(id).is_ok()) {
            Self::Narrow(ids.into_iter().map(|id| id as u8).collect())
        } else {
            Self::Wide(ids.into_boxed_slice())
        }
    }
}

enum Offsets {
    Compact(Box<[u32]>),
    Wide(Box<[usize]>),
}

impl Default for Offsets {
    fn default() -> Self {
        Self::Compact(Box::default())
    }
}

impl Offsets {
    fn pack(offsets: Vec<usize>) -> Self {
        if size_of::<usize>() > size_of::<u32>()
            && offsets.last().is_some_and(|&n| u32::try_from(n).is_ok())
        {
            Self::Compact(offsets.into_iter().map(|n| n as u32).collect())
        } else {
            Self::Wide(offsets.into_boxed_slice())
        }
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Self::Compact(offsets) => size_of_val(&**offsets),
            Self::Wide(offsets) => size_of_val(&**offsets),
        }
    }
}

impl RuleTable {
    pub(crate) fn len(&self) -> usize {
        self.kinds.len()
    }

    pub(crate) fn kind(&self, idx: u32) -> Option<RuleKind> {
        self.kinds.get(idx as usize).copied()
    }

    pub(crate) fn target(&self, idx: u32) -> Option<u32> {
        match &self.targets {
            Targets::Narrow(ids) => ids.get(idx as usize).copied().map(u32::from),
            Targets::Wide(ids) => ids.get(idx as usize).copied(),
        }
    }

    pub(crate) fn payload(&self, idx: u32) -> Option<&str> {
        let at = idx as usize;
        let (start, end) = match &self.offsets {
            Offsets::Compact(offsets) => {
                let &[start, end] = offsets.get(at..)?.first_chunk()?;
                (start as usize, end as usize)
            }
            Offsets::Wide(offsets) => {
                let &[start, end] = offsets.get(at..)?.first_chunk()?;
                (start, end)
            }
        };
        self.arena.get(start..end)
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.kinds.len()
            + match &self.targets {
                Targets::Narrow(ids) => ids.len(),
                Targets::Wide(ids) => size_of_val(&**ids),
            }
            + self.offsets.heap_bytes()
            + self.arena.len()
    }
}

#[derive(Default)]
pub(crate) struct TableBuilder {
    kinds: Vec<RuleKind>,
    targets: Vec<u32>,
    offsets: Vec<usize>,
    arena: String,
}

impl TableBuilder {
    pub(crate) fn len(&self) -> usize {
        self.kinds.len()
    }

    pub(crate) fn payload(&self, idx: u32) -> Option<&str> {
        let at = idx as usize;
        let start = *self.offsets.get(at)?;
        let end = *self.offsets.get(at + 1)?;
        self.arena.get(start..end)
    }

    pub(crate) fn push(&mut self, kind: RuleKind, target: u32, payload: &str) {
        if self.offsets.is_empty() {
            self.offsets.push(0);
        }
        self.kinds.push(kind);
        self.targets.push(target);
        self.arena.push_str(payload);
        self.offsets.push(self.arena.len());
    }

    pub(crate) fn finish(mut self) -> RuleTable {
        if self.offsets.is_empty() {
            self.offsets.push(0);
        }
        RuleTable {
            kinds: self.kinds.into_boxed_slice(),
            targets: self.targets.into(),
            offsets: Offsets::pack(self.offsets),
            arena: self.arena.into_boxed_str(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_offsets_span_any_string_length() {
        let builder = TableBuilder::default();
        let _: &Vec<usize> = &builder.offsets;
    }

    #[test]
    fn packing_preserves_target_ids_and_utf8_payload_boundaries() {
        for last in [255, 256, u32::MAX] {
            let mut builder = TableBuilder::default();
            builder.push(RuleKind::Domain, 0, "a");
            builder.push(RuleKind::Domain, last, "测试");
            let table = builder.finish();
            assert_eq!(table.target(0), Some(0));
            assert_eq!(table.target(1), Some(last));
            assert_eq!(table.target(2), None);
            assert_eq!(table.payload(0), Some("a"));
            assert_eq!(table.payload(1), Some("测试"));
            assert_eq!(table.payload(2), None);
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn large_payload_arenas_keep_the_full_offset() {
        let end = u32::MAX as usize + 1;
        let offsets = Offsets::pack(vec![0, end]);
        assert!(matches!(offsets, Offsets::Wide(values) if *values == [0, end]));
    }
}
