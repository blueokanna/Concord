//! Bucketed multimap from a domain fingerprint or IPv4 network to ascending rule indices.

pub(crate) fn mix(mut x: u64) -> u64 {
    x ^= x >> 32;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const FNV_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Hashes bytes right to left, so the hash of every label-aligned suffix of a
/// host falls out of one backward scan.
#[derive(Clone, Copy)]
pub(crate) struct SuffixHash(u64);

impl SuffixHash {
    pub(crate) const fn new() -> Self {
        SuffixHash(FNV_BASIS)
    }

    pub(crate) fn push(&mut self, byte: u8) {
        self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(FNV_PRIME);
    }

    pub(crate) fn finish(self) -> u32 {
        mix(self.0) as u32
    }
}

pub(crate) fn hash_key(text: &str) -> u32 {
    let mut hash = SuffixHash::new();
    for byte in text.bytes().rev() {
        hash.push(byte);
    }
    hash.finish()
}

#[derive(Default)]
pub(crate) struct HashIdx {
    starts: Box<[u32]>,
    entries: Box<[(u32, u32)]>,
}

impl HashIdx {
    fn bucket(key: u32, count: usize) -> usize {
        (((mix(u64::from(key)) >> 32) * count as u64) >> 32) as usize
    }

    pub(crate) fn build(entries: Vec<(u32, u32)>) -> Self {
        let count = entries.len();
        debug_assert!(u32::try_from(count).is_ok());
        if count == 0 {
            return Self::default();
        }
        let mut starts = vec![0u32; count];
        for &(key, _) in &entries {
            if let Some(size) = starts.get_mut(Self::bucket(key, count)) {
                *size += 1;
            }
        }
        let mut end = 0;
        for size in &mut starts {
            end += *size;
            *size = end;
        }
        let mut packed = vec![(0, 0); count];
        for entry in entries.into_iter().rev() {
            if let Some(at) = starts.get_mut(Self::bucket(entry.0, count)) {
                *at -= 1;
                if let Some(pair) = packed.get_mut(*at as usize) {
                    *pair = entry;
                }
            }
        }
        // Equal keys must stay in rule order, including when the caller supplied unordered entries.
        for (at, &start) in starts.iter().enumerate() {
            let stop = starts.get(at + 1).map_or(count, |&i| i as usize);
            if stop > start as usize + 1
                && let Some(bucket) = packed.get_mut(start as usize..stop)
            {
                bucket.sort_unstable();
            }
        }
        Self {
            starts: starts.into_boxed_slice(),
            entries: packed.into_boxed_slice(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        size_of_val(&*self.starts) + size_of_val(&*self.entries)
    }

    #[inline]
    pub(crate) fn first_from(
        &self,
        key: u32,
        from: u32,
        mut verify: impl FnMut(u32) -> bool,
    ) -> Option<u32> {
        let at = Self::bucket(key, self.starts.len());
        let start = *self.starts.get(at)? as usize;
        let end = self
            .starts
            .get(at + 1)
            .map_or(self.entries.len(), |&i| i as usize);
        let bucket = self.entries.get(start..end)?;
        if bucket.is_empty() {
            return None;
        }
        if let &[(found, idx)] = bucket {
            return (key == found && idx >= from && verify(idx)).then_some(idx);
        }
        let first = bucket.partition_point(|&entry| entry < (key, from));
        for &(found, idx) in bucket.get(first..)? {
            if found != key {
                break;
            }
            if verify(idx) {
                return Some(idx);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_are_ascending_and_filtered_by_from() {
        let index = HashIdx::build(vec![(7, 30), (7, 10), (9, 5), (7, 20)]);
        assert_eq!(index.first_from(7, 0, |_| true), Some(10));
        assert_eq!(index.first_from(7, 11, |_| true), Some(20));
        assert_eq!(index.first_from(7, 31, |_| true), None);
        assert_eq!(index.first_from(9, 0, |_| true), Some(5));
        assert_eq!(index.first_from(8, 0, |_| true), None);
        assert_eq!(index.first_from(7, 0, |i| i > 10), Some(20));
    }

    #[test]
    fn colliding_buckets_preserve_the_exact_key() {
        let entries: Vec<(u32, u32)> = (0..1000u32).map(|k| (k * 4096, k)).collect();
        let index = HashIdx::build(entries);
        for k in 0..1000u32 {
            assert_eq!(index.first_from(k * 4096, 0, |_| true), Some(k));
        }
        assert_eq!(index.first_from(1, 0, |_| true), None);
    }

    #[test]
    fn suffix_hash_matches_whole_key_hash() {
        let key = "example.com";
        let mut hash = SuffixHash::new();
        for byte in key.bytes().rev() {
            hash.push(byte);
        }
        assert_eq!(hash.finish(), hash_key(key));
    }
}
