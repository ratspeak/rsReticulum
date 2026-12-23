//! Room a table grew for a burst and no longer needs.
//!
//! A drained `HashMap` or `Vec` keeps its largest size for the life of the
//! process, so one busy hour would set the memory of every quiet one after it.

use std::collections::HashMap;
use std::hash::Hash;

/// Tables this small are left alone.
const KEPT: usize = 64;

/// The room to keep for `len` entries, or `None` while most of it is in use.
fn target(capacity: usize, len: usize) -> Option<usize> {
    (capacity > KEPT.max(len * 4)).then_some(len * 2)
}

pub(crate) fn release<K: Eq + Hash, V>(table: &mut HashMap<K, V>) {
    if let Some(room) = target(table.capacity(), table.len()) {
        table.shrink_to(room);
    }
}

pub(crate) fn release_queue<T>(queue: &mut Vec<T>) {
    if let Some(room) = target(queue.capacity(), queue.len()) {
        queue.shrink_to(room);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drained_table_gives_its_room_back_and_a_full_one_keeps_it() {
        let mut table: HashMap<u32, u32> = (0..10_000).map(|n| (n, n)).collect();
        table.retain(|n, _| *n < 5_000);
        let full = table.capacity();
        release(&mut table);
        assert_eq!(table.capacity(), full);
        table.retain(|n, _| *n < 100);
        release(&mut table);
        assert!(table.capacity() < 512);
        assert_eq!(table.len(), 100);
    }
}
