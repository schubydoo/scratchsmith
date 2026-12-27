//! Paths as bytes, sorted by component, and a way down through them that reads each byte of a path
//! once. Looking up every part of a path on its own reads its first bytes again for each part, which
//! a deep path makes slow (TASK-844).
//!
//! Each path is clean: names with one `/` between them, and none at either end.

use std::cmp::Ordering;

// Counts the bytes of paths that the scan compares or has the kernel look up, so that a test can
// hold the cost without a clock.
#[cfg(test)]
thread_local!(pub(super) static READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

#[cfg(test)]
pub(super) fn count_read(bytes: usize) {
    READ.with(|read| read.set(read.get() + bytes));
}

// How many bytes `a` and `b` share at their start.
pub(super) fn shared_len(a: &[u8], b: &[u8]) -> usize {
    // By blocks first, as two deep paths can share thousands of bytes.
    let blocks = a.as_chunks::<16>().0.iter().zip(b.as_chunks::<16>().0);
    let at = 16 * blocks.take_while(|(a, b)| a == b).count();
    let rest = a[at..].iter().zip(&b[at..]);
    let shared = at + rest.take_while(|(a, b)| a == b).count();
    #[cfg(test)]
    count_read(shared + 1);
    shared
}

// The order of two paths by component, as `Path` has it: `a/b` comes before `a-b`.
pub(super) fn path_order(a: &[u8], b: &[u8]) -> Ordering {
    let at = shared_len(a, b);
    // The end of a path sorts first, then a `/`, then any other byte.
    let key = |path: &[u8]| path.get(at).map(|&byte| (byte != b'/', byte));
    key(a).cmp(&key(b))
}

// Whether one of the parts of `path` ends at `end`.
pub(super) fn ends_part(path: &[u8], end: usize) -> bool {
    path.get(end).is_none_or(|&byte| byte == b'/')
}

// Where each part above `path` ends, shortest first: 1 and 3 for `a/b/c`.
pub(super) fn ends_above(path: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let ends = path.iter().enumerate().filter(|(_, &byte)| byte == b'/');
    ends.map(|(end, _)| end)
}

// Try `open` on a few of `ends`, sorted, each time in the middle of what is left. Returns the longest
// end that it was seen to pass for, with what it gave, so an error that comes and goes can only make
// the answer shorter. `open` also gets the longest so far.
pub(super) fn longest<T>(
    ends: &[usize],
    mut open: impl FnMut(Option<&(usize, T)>, usize) -> Option<T>,
) -> Option<(usize, T)> {
    let (mut from, mut to) = (0, ends.len());
    let mut best = None;
    while from < to {
        let middle = from.midpoint(to);
        match open(best.as_ref(), ends[middle]) {
            Some(opened) => {
                best = Some((ends[middle], opened));
                from = middle + 1;
            }
            None => to = middle,
        }
    }
    best
}

// The items of a sorted list whose path is one directory or lies beneath it. It starts at the root
// and goes down one path.
pub(super) struct Beneath<'a, T, F> {
    inside: &'a [T],
    path: F,
    // The length of the directory's path, which the path of each item inside starts with.
    end: usize,
}

impl<'a, T, F: Fn(&T) -> &'a [u8]> Beneath<'a, T, F> {
    pub(super) fn new(sorted: &'a [T], path: F) -> Self {
        Self {
            inside: sorted,
            path,
            end: 0,
        }
    }

    // Go down to `dir`, which lies beneath the directory it is at.
    pub(super) fn enter(&mut self, dir: &[u8]) {
        let part = &dir[self.end..];
        let place = |item: &T| {
            let rest = &(self.path)(item)[self.end..];
            let at = shared_len(rest, part);
            if at == part.len() && ends_part(rest, at) {
                return Ordering::Equal;
            }
            path_order(&rest[at..], &part[at..])
        };
        // Most steps down a deep path leave no item out.
        let ends = self.inside.first().into_iter().chain(self.inside.last());
        if ends.map(place).any(Ordering::is_ne) {
            let from = self.inside.partition_point(|item| place(item).is_lt());
            let rest = &self.inside[from..];
            self.inside = &rest[..rest.partition_point(|item| place(item).is_eq())];
        }
        self.end = dir.len();
    }

    // The item at the directory's own path, which sorts before all beneath it.
    pub(super) fn here(&self) -> Option<&'a T> {
        let first = self.inside.first()?;
        ((self.path)(first).len() == self.end).then_some(first)
    }

    // The items beneath the directory, without those at its own path.
    pub(super) fn below(&self) -> &'a [T] {
        let here = |item: &T| (self.path)(item).len() == self.end;
        &self.inside[self.inside.partition_point(here)..]
    }

    pub(super) fn is_empty(&self) -> bool {
        self.inside.is_empty()
    }

    // Whether an item in the directory has the name that `name` spells in pieces.
    pub(super) fn holds(&self, name: &[&[u8]]) -> bool {
        if self.inside.is_empty() {
            return false;
        }
        let slash: &[u8] = if self.end == 0 { b"" } else { b"/" };
        let wanted = [&[slash], name].concat().concat();
        self.inside
            .binary_search_by(|item| path_order(&(self.path)(item)[self.end..], &wanted))
            .is_ok()
    }
}

#[cfg(test)]
mod tests;
