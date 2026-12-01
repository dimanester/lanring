//! A bounds-checked cursor over a byte slice (SPEC.md §1.1, §3).
//!
//! Every parser in [`proto`](super) reads network bytes only through
//! [`Reader`]: each read returns `None` instead of panicking when the input
//! is too short, and a failed read leaves the position unchanged.

/// A forward cursor over `&[u8]` with big-endian integer reads.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A cursor at the start of `buf`.
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    /// A cursor at `pos`; `None` if `pos > buf.len()`.
    pub fn at(buf: &'a [u8], pos: usize) -> Option<Reader<'a>> {
        (pos <= buf.len()).then_some(Reader { buf, pos })
    }

    /// The whole underlying buffer.
    pub fn buf(&self) -> &'a [u8] {
        self.buf
    }

    /// The current offset from the start of the buffer.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Bytes left after the current position.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Whether no bytes are left.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The unread rest of the buffer (does not advance).
    pub fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// Moves to an absolute offset; `None` (and no move) if it is past the
    /// end.
    pub fn seek(&mut self, pos: usize) -> Option<()> {
        (pos <= self.buf.len()).then(|| self.pos = pos)
    }

    /// The next `n` bytes, advancing past them.
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    /// Like [`take`](Reader::take) for a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let bytes = self.take(N)?;
        <[u8; N]>::try_from(bytes).ok()
    }

    /// Advances by `n` bytes.
    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    /// The next byte without advancing.
    pub fn peek_u8(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    /// One byte.
    pub fn u8(&mut self) -> Option<u8> {
        let b = self.peek_u8()?;
        self.pos += 1;
        Some(b)
    }

    /// A big-endian `u16`.
    pub fn u16_be(&mut self) -> Option<u16> {
        self.array::<2>().map(u16::from_be_bytes)
    }

    /// A big-endian `u32`.
    pub fn u32_be(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_be_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_bounds() {
        let data = [1u8, 2, 3, 4, 5, 6, 7];
        let mut r = Reader::new(&data);
        assert_eq!(r.u8(), Some(1));
        assert_eq!(r.u16_be(), Some(0x0203));
        assert_eq!(r.position(), 3);
        assert_eq!(r.remaining(), 4);
        assert_eq!(r.u32_be(), Some(0x0405_0607));
        assert!(r.is_empty());
        assert_eq!(r.u8(), None);
        assert_eq!(r.u16_be(), None);
        assert_eq!(r.take(0), Some(&[][..]));
        assert_eq!(r.position(), 7);

        let mut r = Reader::new(&data);
        assert_eq!(r.take(8), None);
        assert_eq!(r.position(), 0, "a failed read does not move");
        assert_eq!(r.skip(usize::MAX), None);
        assert_eq!(r.skip(5), Some(()));
        assert_eq!(r.u32_be(), None);
        assert_eq!(r.position(), 5);
        assert_eq!(r.rest(), &[6, 7]);
        assert_eq!(r.array::<2>(), Some([6, 7]));
        assert_eq!(r.seek(8), None);
        assert_eq!(r.seek(1), Some(()));
        assert_eq!(r.peek_u8(), Some(2));
        assert!(Reader::at(&data, 8).is_none());
        assert_eq!(Reader::at(&data, 7).map(|r| r.remaining()), Some(0));
        assert_eq!(r.buf().len(), 7);
    }
}
