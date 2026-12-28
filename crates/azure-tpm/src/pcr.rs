// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Platform Configuration Register (PCR) banks and selections.
//!
//! The [TPM 2.0 Library, Part 2: Structures, version 185][structures] defines
//! `TPMS_PCR_SELECT` (a sized bitmap), `TPMS_PCR_SELECTION` (a hash bank plus
//! a sized bitmap), and `TPML_PCR_SELECTION` (a list of bank selections).
//! [`Bitmap`] models the index set independently of [`Algorithm`]; it is not
//! a wire structure. Unlike the specification's sized bitmaps, it is fixed
//! to the 24 PCR indices supported by this crate.
//!
//! [structures]: https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf

use crate::types::{ALG_SHA1, ALG_SHA256, ALG_SHA384, TpmMarshal, TpmUnmarshal};
use std::fmt;
use std::io;
use std::str::FromStr;

/// A PCR index representable by this crate's three-byte selection bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Index(u8);

impl Index {
    /// Largest supported PCR index.
    pub const MAX: u8 = 23;

    /// Return the zero-based PCR number.
    pub const fn get(self) -> u8 {
        self.0
    }

    fn position(self) -> (usize, u8) {
        (usize::from(self.0 / 8), 1 << (self.0 % 8))
    }
}

impl TryFrom<u32> for Index {
    type Error = InvalidIndex;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value > u32::from(Self::MAX) {
            return Err(InvalidIndex(value));
        }
        Ok(Self(value as u8))
    }
}

/// A PCR number outside the supported range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidIndex(u32);

impl fmt::Display for InvalidIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PCR index {} out of range (0-{})", self.0, Index::MAX)
    }
}

impl std::error::Error for InvalidIndex {}

/// A set of PCR indices, independent of the hash bank.
///
/// Each bit selects one index: PCR 0 is the low bit of the first byte.
/// Only indices 0 through 23 are supported.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Bitmap([u8; 3]);

impl Bitmap {
    /// Add an index, returning whether it was newly selected.
    pub fn insert(&mut self, index: Index) -> bool {
        let initially_present = self.contains(index);
        let (byte, mask) = index.position();
        self.0[byte] |= mask;
        !initially_present
    }

    /// Remove an index, returning whether it was selected.
    pub fn remove(&mut self, index: Index) -> bool {
        let initially_present = self.contains(index);
        let (byte, mask) = index.position();
        self.0[byte] &= !mask;
        initially_present
    }

    /// Whether an index is selected.
    pub fn contains(&self, index: Index) -> bool {
        let (byte, mask) = index.position();
        self.0[byte] & mask != 0
    }

    /// Whether no indices are selected.
    pub fn is_empty(&self) -> bool {
        self.0 == [0; 3]
    }

    /// Selected indices in ascending order, without duplicates.
    pub fn iter(&self) -> impl Iterator<Item = Index> + '_ {
        (0..=Index::MAX)
            .map(Index)
            .filter(|&index| self.contains(index))
    }

    /// Return the three bitmap bytes, without a wire-size prefix.
    pub fn into_bytes(self) -> [u8; 3] {
        self.0
    }
}

impl FromIterator<Index> for Bitmap {
    fn from_iter<T: IntoIterator<Item = Index>>(indices: T) -> Self {
        let mut bitmap = Self::default();
        for index in indices {
            bitmap.insert(index);
        }
        bitmap
    }
}

impl TryFrom<&[u32]> for Bitmap {
    type Error = InvalidIndex;

    fn try_from(indices: &[u32]) -> Result<Self, Self::Error> {
        let mut bitmap = Self::default();
        for &raw in indices {
            bitmap.insert(Index::try_from(raw)?);
        }
        Ok(bitmap)
    }
}

/// Hash algorithm identifying a PCR bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// SHA-1 bank.
    Sha1,
    /// SHA-256 bank.
    Sha256,
    /// SHA-384 bank.
    Sha384,
}

impl Algorithm {
    /// TPM algorithm identifier for this bank.
    pub fn to_alg_id(self) -> u16 {
        match self {
            Algorithm::Sha1 => ALG_SHA1,
            Algorithm::Sha256 => ALG_SHA256,
            Algorithm::Sha384 => ALG_SHA384,
        }
    }

    /// Size of one PCR digest in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
            Algorithm::Sha384 => 48,
        }
    }

    /// Look up a supported bank by TPM algorithm identifier.
    pub fn from_alg_id(id: u16) -> Option<Self> {
        match id {
            ALG_SHA1 => Some(Algorithm::Sha1),
            ALG_SHA256 => Some(Algorithm::Sha256),
            ALG_SHA384 => Some(Algorithm::Sha384),
            _ => None,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Algorithm::Sha1 => write!(f, "sha1"),
            Algorithm::Sha256 => write!(f, "sha256"),
            Algorithm::Sha384 => write!(f, "sha384"),
        }
    }
}

impl FromStr for Algorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "sha1" => Ok(Algorithm::Sha1),
            "sha256" => Ok(Algorithm::Sha256),
            "sha384" => Ok(Algorithm::Sha384),
            _ => Err(format!("unsupported PCR algorithm: {s}")),
        }
    }
}

/// A TPM `TPML_PCR_SELECTION` containing zero or more bank selections.
#[derive(Debug, Clone)]
pub struct SelectionList(pub Vec<Selection>);

impl SelectionList {
    // TODO(next breaking release): replace these lenient &[u32] constructors
    // with checked Index/Bitmap inputs, and replace Selection's public wire
    // fields with typed bank/bitmap access. Preserve both compatibility surfaces
    // until then, including empty-input and invalid-index behavior.
    /// Select PCRs in one bank, ignoring indices outside 0–23.
    /// Empty input selects no banks; nonempty input always selects one bank.
    pub fn from_pcrs_with_alg(pcrs: &[u32], hash_alg: u16) -> Self {
        if pcrs.is_empty() {
            return Self(Vec::new());
        }

        let bitmap: Bitmap = pcrs
            .iter()
            .filter_map(|&p| Index::try_from(p).ok())
            .collect();
        Self(vec![Selection {
            hash_alg,
            size_of_select: 3,
            select: bitmap.into_bytes(),
        }])
    }

    /// Select SHA-256 PCRs using the same rules as [`Self::from_pcrs_with_alg`].
    pub fn from_pcrs(pcrs: &[u32]) -> Self {
        Self::from_pcrs_with_alg(pcrs, ALG_SHA256)
    }
}

/// A TPM `TPMS_PCR_SELECTION` for a single hash bank.
#[derive(Debug, Clone)]
pub struct Selection {
    /// TPM hash algorithm identifier.
    pub hash_alg: u16,
    /// Number of bitmap bytes to marshal (at most three).
    pub size_of_select: u8,
    /// PCR bitmap, starting with PCR 0 in the low bit of the first byte.
    pub select: [u8; 3],
}

impl Selection {
    /// Associate a set of PCR indices with a hash bank.
    ///
    /// The resulting wire selection uses three bitmap bytes.
    pub fn new(algorithm: Algorithm, bitmap: Bitmap) -> Self {
        Self {
            hash_alg: algorithm.to_alg_id(),
            size_of_select: 3,
            select: bitmap.into_bytes(),
        }
    }

    /// Selected indices in the order that TPM2_PCR_Read returns digests.
    pub fn indices(&self) -> impl Iterator<Item = Index> + '_ {
        (0..=Index::MAX).map(Index).filter(|&index| {
            let (byte, _) = index.position();
            byte < usize::from(self.size_of_select) && Bitmap(self.select).contains(index)
        })
    }
}

impl TpmMarshal for SelectionList {
    fn marshal(&self, buf: &mut Vec<u8>) {
        (self.0.len() as u32).marshal(buf);
        for s in &self.0 {
            s.marshal(buf);
        }
    }
}
impl TpmMarshal for Selection {
    fn marshal(&self, buf: &mut Vec<u8>) {
        self.hash_alg.marshal(buf);
        self.size_of_select.marshal(buf);
        buf.extend_from_slice(&self.select[..self.size_of_select as usize]);
    }
}

impl TpmUnmarshal for SelectionList {
    fn unmarshal(d: &[u8], c: &mut usize) -> io::Result<Self> {
        let count = u32::unmarshal(d, c)? as usize;
        let mut v = Vec::with_capacity(count);
        for _ in 0..count {
            let hash_alg = u16::unmarshal(d, c)?;
            let size = u8::unmarshal(d, c)? as usize;
            if size > 3 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pcr select size>3",
                ));
            }
            if *c + size > d.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "pcr select bytes",
                ));
            }
            let mut arr = [0u8; 3];
            for i in 0..size {
                arr[i] = d[*c + i];
            }
            *c += size;
            v.push(Selection {
                hash_alg,
                size_of_select: size as u8,
                select: arr,
            });
        }
        Ok(SelectionList(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_checks_range_before_narrowing() {
        for raw in [0, 7, 8, 23] {
            assert_eq!(u32::from(Index::try_from(raw).unwrap().get()), raw);
        }
        for raw in [24, 256, u32::MAX] {
            assert!(Index::try_from(raw).is_err());
        }
    }

    #[test]
    fn invalid_only_input_retains_an_empty_bank() {
        let list = SelectionList::from_pcrs_with_alg(&[24, 256], ALG_SHA384);
        assert_eq!(list.0.len(), 1);
        assert_eq!(list.0[0].hash_alg, ALG_SHA384);
        assert_eq!(list.0[0].select, [0; 3]);
    }

    #[test]
    fn bitmap_orders_and_deduplicates_indices() {
        let bitmap = Bitmap::try_from(&[23, 8, 0, 7, 8][..]).unwrap();
        assert_eq!(bitmap.into_bytes(), [0x81, 0x01, 0x80]);
        assert_eq!(
            bitmap.iter().map(Index::get).collect::<Vec<_>>(),
            [0, 7, 8, 23]
        );
        let collected: Bitmap = bitmap.iter().collect();
        assert_eq!(collected, bitmap);
        for raw in [24, 256, u32::MAX] {
            assert!(Bitmap::try_from(&[0, raw][..]).is_err());
        }
    }

    #[test]
    fn bitmap_tracks_membership_changes() {
        let mut bitmap = Bitmap::try_from(&[][..]).unwrap();
        let index = Index::try_from(23).unwrap();
        assert!(bitmap.is_empty());
        assert!(!bitmap.contains(index));
        assert!(!bitmap.remove(index));
        assert!(bitmap.insert(index));
        assert!(!bitmap.insert(index));
        assert!(bitmap.contains(index));
        assert!(!bitmap.is_empty());
        assert!(bitmap.remove(index));
        assert!(bitmap.is_empty());
    }

    #[test]
    fn selection_attaches_a_bank_and_respects_declared_size() {
        let bitmap = Bitmap::try_from(&[23, 8, 0, 7, 8][..]).unwrap();
        for (algorithm, hash_alg) in [
            (Algorithm::Sha256, ALG_SHA256),
            (Algorithm::Sha384, ALG_SHA384),
        ] {
            let bank = Selection::new(algorithm, bitmap);
            assert_eq!(bank.hash_alg, hash_alg);
            assert_eq!(bank.select, [0x81, 0x01, 0x80]);
            assert_eq!(bank.size_of_select, 3);
        }
        let mut bank = Selection::new(Algorithm::Sha384, bitmap);
        assert_eq!(
            bank.indices().map(Index::get).collect::<Vec<_>>(),
            [0, 7, 8, 23]
        );
        bank.size_of_select = 1;
        assert_eq!(bank.indices().map(Index::get).collect::<Vec<_>>(), [0, 7]);
    }

    // ==================== Algorithm Tests ====================

    #[test]
    fn pcr_algorithm_to_alg_id() {
        assert_eq!(Algorithm::Sha1.to_alg_id(), ALG_SHA1);
        assert_eq!(Algorithm::Sha256.to_alg_id(), ALG_SHA256);
        assert_eq!(Algorithm::Sha384.to_alg_id(), 0x000C);
    }

    #[test]
    fn pcr_algorithm_digest_len() {
        assert_eq!(Algorithm::Sha1.digest_len(), 20);
        assert_eq!(Algorithm::Sha256.digest_len(), 32);
        assert_eq!(Algorithm::Sha384.digest_len(), 48);
    }

    #[test]
    fn pcr_algorithm_from_alg_id() {
        assert_eq!(Algorithm::from_alg_id(ALG_SHA1), Some(Algorithm::Sha1));
        assert_eq!(Algorithm::from_alg_id(ALG_SHA256), Some(Algorithm::Sha256));
        assert_eq!(Algorithm::from_alg_id(0x000C), Some(Algorithm::Sha384));
        assert_eq!(Algorithm::from_alg_id(0xFFFF), None);
    }

    #[test]
    fn pcr_algorithm_display() {
        assert_eq!(format!("{}", Algorithm::Sha1), "sha1");
        assert_eq!(format!("{}", Algorithm::Sha256), "sha256");
        assert_eq!(format!("{}", Algorithm::Sha384), "sha384");
    }

    #[test]
    fn pcr_algorithm_from_str() {
        assert_eq!("sha1".parse::<Algorithm>(), Ok(Algorithm::Sha1));
        assert_eq!("SHA256".parse::<Algorithm>(), Ok(Algorithm::Sha256));
        assert_eq!("Sha384".parse::<Algorithm>(), Ok(Algorithm::Sha384));
        assert!("md5".parse::<Algorithm>().is_err());
        assert!("".parse::<Algorithm>().is_err());
    }

    #[test]
    fn marshal_pcr_selection_list() {
        let mut sel = [0u8; 3];
        sel[0] = 0b0000_0011; // PCR0, PCR1
        let list = SelectionList(vec![Selection {
            hash_alg: 0x000B,
            size_of_select: 3,
            select: sel,
        }]);
        let mut buf = Vec::new();
        list.marshal(&mut buf);
        // count
        assert_eq!(&buf[0..4], &1u32.to_be_bytes());
        // hash alg
        assert_eq!(&buf[4..6], &0x000B_u16.to_be_bytes());
        assert_eq!(buf[6], 3);
        assert_eq!(&buf[7..10], &sel);
    }

    // ==================== SelectionList Tests ====================

    #[test]
    fn pcr_selection_from_empty_pcrs() {
        let sel = SelectionList::from_pcrs(&[]);
        assert!(sel.0.is_empty(), "empty PCR list → empty selection");
    }

    #[test]
    fn pcr_selection_single_pcr_0() {
        let sel = SelectionList::from_pcrs(&[0]);
        assert_eq!(sel.0.len(), 1);
        let s = &sel.0[0];
        assert_eq!(s.hash_alg, ALG_SHA256);
        assert_eq!(s.size_of_select, 3);
        // PCR 0 → byte 0, bit 0
        assert_eq!(s.select, [0x01, 0x00, 0x00]);
    }

    #[test]
    fn pcr_selection_single_pcr_7() {
        let sel = SelectionList::from_pcrs(&[7]);
        let s = &sel.0[0];
        // PCR 7 → byte 0, bit 7
        assert_eq!(s.select, [0x80, 0x00, 0x00]);
    }

    #[test]
    fn pcr_selection_single_pcr_8() {
        let sel = SelectionList::from_pcrs(&[8]);
        let s = &sel.0[0];
        // PCR 8 → byte 1, bit 0
        assert_eq!(s.select, [0x00, 0x01, 0x00]);
    }

    #[test]
    fn pcr_selection_single_pcr_23() {
        let sel = SelectionList::from_pcrs(&[23]);
        let s = &sel.0[0];
        // PCR 23 → byte 2, bit 7
        assert_eq!(s.select, [0x00, 0x00, 0x80]);
    }

    #[test]
    fn pcr_selection_multiple_pcrs() {
        let sel = SelectionList::from_pcrs(&[0, 1, 2, 7]);
        let s = &sel.0[0];
        // PCR 0 = bit0, 1 = bit1, 2 = bit2, 7 = bit7
        assert_eq!(s.select[0], 0x01 | 0x02 | 0x04 | 0x80);
        assert_eq!(s.select[1], 0x00);
        assert_eq!(s.select[2], 0x00);
    }

    #[test]
    fn pcr_selection_all_24_pcrs() {
        let pcrs: Vec<u32> = (0..24).collect();
        let sel = SelectionList::from_pcrs(&pcrs);
        let s = &sel.0[0];
        assert_eq!(s.select, [0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn pcr_selection_out_of_range_ignored() {
        // PCR indices > 23 should be silently ignored
        let sel = SelectionList::from_pcrs(&[0, 24, 100]);
        let s = &sel.0[0];
        assert_eq!(s.select, [0x01, 0x00, 0x00]);
    }

    #[test]
    fn pcr_selection_duplicate_pcrs() {
        // Duplicates should not cause issues (OR is idempotent)
        let sel = SelectionList::from_pcrs(&[3, 3, 3]);
        let s = &sel.0[0];
        assert_eq!(s.select, [0x08, 0x00, 0x00]);
    }

    #[test]
    fn pcr_selection_marshal_roundtrip() {
        let sel = SelectionList::from_pcrs(&[0, 7, 16, 23]);
        let mut buf = Vec::new();
        sel.marshal(&mut buf);
        let mut cur = 0usize;
        let parsed = SelectionList::unmarshal(&buf, &mut cur).expect("unmarshal");
        assert_eq!(parsed.0.len(), 1);
        assert_eq!(parsed.0[0].select, sel.0[0].select);
    }
}
