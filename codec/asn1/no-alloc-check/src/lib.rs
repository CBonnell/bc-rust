//! A build check, not a library: proves that encoding with `bouncycastle-asn1`, including the
//! code `#[derive(Asn1)]` generates, needs no `alloc`.
//!
//! The crate is `#![no_std]` with no `extern crate alloc` and depends on `bouncycastle-asn1`
//! without its `alloc` feature. Generic and derived encoding code is only compiled where it is
//! used, so the non-generic functions below instantiate every encoding path: a derived
//! SEQUENCE with an EXPLICIT field, an OPTIONAL field, a SEQUENCE OF, a SET OF and a named bit
//! list, encoded into a fixed buffer and into a `heapless::Vec`, and a SET OF sorted into DER
//! order. Neither this crate nor `bouncycastle-asn1` without its `alloc` feature declares
//! `extern crate alloc`, so a `Vec`, `Box` or `String` anywhere on those paths would fail to
//! resolve, and on `thumbv7em-none-eabihf` there is no `std` to reach it through either:
//!
//! ```text
//! cargo build -p bouncycastle-asn1-no-alloc-check --target thumbv7em-none-eabihf
//! ```
//!
//! The host tests in `tests/` check that the output is also correct.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bouncycastle_asn1::{
    Asn1, Config, Error, Int, NamedBits, Oid, PrintableString, SequenceOf, SetOf, SetOfRef,
    decode_from_slice, encode_to_heapless, encode_to_slice, oid, sort_der_set_of,
};

/// The size of every output buffer here.
pub const BUFFER: usize = 256;

/// A derived SEQUENCE that uses every kind of field the encoder handles.
#[derive(Asn1, Debug)]
pub struct Sample<'a> {
    /// `[0] EXPLICIT INTEGER`.
    #[asn1(explicit = 0)]
    pub version: u8,
    /// `INTEGER OPTIONAL`.
    pub serial: Option<Int<'a>>,
    /// `SEQUENCE OF INTEGER`.
    pub numbers: SequenceOf<'a, u8>,
    /// `SET OF INTEGER`.
    pub set: SetOf<'a, u8>,
    /// A named bit list.
    pub usage: NamedBits<'a>,
}

/// `AttributeTypeAndValue` with a `PrintableString` value, from the design document's `Name`
/// vectors.
#[derive(Asn1, Debug, Clone)]
pub struct AttributeTypeAndValue<'a> {
    /// The attribute type.
    pub oid: Oid<'a>,
    /// The attribute value.
    pub value: PrintableString<'a>,
}

/// id-at-organizationName.
pub const ORGANIZATION: Oid<'static> = oid!("2.5.4.10");
/// id-at-commonName.
pub const COMMON_NAME: Oid<'static> = oid!("2.5.4.3");

const NUMBERS: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
const SET: [u8; 8] = [0x31, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04];

fn with_sample<R>(f: impl FnOnce(&Sample<'_>) -> Result<R, Error>) -> Result<R, Error> {
    let mut scratch = [0u8; 8];
    let sample = Sample {
        version: 2,
        serial: Some(Int::new(&[0x01, 0x00])?),
        numbers: decode_from_slice(&NUMBERS, &Config::DER)?,
        set: decode_from_slice(&SET, &Config::DER)?,
        // keyCertSign and cRLSign.
        usage: NamedBits::from_bits(1 << 5 | 1 << 6, &mut scratch),
    };
    f(&sample)
}

/// Encodes the [`Sample`] into `out` and returns the length written.
///
/// # Errors
///
/// None in practice; the encoder's errors are passed through.
pub fn sample_to_slice(out: &mut [u8; BUFFER]) -> Result<usize, Error> {
    with_sample(|sample| encode_to_slice(sample, out).map(<[u8]>::len))
}

/// Encodes the [`Sample`] into a `heapless::Vec`.
///
/// # Errors
///
/// None in practice; the encoder's errors are passed through.
pub fn sample_to_heapless() -> Result<heapless::Vec<u8, BUFFER>, Error> {
    with_sample(|sample| encode_to_heapless::<_, BUFFER>(sample))
}

/// Sorts the multi-valued RDN `{ O=Example Inc., CN=User 1 }` into DER order with
/// [`sort_der_set_of`], encodes it as a SET OF into `out`, and returns the length written.
///
/// # Errors
///
/// None in practice; the encoder's errors are passed through.
pub fn sorted_rdn(out: &mut [u8; BUFFER]) -> Result<usize, Error> {
    let mut rdn = [
        AttributeTypeAndValue { oid: ORGANIZATION, value: PrintableString::new("Example Inc.")? },
        AttributeTypeAndValue { oid: COMMON_NAME, value: PrintableString::new("User 1")? },
    ];
    let mut scratch = [0u8; 64];
    sort_der_set_of(&mut rdn, &mut scratch)?;
    encode_to_slice(&SetOfRef(&rdn), out).map(<[u8]>::len)
}
