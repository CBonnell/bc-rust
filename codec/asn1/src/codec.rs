//! Layer 1: byte-level codecs, pure functions over slices.

pub mod base128;

pub use crate::header::{Header, HeaderParse};
pub use crate::identifier::Identifier;
pub use crate::length::Length;
pub use base128::Base128Int;
