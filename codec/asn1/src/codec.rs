//! Layer 1: the byte-level codecs every other layer shares, pure functions over slices.
//!
//! Typed decoding and encoding need none of this directly; it serves the streaming layer and
//! callers that work with raw headers.

pub mod base128;

pub use crate::header::{Header, HeaderParse};
pub use crate::identifier::Identifier;
pub use crate::length::Length;
pub use base128::Base128Int;
