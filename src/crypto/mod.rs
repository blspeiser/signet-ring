//! The cryptography. Nothing in here knows about the command line.

pub mod asymmetric;
pub mod hash;
pub mod hybrid;
pub mod keys;
pub mod symmetric;

/// An initialization vector. The type fixes the length, so no function that takes an
/// `Iv` has to check it.
pub type Iv = [u8; 16];
