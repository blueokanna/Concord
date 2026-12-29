//! Network parsing, matching and admission control shared by the synchronous and async layers.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod addr;
pub mod cidr;
pub mod domain;
pub mod domain_pattern;
pub mod escape;
pub mod http_text;
#[cfg(target_has_atomic = "64")]
pub mod quota;
pub mod redirect;
pub mod tls_wire;
pub mod varint;
pub mod window;
pub mod xhttp;
