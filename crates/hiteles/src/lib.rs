#![warn(missing_docs)]
//! hiteles authentication core.
//!
//! Storage, delivery and policy are expressed as traits; flows are plain async
//! service functions. This crate knows nothing about HTTP.

pub mod auth;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod email;
pub mod error;
pub mod events;
pub mod flow;
pub mod hooks;
pub mod model;
pub mod store;
pub mod token;

#[cfg(any(test, feature = "testing"))]
pub mod testing;
