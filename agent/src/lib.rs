//! NabaSIEM agent: reads logs and watches the machine, and sends each finding to
//! the server once, whatever happens in between.
#![cfg_attr(test, allow(clippy::disallowed_methods))]
pub mod batch;
/// It writes the settings and the token of a new machine, as its administrator.
#[allow(clippy::disallowed_methods)]
pub mod central;
/// Its files belong to the administrator.
#[allow(clippy::disallowed_methods)]
pub mod config;
#[cfg(feature = "dfir")]
pub mod dfir;
pub mod eventlog;
#[cfg(windows)]
mod eventlog_windows;
pub mod feed;
pub mod journal;
mod listing;
pub mod programs;
pub mod respond;
pub mod run;
/// It opens only what the agent wrote or packed itself.
#[allow(clippy::disallowed_methods)]
pub mod send;
#[cfg(target_os = "linux")]
pub mod setup;
#[cfg(windows)]
pub mod service;
/// Nobody else can write to its folder.
#[allow(clippy::disallowed_methods)]
pub mod spool;
pub mod status;
pub mod sys;
pub mod tail;
pub mod watch;
