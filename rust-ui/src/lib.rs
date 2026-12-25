//! State, protocol and desktop views of ThroneNext.
#![forbid(unsafe_code)]
mod app;
pub use app::run;
pub mod core_client;
pub mod design;
pub mod files;
pub mod forms;
pub mod i18n;
pub mod journal;
pub mod model;
pub mod platform;
pub mod preferences;
pub mod routes;
pub mod search;
pub mod state;
pub mod validation;
