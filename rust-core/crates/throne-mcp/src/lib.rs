//! Model Context Protocol (MCP) server for ThroneNext VPN core diagnostics,
//! routing/settings control, and live-reloaded custom UI themes.
#![forbid(unsafe_code)]

pub mod core_bridge;
pub mod protocol;
pub mod redact;
pub mod themes;
pub mod tools;

pub use core_bridge::{CoreBridge, CoreConfig};
pub use protocol::McpServer;
pub use themes::ThemeStore;
pub use tools::AccessMode;
