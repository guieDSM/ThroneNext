//! System integration with recoverable ownership of network settings.

mod files;
mod network;
mod process;
mod sockets;
pub use sockets::{owns_listener, owns_listeners};

#[cfg(windows)]
#[path = "windows/mod.rs"]
mod os;
#[cfg(unix)]
#[path = "unix.rs"]
mod os;

pub use files::{RunDir, StateDir, check_dir, checked_database, checked_file, default_base};
pub use network::{Network, NetworkPlan, Recovery};
pub use os::{default_interface, dns_supported, privileged, proxy_supported};
pub use process::{ProcessGroup, Usage, configure_command, require_pipes, usage};
