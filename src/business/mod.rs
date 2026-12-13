//! Protocol session state is owned by this plugin.
#[path = "../../frontend/rust/backend/business/remote.rs"]
pub mod remote;
pub use remote::BusinessHub;
mod terminal;
pub use terminal::ProtocolState;
