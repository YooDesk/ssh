include!("../frontend/rust/remote_plugin.rs");

pub mod business;
pub mod http;
const PLUGIN_ID: &std::ffi::CStr = c"ssh";
pub mod sftp;
pub mod ssh;
