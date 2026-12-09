//! Data types and the report schema. Depends on no other Rollover crate and performs no I/O.
//!
//! Skeleton created in milestone M0; see `docs/ARCHITECTURE.md` section 6.
#![forbid(unsafe_code)]

/// Version of the Rollover tool, taken from the workspace manifest.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::TOOL_VERSION;

    #[test]
    fn tool_version_is_set() {
        assert!(!TOOL_VERSION.is_empty());
    }
}
