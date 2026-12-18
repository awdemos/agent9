//! Agent paths: validated protocol paths, not host `PathBuf` values.
//!
//! UTF-8, segmented, no `.`/`..`, always absolute, independent of
//! Windows/Unix semantics (DESIGN.md section 3).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(
    Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct AgentPath(String);

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PathError {
    #[error("path must be absolute (start with '/')")]
    NotAbsolute,
    #[error("path has empty segment")]
    EmptySegment,
    #[error("path contains '.' or '..' segment")]
    Traversal,
    #[error("path contains a backslash")]
    Backslash,
    #[error("path contains a NUL byte")]
    Nul,
}

impl AgentPath {
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(PathError::NotAbsolute);
        }
        if raw.contains('\\') {
            return Err(PathError::Backslash);
        }
        if raw.contains('\0') {
            return Err(PathError::Nul);
        }
        // split on '/' yields a leading "" for absolute paths.
        let mut segments = raw.split('/');
        segments.next();
        let mut count = 0;
        for seg in segments {
            count += 1;
            if seg.is_empty() {
                return Err(PathError::EmptySegment);
            }
            if seg == "." || seg == ".." {
                return Err(PathError::Traversal);
            }
        }
        if count == 0 {
            return Err(PathError::EmptySegment);
        }
        Ok(AgentPath(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').skip(1)
    }

    /// True if `self` is `base` or lies underneath it.
    pub fn is_under(&self, base: &AgentPath) -> bool {
        let b = base.as_str();
        self.0 == b || self.0.starts_with(b) && self.0.as_bytes().get(b.len()) == Some(&b'/')
    }
}

impl fmt::Display for AgentPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_paths() {
        assert!(AgentPath::parse("/task/goal").is_ok());
        assert!(AgentPath::parse("/task/tools/compiler").is_ok());
    }

    #[test]
    fn traversal_and_malformed_rejected() {
        assert!(AgentPath::parse("task/goal").is_err());
        assert!(AgentPath::parse("/task/../credentials").is_err());
        assert!(AgentPath::parse("/task/./goal").is_err());
        assert!(AgentPath::parse("/task//goal").is_err());
        assert!(AgentPath::parse("/task/").is_err());
        assert!(AgentPath::parse("").is_err());
        assert!(AgentPath::parse("/task\\goal").is_err());
        assert!(AgentPath::parse("/task/\0").is_err());
    }

    #[test]
    fn segments_and_under() {
        let p = AgentPath::parse("/task/tools/compiler").unwrap();
        assert_eq!(
            p.segments().collect::<Vec<_>>(),
            ["task", "tools", "compiler"]
        );
        let base = AgentPath::parse("/task").unwrap();
        assert!(p.is_under(&base));
        assert!(base.is_under(&base));
        let sibling = AgentPath::parse("/taskfoo/x").unwrap();
        assert!(!sibling.is_under(&base));
    }

    #[test]
    fn ordering_is_lexicographic_for_deterministic_snapshots() {
        let a = AgentPath::parse("/task/a").unwrap();
        let b = AgentPath::parse("/task/b").unwrap();
        assert!(a < b);
    }
}
