//! Resource scope patterns: `/`-segmented paths with `*` and `**` wildcards.
//!
//! Used for grant scopes and declared write scopes. Delegation requires a
//! child scope to be *covered by* some parent scope (`covers`), a
//! conservative structural check: a wildcard in the child is only accepted
//! where the parent already allows arbitrary segments.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(
    Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct ResourcePattern(String);

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PatternError {
    #[error("pattern must be absolute (start with '/')")]
    NotAbsolute,
    #[error("pattern has empty segment")]
    EmptySegment,
}

impl ResourcePattern {
    pub fn parse(raw: &str) -> Result<Self, PatternError> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(PatternError::NotAbsolute);
        }
        if raw[1..].split('/').any(|s| s.is_empty()) {
            return Err(PatternError::EmptySegment);
        }
        Ok(ResourcePattern(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Does this pattern match a concrete (wildcard-free) resource path?
    /// `*` matches within one segment; `**` matches zero or more segments.
    pub fn matches(&self, path: &str) -> bool {
        let p: Vec<&str> = self.0.split('/').skip(1).collect();
        let r: Vec<&str> = path.split('/').skip(1).collect();
        seg_match(&p, &r)
    }

    /// Conservative containment: every concrete path matched by `other` is
    /// also matched by `self`. Used to reject scope escalation on delegation.
    pub fn covers(&self, other: &ResourcePattern) -> bool {
        let p: Vec<&str> = self.0.split('/').skip(1).collect();
        let o: Vec<&str> = other.0.split('/').skip(1).collect();
        if p != o
            && o.iter()
                .enumerate()
                .any(|(index, segment)| *segment == "**" && index + 1 < o.len())
        {
            return false;
        }
        seg_covers(&p, &o)
    }
}

/// Wildcard match within a single segment (`*` = any run of chars).
fn glob(pat: &str, val: &str) -> bool {
    fn rec(p: &[char], v: &[char]) -> bool {
        match p.first() {
            None => v.is_empty(),
            Some(&'*') => (0..=v.len()).any(|i| rec(&p[1..], &v[i..])),
            Some(&c) => !v.is_empty() && v[0] == c && rec(&p[1..], &v[1..]),
        }
    }
    rec(
        &pat.chars().collect::<Vec<_>>(),
        &val.chars().collect::<Vec<_>>(),
    )
}

fn seg_match(p: &[&str], r: &[&str]) -> bool {
    match (p.first(), r.first()) {
        (None, None) => true,
        (Some(&"**"), _) => (0..=r.len()).any(|i| seg_match(&p[1..], &r[i..])),
        (None, Some(_)) | (Some(_), None) => false,
        (Some(&ps), Some(&rs)) => glob(ps, rs) && seg_match(&p[1..], &r[1..]),
    }
}

fn seg_covers(p: &[&str], o: &[&str]) -> bool {
    match (p.first(), o.first()) {
        (None, None) => true,
        (Some(&"**"), _) => (0..=o.len()).any(|i| seg_covers(&p[1..], &o[i..])),
        (None, Some(_)) | (Some(_), None) => false,
        (Some(&ps), Some(&os)) => {
            if os == "**" {
                false
            } else if os.contains('*') {
                // Child is broader in this segment; only a full '*' parent
                // may cover it.
                ps == "*" && seg_covers(&p[1..], &o[1..])
            } else {
                glob(ps, os) && seg_covers(&p[1..], &o[1..])
            }
        }
    }
}

impl fmt::Display for ResourcePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn p(s: &str) -> ResourcePattern {
        ResourcePattern::parse(s).unwrap()
    }

    fn resource_segment() -> impl Strategy<Value = String> {
        prop_oneof!["[a-z]{1,4}", Just("*".to_string()), Just("**".to_string())]
    }

    fn resource_pattern() -> impl Strategy<Value = ResourcePattern> {
        prop::collection::vec(resource_segment(), 1..5).prop_map(|segments| {
            ResourcePattern::parse(&format!("/{}", segments.join("/"))).unwrap()
        })
    }

    fn concrete_resource_path() -> impl Strategy<Value = String> {
        prop::collection::vec("[a-z]{1,4}", 1..5)
            .prop_map(|segments| format!("/{}", segments.join("/")))
    }

    proptest! {
        #[test]
        fn covered_scopes_never_broaden_paths(
            parent in resource_pattern(),
            child in resource_pattern(),
            path in concrete_resource_path(),
        ) {
            if parent.covers(&child) {
                prop_assert!(!child.matches(&path) || parent.matches(&path));
            }
        }
    }

    #[test]
    fn exact_and_wildcard_matches() {
        assert!(p("/repo/agent9/src/*").matches("/repo/agent9/src/main.rs"));
        assert!(!p("/repo/agent9/src/*").matches("/repo/agent9/etc/x"));
        assert!(p("/repo/*").matches("/repo/anything"));
        assert!(!p("/repo/*").matches("/other/repo/x"));
        assert!(p("/repo/**").matches("/repo/a/b/c"));
        assert!(p("/repo/**").matches("/repo/x/y"));
    }

    #[test]
    fn glob_is_segment_boundaried() {
        assert!(!p("/repo/*").matches("/repo/a/b"));
        assert!(p("/*/x").matches("/repo/x"));
    }

    #[test]
    fn embedded_glob_coverage_preserves_path_implication() {
        let parent = p("/repo/a*");
        let child = p("/repo/ab");
        let path = "/repo/ab";
        assert!(parent.covers(&child));
        assert!(child.matches(path));
        assert!(parent.matches(path));
        assert!(!child.matches(path) || parent.matches(path));
    }

    #[test]
    fn literal_parent_mismatch_rejects_coverage() {
        let parent = p("/repo/ac");
        let child = p("/repo/a*");
        let path = "/repo/ab";
        assert!(child.matches(path));
        assert!(!parent.matches(path));
        assert!(!parent.covers(&child));
    }

    #[test]
    fn covers_rejects_escalation() {
        assert!(p("/repo/*").covers(&p("/repo/agent9")));
        assert!(!p("/repo/agent9").covers(&p("/repo/*")));
        assert!(!p("/repo/agent9").covers(&p("/repo/agent9/etc")));
        assert!(p("/repo/**").covers(&p("/repo/agent9/etc")));
        assert!(!p("/repo/agent9").covers(&p("/repo/agent9/**")));
        // '*' matches exactly one segment, so it cannot cover a deeper
        // '**' child.
        assert!(!p("/repo/*").covers(&p("/repo/agent9/**")));
        assert!(p("/repo/**").covers(&p("/repo/agent9/**")));
        assert!(!p("/repo/*").covers(&p("/other/*")));
    }

    #[test]
    fn single_segment_wildcard_does_not_cover_recursive_wildcard() {
        assert!(!p("/repo/*").covers(&p("/repo/**")));
        assert!(p("/repo/**").covers(&p("/repo/**")));
        assert!(!p("/repo/*").matches("/repo/a/b"));
        assert!(p("/repo/**").matches("/repo/a/b"));
    }

    #[test]
    fn recursive_wildcard_accepts_zero_segments() {
        assert_eq!(
            (
                p("/repo/**").matches("/repo"),
                p("/repo/**").covers(&p("/repo"))
            ),
            (true, true)
        );
    }

    #[test]
    fn nonterminal_recursive_wildcard_does_not_cover_sibling_branch() {
        let parent = p("/repo/**/admin/**");
        let child = p("/repo/**/settings/**");
        assert_eq!(
            (
                child.matches("/repo/settings"),
                parent.matches("/repo/settings"),
                parent.covers(&child)
            ),
            (true, false, false)
        );
        assert!(!p("/repo/**").covers(&p("/repo/**/settings/**")));
        assert!(child.covers(&child));
        assert!(p("/repo/**").covers(&p("/repo/agent9/**")));
    }

    #[test]
    fn malformed_patterns() {
        assert!(ResourcePattern::parse("repo/x").is_err());
        assert!(ResourcePattern::parse("/repo//x").is_err());
        assert!(ResourcePattern::parse("/repo/").is_err());
        assert!(ResourcePattern::parse("/").is_err());
    }
}
