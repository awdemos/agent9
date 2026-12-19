//! Core identifiers, protocol paths, rights, and capability descriptors.
//!
//! Nothing in this crate performs I/O or holds authority; it is the shared
//! vocabulary for the whole runtime (DESIGN.md section 2).

mod ids;
mod path;
mod pattern;

pub use ids::{
    ApprovalId, ArtifactId, CapabilityId, GrantId, IdAllocator, IdGen, IdGenError, InvocationId,
    PrincipalId, ResourceId, TargetId, TaskId,
};
pub use path::{AgentPath, PathError};
pub use pattern::ResourcePattern;

use schemars::Schema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::SystemTime;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub struct Rights: u32 {
        const READ     = 0b0000_0001;
        const WRITE    = 0b0000_0010;
        const INVOKE   = 0b0000_0100;
        const DELEGATE = 0b0000_1000;
        const MOUNT    = 0b0001_0000;
    }
}

/// Money is integer micro-units. Never floats (billing totals must be exact).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Money {
    pub micros: u64,
}

impl Money {
    pub const ZERO: Money = Money { micros: 0 };

    pub fn from_dollars(dollars: u64) -> Money {
        Money {
            micros: dollars.saturating_mul(1_000_000),
        }
    }

    pub fn checked_add(self, other: Money) -> Option<Money> {
        self.micros
            .checked_add(other.micros)
            .map(|micros| Money { micros })
    }

    pub fn checked_sub(self, other: Money) -> Option<Money> {
        self.micros
            .checked_sub(other.micros)
            .map(|micros| Money { micros })
    }
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Note: the currency symbol is pushed separately; some tooling on
        // this host mangles `$` inside format strings.
        f.write_str("$")?;
        write!(
            f,
            "{}.{:06}",
            self.micros / 1_000_000,
            self.micros % 1_000_000
        )
    }
}

/// Limits attached to a grant. All fields can only ever narrow what the
/// parent granted; delegation enforces this (DESIGN.md section 4).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantLimits {
    pub expires_at: SystemTime,
    pub max_calls: Option<u64>,
    pub max_cost: Option<Money>,
    pub max_delegation_depth: u8,

    /// Can narrow otherwise-valid arguments, e.g.
    /// `{"properties": {"environment": {"const": "staging"}}}`.
    pub argument_schema: Option<Schema>,

    /// Repository paths, network destinations, confidentiality labels, etc.
    pub scopes: Vec<ResourcePattern>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ApprovalRequirement {
    Never,
    Always,
    WhenDestructive,
    WhenCostExceeds,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum IdempotencySemantics {
    /// Repeated calls are distinct invocations.
    None,
    /// Caller must supply an `idempotency_key` argument; the broker rejects
    /// duplicates for the life of the grant.
    KeyRequired,
}

/// Policy metadata describing what a capability does. This is NOT proof the
/// provider is safe; isolation is enforced at execution time (section 6).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EffectSpec {
    pub mutates_state: bool,
    pub external_side_effects: bool,
    pub potentially_irreversible: bool,
    pub declared_write_scopes: Vec<ResourcePattern>,
    /// Capability that can undo this effect, if any.
    pub compensation: Option<CapabilityId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Descriptor {
    pub id: CapabilityId,
    pub version: String,
    pub input_schema: Schema,
    pub output_schema: Schema,
    pub effects: EffectSpec,
    pub approval: ApprovalRequirement,
    pub idempotency: IdempotencySemantics,
    /// Fixed cost charged per successful invocation (micro-units). Used for
    /// atomic budget reservation; providers may report actuals via events.
    pub declared_cost: Money,
}

/// Explicit terminal states for an invocation (section 6). `Unknown` is a
/// first-class state: distributed invocation cannot promise exactly-once.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TerminalState {
    Succeeded,
    Failed,
    Cancelled,
    Compensated,
    CompensationFailed,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn money_arithmetic_is_exact_and_checked() {
        let a = Money::from_dollars(5);
        let b = Money::from_dollars(2);
        assert_eq!(a.checked_sub(b), Some(Money::from_dollars(3)));
        assert_eq!(b.checked_sub(a), None);
        assert_eq!(a.checked_add(b), Some(Money::from_dollars(7)));
    }

    #[test]
    fn money_display() {
        assert_eq!(Money::from_dollars(3).to_string(), "$3.000000");
    }
}
