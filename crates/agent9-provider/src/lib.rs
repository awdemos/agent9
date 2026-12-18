//! In-process providers for the first vertical slice (DESIGN.md section 8,
//! item 1: native sandboxed providers come later; these stand in for
//! compilers, tests, and reviewers in tests and the demo daemon).

use agent9_capability::{
    CallContext, CallError, CapabilityMetadata, TypedAdapter, TypedCapability,
};
use agent9_types::{ApprovalRequirement, CapabilityId, EffectSpec, IdempotencySemantics, Money};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// Pure echo: the hello-world capability.
#[derive(Default)]
pub struct Echo;

#[derive(JsonSchema, Deserialize, Serialize)]
pub struct EchoIn {
    pub message: String,
}

#[derive(JsonSchema, Serialize)]
pub struct EchoOut {
    pub echoed: String,
}

#[async_trait]
impl TypedCapability for Echo {
    type Input = EchoIn;
    type Output = EchoOut;

    fn metadata() -> CapabilityMetadata {
        CapabilityMetadata {
            version: "0.1.0".into(),
            effects: EffectSpec::default(),
            approval: ApprovalRequirement::Never,
            idempotency: IdempotencySemantics::None,
            declared_cost: Money::ZERO,
        }
    }

    async fn call(&self, input: EchoIn, _cx: &CallContext) -> Result<EchoOut, CallError> {
        Ok(EchoOut {
            echoed: input.message,
        })
    }
}

/// A deployment-shaped capability: destructive, approval-gated,
/// idempotency-keyed. Used by the security tests.
#[derive(Default)]
pub struct Deploy;

#[derive(JsonSchema, Deserialize, Serialize)]
pub struct DeployIn {
    pub application: String,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(JsonSchema, Serialize)]
pub struct DeployOut {
    pub deployed: String,
    pub revision: String,
}

#[async_trait]
impl TypedCapability for Deploy {
    type Input = DeployIn;
    type Output = DeployOut;

    fn metadata() -> CapabilityMetadata {
        CapabilityMetadata {
            version: "0.1.0".into(),
            effects: EffectSpec {
                mutates_state: true,
                external_side_effects: true,
                potentially_irreversible: true,
                declared_write_scopes: vec![],
                compensation: None,
            },
            approval: ApprovalRequirement::WhenDestructive,
            idempotency: IdempotencySemantics::KeyRequired,
            declared_cost: Money::ZERO,
        }
    }

    async fn call(&self, input: DeployIn, _cx: &CallContext) -> Result<DeployOut, CallError> {
        Ok(DeployOut {
            deployed: input.application,
            revision: format!("rev-{}", input.environment),
        })
    }
}

/// Sleeps for a long time; used to exercise cancellation and deadlines.
#[derive(Default)]
pub struct Slow;

#[derive(JsonSchema, Deserialize, Serialize)]
pub struct SlowIn {
    #[serde(default)]
    pub millis: u64,
}

#[derive(JsonSchema, Serialize)]
pub struct SlowOut {
    pub slept_ms: u64,
}

#[async_trait]
impl TypedCapability for Slow {
    type Input = SlowIn;
    type Output = SlowOut;

    fn metadata() -> CapabilityMetadata {
        CapabilityMetadata {
            version: "0.1.0".into(),
            effects: EffectSpec::default(),
            approval: ApprovalRequirement::Never,
            idempotency: IdempotencySemantics::None,
            declared_cost: Money::ZERO,
        }
    }

    async fn call(&self, input: SlowIn, cx: &CallContext) -> Result<SlowOut, CallError> {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(input.millis)) => {}
            _ = cx.cancellation.cancelled() => return Err(CallError::Cancelled),
        }
        Ok(SlowOut {
            slept_ms: input.millis,
        })
    }
}

/// Panics mid-call; the broker must record `Unknown`, not `Failed`.
#[derive(Default)]
pub struct Boom;

#[derive(JsonSchema, Deserialize, Serialize)]
pub struct BoomIn {}

#[derive(JsonSchema, Serialize)]
pub struct BoomOut {}

#[async_trait]
impl TypedCapability for Boom {
    type Input = BoomIn;
    type Output = BoomOut;

    fn metadata() -> CapabilityMetadata {
        CapabilityMetadata {
            version: "0.1.0".into(),
            effects: EffectSpec {
                mutates_state: true,
                external_side_effects: true,
                ..Default::default()
            },
            approval: ApprovalRequirement::Never,
            idempotency: IdempotencySemantics::None,
            declared_cost: Money::ZERO,
        }
    }

    async fn call(&self, _input: BoomIn, _cx: &CallContext) -> Result<BoomOut, CallError> {
        panic!("provider exploded after committing a partial side effect");
    }
}

pub fn echo(id: CapabilityId) -> Arc<dyn agent9_capability::Capability> {
    Arc::new(TypedAdapter::new(id, Echo))
}
pub fn deploy(id: CapabilityId) -> Arc<dyn agent9_capability::Capability> {
    Arc::new(TypedAdapter::new(id, Deploy))
}
pub fn slow(id: CapabilityId) -> Arc<dyn agent9_capability::Capability> {
    Arc::new(TypedAdapter::new(id, Slow))
}
pub fn boom(id: CapabilityId) -> Arc<dyn agent9_capability::Capability> {
    Arc::new(TypedAdapter::new(id, Boom))
}

/// Helper for tests: a valid empty args value for `BoomIn`.
#[allow(dead_code)]
pub fn boom_args() -> Value {
    serde_json::json!({})
}
