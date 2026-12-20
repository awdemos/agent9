//! Capability traits and the typed-provider adapter (DESIGN.md section 2).
//!
//! The dynamic `Capability` trait is the broker's wire-format boundary.
//! Typed providers implement `TypedCapability`; `TypedAdapter` erases them
//! with schemars-generated schemas, jsonschema validation, and serde
//! conversion at the edge.

use agent9_event::ArtifactStore;
use agent9_types::{ArtifactId, Descriptor, InvocationId, Money, TaskId};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum CallError {
    #[error("argument validation failed: {0}")]
    Validation(String),
    #[error("grant constraint violated: {0}")]
    Constraint(String),
    #[error("denied: {0}")]
    Denied(String),
    #[error("budget exceeded")]
    Budget,
    #[error("approval required for this request")]
    ApprovalRequired,
    #[error("idempotency key already used for this grant")]
    DuplicateKey,
    #[error("deadline exceeded")]
    Deadline,
    #[error("cancelled")]
    Cancelled,
    #[error("provider failed: {0}")]
    Provider(String),
    /// The provider may or may not have committed the side effect.
    #[error("outcome unknown: {0}")]
    Unknown(String),
}

/// Providers report progress through this sink; they cannot forge broker
/// lifecycle events. The broker drains it into the event log.
pub type ProgressSink = mpsc::UnboundedSender<ProgressNote>;

#[derive(Clone, Debug)]
pub struct ProgressNote {
    pub invocation: InvocationId,
    pub note: String,
}

#[derive(Debug, Default)]
struct ArtifactLedger {
    written: Vec<ArtifactId>,
    closed: bool,
}

/// Scoped to a single invocation; not a general artifact-store credential.
#[derive(Clone)]
pub struct ScopedArtifactWriter {
    store: Arc<ArtifactStore>,
    invocation: InvocationId,
    ledger: Arc<Mutex<ArtifactLedger>>,
}

impl ScopedArtifactWriter {
    pub fn new(store: Arc<ArtifactStore>, invocation: InvocationId) -> ScopedArtifactWriter {
        ScopedArtifactWriter {
            store,
            invocation,
            ledger: Arc::new(Mutex::new(ArtifactLedger::default())),
        }
    }

    pub fn invocation(&self) -> InvocationId {
        self.invocation
    }

    pub fn put(&self, bytes: Vec<u8>) -> Result<ArtifactId, CallError> {
        let mut ledger = self.ledger.lock().expect("artifact ledger poisoned");
        if ledger.closed {
            return Err(CallError::Unknown("artifact writer is closed".into()));
        }
        let id = self
            .store
            .put(bytes)
            .map_err(|e| CallError::Provider(e.to_string()))?;
        if !ledger.written.contains(&id) {
            ledger.written.push(id);
        }
        Ok(id)
    }

    pub fn written(&self) -> Vec<ArtifactId> {
        self.ledger
            .lock()
            .expect("artifact ledger poisoned")
            .written
            .clone()
    }

    pub fn close(&self) {
        self.ledger.lock().expect("artifact ledger poisoned").closed = true;
    }
}

#[derive(Clone)]
pub struct CallContext {
    pub task_id: TaskId,
    pub invocation_id: InvocationId,
    pub deadline: tokio::time::Instant,
    pub cancellation: CancellationToken,
    pub artifacts: ScopedArtifactWriter,
    pub progress: ProgressSink,
}

impl CallContext {
    pub fn note(&self, note: impl Into<String>) {
        let _ = self.progress.send(ProgressNote {
            invocation: self.invocation_id,
            note: note.into(),
        });
    }
}

#[derive(Clone, Debug)]
pub struct Output {
    pub value: Value,
    pub artifacts: Vec<ArtifactId>,
    /// Actual cost reported by the provider (settled against the grant).
    pub cost: Money,
}

/// The dynamic boundary. The broker maps its private `TargetId` to one of
/// these; a `Cap` never exposes the object itself.
#[async_trait]
pub trait Capability: Send + Sync + 'static {
    fn descriptor(&self) -> Arc<Descriptor>;

    async fn invoke(&self, args: Value, cx: CallContext) -> Result<Output, CallError>;
}

/// Provider-facing metadata for typed implementations.
#[derive(Clone, Debug)]
pub struct CapabilityMetadata {
    pub version: String,
    pub effects: agent9_types::EffectSpec,
    pub approval: agent9_types::ApprovalRequirement,
    pub idempotency: agent9_types::IdempotencySemantics,
    pub declared_cost: Money,
}

#[async_trait]
pub trait TypedCapability: Send + Sync + 'static {
    type Input: DeserializeOwned + JsonSchema + Send;
    type Output: Serialize + JsonSchema + Send;

    fn metadata() -> CapabilityMetadata;

    async fn call(&self, input: Self::Input, cx: &CallContext) -> Result<Self::Output, CallError>;
}

/// Erases a typed capability into the dynamic `Capability` trait:
/// schemas from schemars, validation with jsonschema, conversion with serde.
pub struct TypedAdapter<T: TypedCapability> {
    id: agent9_types::CapabilityId,
    inner: T,
    descriptor: Arc<Descriptor>,
}

impl<T: TypedCapability> TypedAdapter<T> {
    pub fn id(&self) -> agent9_types::CapabilityId {
        self.id
    }

    pub fn new(id: agent9_types::CapabilityId, inner: T) -> Self {
        let meta = T::metadata();
        let input_schema = schemars::schema_for!(T::Input);
        let output_schema = schemars::schema_for!(T::Output);
        let descriptor = Arc::new(Descriptor {
            id,
            version: meta.version,
            input_schema,
            output_schema,
            effects: meta.effects,
            approval: meta.approval,
            idempotency: meta.idempotency,
            declared_cost: meta.declared_cost,
        });
        TypedAdapter {
            id,
            inner,
            descriptor,
        }
    }

    pub fn validate_input(&self, args: &Value) -> Result<(), CallError> {
        validate_against(&self.descriptor.input_schema, args)
    }

    pub fn validate_output(&self, value: &Value) -> Result<(), CallError> {
        validate_against(&self.descriptor.output_schema, value)
    }
}

fn validate_against(schema: &schemars::Schema, value: &Value) -> Result<(), CallError> {
    if jsonschema::is_valid(schema.as_value(), value) {
        Ok(())
    } else {
        Err(CallError::Validation(
            "instance does not match schema".into(),
        ))
    }
}

#[async_trait]
impl<T: TypedCapability> Capability for TypedAdapter<T> {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, args: Value, cx: CallContext) -> Result<Output, CallError> {
        self.validate_input(&args)?;
        let input: T::Input =
            serde_json::from_value(args).map_err(|e| CallError::Validation(e.to_string()))?;
        let out = self.inner.call(input, &cx).await?;
        let value = serde_json::to_value(&out)
            .map_err(|e| CallError::Unknown(format!("output serialization: {e}")))?;
        self.validate_output(&value)
            .map_err(|e| CallError::Unknown(format!("output schema validation: {e}")))?;
        Ok(Output {
            value,
            artifacts: cx.artifacts.written(),
            cost: self.descriptor.declared_cost,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(JsonSchema, Serialize, serde::Deserialize)]
    struct EchoIn {
        message: String,
    }

    #[derive(JsonSchema, Serialize)]
    struct EchoOut {
        echoed: String,
    }

    struct Echo;

    #[async_trait]
    impl TypedCapability for Echo {
        type Input = EchoIn;
        type Output = EchoOut;

        fn metadata() -> CapabilityMetadata {
            CapabilityMetadata {
                version: "0.1.0".into(),
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }
        }

        async fn call(&self, input: EchoIn, _cx: &CallContext) -> Result<EchoOut, CallError> {
            Ok(EchoOut {
                echoed: input.message,
            })
        }
    }

    fn test_cx() -> CallContext {
        CallContext {
            task_id: TaskId::new(0),
            invocation_id: InvocationId::new(0),
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            cancellation: CancellationToken::new(),
            artifacts: ScopedArtifactWriter::new(ArtifactStore::new(), InvocationId::new(0)),
            progress: mpsc::unbounded_channel().0,
        }
    }

    #[tokio::test]
    async fn adapter_roundtrips_and_validates() {
        let adapter = TypedAdapter::new(agent9_types::CapabilityId::new(1), Echo);
        let out = adapter
            .invoke(serde_json::json!({"message": "hi"}), test_cx())
            .await
            .unwrap();
        assert_eq!(out.value["echoed"], "hi");

        // Missing required field fails schema validation before deserialization.
        let err = adapter
            .invoke(serde_json::json!({}), test_cx())
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Validation(_)), "{err}");
    }

    struct ArtifactWriter;

    #[async_trait]
    impl TypedCapability for ArtifactWriter {
        type Input = EchoIn;
        type Output = EchoOut;

        fn metadata() -> CapabilityMetadata {
            CapabilityMetadata {
                version: "0.1.0".into(),
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }
        }

        async fn call(&self, input: EchoIn, cx: &CallContext) -> Result<EchoOut, CallError> {
            let repeated = cx.artifacts.put(b"repeated".to_vec())?;
            assert_eq!(repeated, cx.artifacts.put(b"repeated".to_vec())?);
            cx.artifacts.put(b"distinct".to_vec())?;
            Ok(EchoOut {
                echoed: input.message,
            })
        }
    }

    #[tokio::test]
    async fn typed_adapter_preserves_artifacts() {
        let adapter = TypedAdapter::new(agent9_types::CapabilityId::new(2), ArtifactWriter);
        let cx = test_cx();
        let artifacts = cx.artifacts.store.clone();
        let out = adapter
            .invoke(serde_json::json!({"message": "artifacts"}), cx)
            .await
            .unwrap();

        assert_eq!(out.artifacts.len(), 2);
        assert_eq!(artifacts.get(out.artifacts[0]).unwrap(), b"repeated");
        assert_eq!(artifacts.get(out.artifacts[1]).unwrap(), b"distinct");
    }

    #[derive(JsonSchema)]
    struct SerializationFailure {
        #[allow(dead_code)]
        value: String,
    }

    impl Serialize for SerializationFailure {
        fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("injected serialization failure"))
        }
    }

    struct SerializationFailureProvider;

    #[async_trait]
    impl TypedCapability for SerializationFailureProvider {
        type Input = EchoIn;
        type Output = SerializationFailure;

        fn metadata() -> CapabilityMetadata {
            ArtifactWriter::metadata()
        }

        async fn call(
            &self,
            _input: EchoIn,
            _cx: &CallContext,
        ) -> Result<SerializationFailure, CallError> {
            Ok(SerializationFailure {
                value: "unserializable".into(),
            })
        }
    }

    #[derive(JsonSchema, Serialize)]
    struct SchemaFailure {
        #[schemars(length(min = 3))]
        echoed: String,
    }

    struct SchemaFailureProvider;

    #[async_trait]
    impl TypedCapability for SchemaFailureProvider {
        type Input = EchoIn;
        type Output = SchemaFailure;

        fn metadata() -> CapabilityMetadata {
            ArtifactWriter::metadata()
        }

        async fn call(
            &self,
            _input: EchoIn,
            _cx: &CallContext,
        ) -> Result<SchemaFailure, CallError> {
            Ok(SchemaFailure { echoed: "x".into() })
        }
    }

    #[tokio::test]
    async fn typed_output_serialization_failure_is_unknown() {
        let serialization = TypedAdapter::new(
            agent9_types::CapabilityId::new(3),
            SerializationFailureProvider,
        )
        .invoke(serde_json::json!({"message": "serialization"}), test_cx())
        .await
        .unwrap_err();
        assert!(
            matches!(serialization, CallError::Unknown(ref message) if message.contains("output serialization")),
            "{serialization}"
        );
    }

    #[tokio::test]
    async fn typed_output_schema_failure_is_unknown() {
        let schema = TypedAdapter::new(agent9_types::CapabilityId::new(4), SchemaFailureProvider)
            .invoke(serde_json::json!({"message": "schema"}), test_cx())
            .await
            .unwrap_err();
        assert!(matches!(schema, CallError::Unknown(_)), "{schema}");
    }
}
