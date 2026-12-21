#[cfg(feature = "test-util")]
use agent9_broker::{Broker, ChildMount, ControlPlane};
#[cfg(feature = "test-util")]
use agent9_capability::{CallContext, CallError, Capability, Output};
#[cfg(feature = "test-util")]
use agent9_grant::{DelegationRequest, in_seconds};
#[cfg(feature = "test-util")]
use agent9_namespace::NamespaceBuilder;
#[cfg(feature = "test-util")]
use agent9_store::SqliteStore;
#[cfg(feature = "test-util")]
use agent9_types::{
    AgentPath, ApprovalRequirement, CapabilityId, Descriptor, GrantLimits, IdempotencySemantics,
    Money, PrincipalId, Rights, TaskId,
};
#[cfg(feature = "test-util")]
use serde_json::Value;
#[cfg(feature = "test-util")]
use std::path::PathBuf;
#[cfg(feature = "test-util")]
use std::sync::Arc;

#[cfg(feature = "test-util")]
struct CrashProvider {
    descriptor: Arc<Descriptor>,
    output: Option<PathBuf>,
}

#[cfg(feature = "test-util")]
impl CrashProvider {
    fn new(capability: CapabilityId, output: Option<PathBuf>) -> Self {
        Self {
            descriptor: Arc::new(Descriptor {
                id: capability,
                version: "1.0.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Never,
                idempotency: IdempotencySemantics::KeyRequired,
                declared_cost: Money::from_dollars(1),
            }),
            output,
        }
    }
}

#[cfg(feature = "test-util")]
#[async_trait::async_trait]
impl Capability for CrashProvider {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, _args: Value, _cx: CallContext) -> Result<Output, CallError> {
        if let Some(path) = &self.output {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap();
            use std::io::Write;
            writeln!(file, "provider side effect").unwrap();
        }
        if std::env::var("AGENT9_CRASH_AFTER").as_deref() == Ok("provider") {
            std::process::exit(86);
        }
        Ok(Output {
            value: serde_json::json!({"source": "persistence-crash"}),
            artifacts: vec![],
            cost: Money::from_dollars(2),
        })
    }
}

#[cfg(feature = "test-util")]
#[tokio::main]
async fn main() {
    let mut arguments = std::env::args().skip(1);
    let database = PathBuf::from(arguments.next().expect("database path argument"));
    let stage = arguments.next().expect("crash stage argument");
    let output = arguments
        .next()
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("AGENT9_PROVIDER_OUTPUT").map(PathBuf::from));
    assert!(arguments.next().is_none(), "unexpected extra argument");
    assert_eq!(
        std::env::var("AGENT9_CRASH_AFTER").expect("crash stage environment"),
        stage
    );

    let store = SqliteStore::open(database).unwrap();
    let broker = Arc::new(Broker::recover(store).unwrap());
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(CrashProvider::new(capability, output)))
        .unwrap();
    let control = ControlPlane::new(&broker);
    let deriving = stage.starts_with("derivation-");
    let grant = control
        .issue_grant(
            PrincipalId::new(1),
            if deriving {
                Rights::INVOKE | Rights::DELEGATE | Rights::MOUNT
            } else {
                Rights::INVOKE
            },
            GrantLimits {
                expires_at: in_seconds(3600),
                max_calls: Some(10),
                max_cost: Some(Money::from_dollars(10)),
                max_delegation_depth: u8::from(deriving),
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    if deriving {
        let first_path = AgentPath::parse("/task/tools/first").unwrap();
        let second_path = AgentPath::parse("/task/tools/second").unwrap();
        let first = control
            .issue_cap(target, grant.clone(), TaskId::new(1))
            .unwrap();
        let second = control.issue_cap(target, grant, TaskId::new(1)).unwrap();
        let parent = NamespaceBuilder::new(TaskId::new(1), None)
            .mount_capability(first_path.as_str(), first)
            .unwrap()
            .mount_capability(second_path.as_str(), second)
            .unwrap()
            .build();
        let delegation = DelegationRequest {
            principal: PrincipalId::new(2),
            rights: Rights::INVOKE,
            expires_at: in_seconds(1800),
            ..Default::default()
        };
        control
            .derive_namespace(
                &parent,
                TaskId::new(2),
                &[
                    ChildMount {
                        path: first_path,
                        delegation: delegation.clone(),
                    },
                    ChildMount {
                        path: second_path,
                        delegation,
                    },
                ],
            )
            .unwrap();
        return;
    }
    let cap = control.issue_cap(target, grant, TaskId::new(1)).unwrap();
    broker
        .invoke(
            cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({
                "idempotency_key": "crash-key",
                "request": stage,
            }),
        )
        .await
        .unwrap();
}

#[cfg(not(feature = "test-util"))]
fn main() {}
