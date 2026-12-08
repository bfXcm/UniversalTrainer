//! Restricted adapter contract for a pinned Cheat Engine runtime.
//!
//! The legacy Lua adapter remains research-only. The typed bridge client and
//! facade below are explicit so the UI cannot pass arbitrary Lua from UI.

mod bridge;
mod protocol;
mod typed;

pub use bridge::*;
pub use protocol::{LuaArgument, LuaPipeClient, LuaResult, ProtocolError};
pub use typed::{TypedBridgeClient, TypedBridgeError};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use trainer_core::{NextScanFilter, ProcessId, ScanProgress, ScanRequest, ScanResult, ValueType};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CeRuntimeProvenance {
    pub version: String,
    pub sha256: String,
    pub source_commit: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CeCommand {
    Attach {
        pid: ProcessId,
    },
    FirstScan(ScanRequest),
    NextScan {
        filter: NextScanFilter,
        value: Option<String>,
        value2: Option<String>,
    },
    GetProgress,
    GetResults {
        offset: u64,
        limit: u32,
    },
    Read {
        address: u64,
        value_type: ValueType,
    },
    Write {
        address: u64,
        value_type: ValueType,
        value: String,
    },
    CancelScan,
    NewScan,
    Shutdown,
}

impl CeCommand {
    /// Stable command names used by the typed bridge.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Attach { .. } => "attach",
            Self::FirstScan(_) => "first_scan",
            Self::NextScan { .. } => "next_scan",
            Self::GetProgress => "get_progress",
            Self::GetResults { .. } => "get_results",
            Self::Read { .. } => "read",
            Self::Write { .. } => "write",
            Self::CancelScan => "cancel_scan",
            Self::NewScan => "new_scan",
            Self::Shutdown => "shutdown",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CeResponse {
    Ack,
    Progress(ScanProgress),
    Results { total: u64, items: Vec<ScanResult> },
    Value(String),
}

#[derive(Debug, Error)]
pub enum CeBackendError {
    #[error("runtime provenance is missing")]
    MissingRuntimeProvenance,
    #[error("runtime is not approved for research use")]
    RuntimeNotApproved,
    #[error("command is not allowed: {0}")]
    CommandNotAllowed(&'static str),
    #[error("IPC is not implemented")]
    IpcNotImplemented,
    #[error("typed bridge error: {0}")]
    TypedBridge(#[from] TypedBridgeError),
}

/// CE backend provenance gate.
///
/// The legacy execute method stays inert. execute_typed is the only execution
/// path and still requires approved research provenance; packaging remains
/// blocked by the separate CE license review.
#[derive(Clone, Debug)]
pub struct CeBackend {
    provenance: Option<CeRuntimeProvenance>,
}

impl CeBackend {
    pub const fn research_unconfigured() -> Self {
        Self { provenance: None }
    }

    pub const fn with_provenance(provenance: CeRuntimeProvenance) -> Self {
        Self {
            provenance: Some(provenance),
        }
    }

    pub fn provenance(&self) -> Result<&CeRuntimeProvenance, CeBackendError> {
        self.provenance
            .as_ref()
            .ok_or(CeBackendError::MissingRuntimeProvenance)
    }

    pub fn execute(&self, _command: CeCommand) -> Result<CeResponse, CeBackendError> {
        let _ = self.provenance()?;
        Err(CeBackendError::IpcNotImplemented)
    }

    pub fn execute_typed<T: std::io::Read + std::io::Write>(
        &self,
        client: &mut TypedBridgeClient<T>,
        command: CeCommand,
    ) -> Result<CeResponse, CeBackendError> {
        self.approved_provenance()?;
        match command {
            CeCommand::Attach { pid } => {
                client.attach(pid)?;
                Ok(CeResponse::Ack)
            }
            CeCommand::FirstScan(request) => {
                client.first_scan(&request)?;
                Ok(CeResponse::Ack)
            }
            CeCommand::NextScan {
                filter,
                value,
                value2,
            } => {
                if value2.is_some() {
                    return Err(CeBackendError::CommandNotAllowed(
                        "typed next_scan range value2",
                    ));
                }
                client.next_scan(filter, value.as_deref())?;
                Ok(CeResponse::Ack)
            }
            CeCommand::GetProgress => {
                let progress = client.progress()?;
                Ok(CeResponse::Progress(ScanProgress {
                    total_addresses: progress.total_addresses,
                    scanned_addresses: progress.scanned_addresses,
                    results_found: progress.results_found,
                }))
            }
            CeCommand::GetResults { offset, limit } => {
                let results = client.results(offset, limit)?;
                Ok(CeResponse::Results {
                    total: results.total,
                    items: results
                        .items
                        .into_iter()
                        .map(|item| ScanResult {
                            address: item.address,
                            value: item.value,
                        })
                        .collect(),
                })
            }
            CeCommand::Read {
                address,
                value_type,
            } => Ok(CeResponse::Value(client.read_value(address, value_type)?)),
            CeCommand::Write {
                address,
                value_type,
                value,
            } => {
                client.write_value(address, value_type, &value)?;
                Ok(CeResponse::Ack)
            }
            CeCommand::CancelScan => {
                client.cancel_scan()?;
                Ok(CeResponse::Ack)
            }
            CeCommand::NewScan => {
                client.new_scan()?;
                Ok(CeResponse::Ack)
            }
            CeCommand::Shutdown => {
                client.shutdown()?;
                Ok(CeResponse::Ack)
            }
        }
    }

    fn approved_provenance(&self) -> Result<&CeRuntimeProvenance, CeBackendError> {
        let provenance = self.provenance()?;
        if provenance.version != "7.5"
            || provenance.source_commit.as_deref()
                != Some("59930b596dabbd83e37191e4a58e72f09a9beb75")
            || provenance.sha256.is_empty()
        {
            return Err(CeBackendError::RuntimeNotApproved);
        }
        Ok(provenance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_surface_is_typed_and_bounded() {
        let command = CeCommand::CancelScan;
        assert_eq!(command.name(), "cancel_scan");
        assert!(!command.name().contains("lua"));
    }

    #[test]
    fn unconfigured_backend_fails_closed() {
        let backend = CeBackend::research_unconfigured();
        assert!(matches!(
            backend.provenance(),
            Err(CeBackendError::MissingRuntimeProvenance)
        ));
    }
}
