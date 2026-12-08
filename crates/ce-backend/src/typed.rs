//! Typed, allow-listed client for the CE 7.5 worker bridge.
//!
//! The client never accepts Lua source or a caller-selected function name.
//! Callers must authenticate with the launch-scoped secret before any other
//! command is sent, and every response is matched to the request id that
//! produced it.

use std::io::{Read, Write};

use thiserror::Error;
use trainer_core::{NextScanFilter, ProcessId, ScanMode, ScanRequest, ValueType};

use crate::bridge::{
    AttachRequest, BridgeCommand, BridgeFrameError, BridgeStatus, FirstScanRequest,
    GetResultsRequest, HelloRequest, HelloResponse, ProgressPayload, ReadRequest, RequestFrame,
    ResultsPayload, ValuePayload, WriteRequest, decode_string_payload, read_response,
    write_request,
};

#[cfg(windows)]
use std::fs::{File, OpenOptions};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
#[cfg(windows)]
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
#[cfg(windows)]
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

const MAX_PIPE_NAME_BYTES: usize = 128;
const MAX_USERMODE_ADDRESS: u64 = 0x7FFF_FFFF_FFFF;

#[derive(Debug, Error)]
pub enum TypedBridgeError {
    #[error("invalid bridge pipe name")]
    InvalidPipeName,
    #[error("bridge hello is required before this command")]
    HelloRequired,
    #[error("bridge request id space is exhausted")]
    RequestIdExhausted,
    #[error("bridge response request id mismatch: expected {expected}, got {actual}")]
    RequestIdMismatch { expected: u64, actual: u64 },
    #[error("bridge returned status {status:?}: {message}")]
    Remote {
        status: BridgeStatus,
        message: String,
    },
    #[error("bridge frame error: {0}")]
    Frame(#[source] BridgeFrameError),
    #[error("invalid bridge response payload: {0}")]
    InvalidResponsePayload(#[source] BridgeFrameError),
    #[error("invalid typed bridge request: {0}")]
    InvalidRequest(&'static str),
    #[cfg(windows)]
    #[error("bridge security inspection failed: {0}")]
    SecurityInspection(String),
    #[error("bridge returned value type {actual:?}, expected {expected:?}")]
    ValueTypeMismatch {
        expected: ValueType,
        actual: ValueType,
    },
    #[error("bridge returned {returned} result items for a page of {requested}")]
    ResultPageTooLarge { requested: u32, returned: usize },
    #[cfg(windows)]
    #[error("bridge pipe I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub struct TypedBridgeClient<T> {
    io: T,
    session_secret: [u8; crate::bridge::SESSION_SECRET_LEN],
    next_request_id: u64,
    authenticated: bool,
    active_value_type: Option<ValueType>,
}

impl<T> TypedBridgeClient<T> {
    pub fn new(io: T, session_secret: [u8; crate::bridge::SESSION_SECRET_LEN]) -> Self {
        Self {
            io,
            session_secret,
            next_request_id: 1,
            authenticated: false,
            active_value_type: None,
        }
    }

    pub fn into_inner(self) -> T {
        self.io
    }
}

#[cfg(windows)]
impl TypedBridgeClient<File> {
    /// Connects to a pipe whose name came from the trusted CE launch flow.
    ///
    /// This function does not discover pipe names and does not fall back to
    /// the legacy Lua server.
    pub fn connect(
        pipe_name: &str,
        session_secret: [u8; crate::bridge::SESSION_SECRET_LEN],
    ) -> Result<Self, TypedBridgeError> {
        validate_pipe_name(pipe_name)?;
        let path = format!(r"\\.\pipe\{pipe_name}");
        let io = OpenOptions::new()
            .read(true)
            .write(true)
            .open(Path::new(&path))?;
        Ok(Self::new(io, session_secret))
    }

    pub fn pipe_security_sddl(&self) -> Result<String, TypedBridgeError> {
        let handle = HANDLE(self.io.as_raw_handle());
        let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        let status = unsafe {
            // SAFETY: the handle belongs to this client and remains valid for
            // the duration of the read-only security query.
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut descriptor),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(TypedBridgeError::SecurityInspection(format!(
                "GetSecurityInfo failed with {}",
                status.0
            )));
        }
        if descriptor.is_invalid() {
            return Err(TypedBridgeError::SecurityInspection(
                "GetSecurityInfo returned an empty descriptor".to_owned(),
            ));
        }

        let mut sddl_pointer = windows::core::PWSTR(std::ptr::null_mut());
        let mut sddl_length = 0_u32;
        let converted = unsafe {
            // SAFETY: descriptor was allocated by GetSecurityInfo, the
            // output pointers are writable locals, and the requested revision
            // and information class are fixed constants.
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_pointer,
                Some(&mut sddl_length),
            )
        };
        let result = match converted {
            Ok(()) => {
                let characters = unsafe {
                    // SAFETY: the conversion API returned a pointer to at
                    // least sddl_length UTF-16 code units.
                    std::slice::from_raw_parts(sddl_pointer.0, sddl_length as usize)
                };
                Ok(String::from_utf16_lossy(characters)
                    .trim_end_matches('\0')
                    .to_owned())
            }
            Err(error) => Err(TypedBridgeError::SecurityInspection(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed: {error}"
            ))),
        };
        unsafe {
            // SAFETY: both pointers are buffers allocated by the Windows
            // security APIs and are released exactly once.
            let _ = LocalFree(Some(HLOCAL(sddl_pointer.0.cast())));
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        result
    }
}

impl<T: Read + Write> TypedBridgeClient<T> {
    pub fn hello(&mut self) -> Result<HelloResponse, TypedBridgeError> {
        let payload = self.request(
            BridgeCommand::Hello,
            HelloRequest {
                session_secret: self.session_secret,
            }
            .encode(),
        )?;
        let response = HelloResponse::decode(&payload).map_err(invalid_response_payload)?;
        self.authenticated = true;
        Ok(response)
    }

    pub fn attach(&mut self, pid: ProcessId) -> Result<(), TypedBridgeError> {
        if pid == 0 {
            return Err(TypedBridgeError::InvalidRequest("pid must be non-zero"));
        }
        Self::expect_ack(self.request(BridgeCommand::Attach, AttachRequest { pid }.encode())?)
    }

    pub fn attach_identity(
        &mut self,
        identity: &trainer_core::ProcessIdentity,
    ) -> Result<(), TypedBridgeError> {
        self.attach(identity.pid)
    }

    pub fn first_scan(&mut self, request: &ScanRequest) -> Result<(), TypedBridgeError> {
        let value = match request.mode {
            ScanMode::Exact => Some(normalize_value(
                request.value_type,
                request.value.as_deref(),
            )?),
            ScanMode::UnknownInitial => {
                if request.value.is_some() || request.value2.is_some() {
                    return Err(TypedBridgeError::InvalidRequest(
                        "unknown-initial scan cannot carry values",
                    ));
                }
                None
            }
        };
        let value2 = request
            .value2
            .as_deref()
            .map(|value| normalize_value(request.value_type, Some(value)))
            .transpose()?;
        let bridge_request = FirstScanRequest {
            value_type: request.value_type,
            mode: request.mode,
            alignment: request
                .alignment
                .unwrap_or_else(|| natural_alignment(request.value_type)),
            mapped_memory: request.mapped_memory,
            value,
            value2,
        };
        let payload = self.request(
            BridgeCommand::FirstScan,
            bridge_request.encode().map_err(TypedBridgeError::Frame)?,
        )?;
        Self::expect_ack(payload)?;
        self.active_value_type = Some(request.value_type);
        Ok(())
    }

    pub fn next_scan(
        &mut self,
        filter: NextScanFilter,
        value: Option<&str>,
    ) -> Result<(), TypedBridgeError> {
        let value_type = self
            .active_value_type
            .ok_or(TypedBridgeError::InvalidRequest(
                "next scan requires a completed first scan",
            ))?;
        let value = match filter {
            NextScanFilter::Exact | NextScanFilter::IncreasedBy | NextScanFilter::DecreasedBy => {
                Some(normalize_value(value_type, value)?)
            }
            NextScanFilter::Between => {
                let raw = value.ok_or(TypedBridgeError::InvalidRequest(
                    "between next scan requires a min..max value",
                ))?;
                Some(raw.to_string())
            }
            NextScanFilter::Changed
            | NextScanFilter::Unchanged
            | NextScanFilter::Increased
            | NextScanFilter::Decreased
            | NextScanFilter::UnchangedFromFirst
            | NextScanFilter::ChangedFromFirst => {
                if value.is_some() {
                    return Err(TypedBridgeError::InvalidRequest(
                        "non-exact next scan cannot carry a value",
                    ));
                }
                None
            }
        };
        let bridge_request = crate::bridge::NextScanRequest { filter, value };
        let payload = self.request(
            BridgeCommand::NextScan,
            bridge_request.encode().map_err(TypedBridgeError::Frame)?,
        )?;
        Self::expect_ack(payload)
    }

    pub fn progress(&mut self) -> Result<ProgressPayload, TypedBridgeError> {
        let payload = self.request(BridgeCommand::GetProgress, Vec::new())?;
        ProgressPayload::decode(&payload).map_err(invalid_response_payload)
    }

    pub fn results(&mut self, offset: u64, limit: u32) -> Result<ResultsPayload, TypedBridgeError> {
        let payload = self.request(
            BridgeCommand::GetResults,
            GetResultsRequest { offset, limit }.encode(),
        )?;
        let response = ResultsPayload::decode(&payload).map_err(invalid_response_payload)?;
        if response.items.len() > limit as usize {
            return Err(TypedBridgeError::ResultPageTooLarge {
                requested: limit,
                returned: response.items.len(),
            });
        }
        Ok(response)
    }

    pub fn read_value(
        &mut self,
        address: u64,
        value_type: ValueType,
    ) -> Result<String, TypedBridgeError> {
        validate_address(address)?;
        let payload = self.request(
            BridgeCommand::Read,
            ReadRequest {
                address,
                value_type,
            }
            .encode(),
        )?;
        let response = ValuePayload::decode(&payload).map_err(invalid_response_payload)?;
        if response.value_type != value_type {
            return Err(TypedBridgeError::ValueTypeMismatch {
                expected: value_type,
                actual: response.value_type,
            });
        }
        Ok(response.value)
    }

    pub fn write_value(
        &mut self,
        address: u64,
        value_type: ValueType,
        value: &str,
    ) -> Result<(), TypedBridgeError> {
        validate_address(address)?;
        let bridge_request = WriteRequest {
            address,
            value_type,
            value: normalize_value(value_type, Some(value))?,
        };
        Self::expect_ack(self.request(
            BridgeCommand::Write,
            bridge_request.encode().map_err(TypedBridgeError::Frame)?,
        )?)
    }

    pub fn cancel_scan(&mut self) -> Result<(), TypedBridgeError> {
        Self::expect_ack(self.request(BridgeCommand::CancelScan, Vec::new())?)
    }

    pub fn new_scan(&mut self) -> Result<(), TypedBridgeError> {
        let payload = self.request(BridgeCommand::NewScan, Vec::new())?;
        Self::expect_ack(payload)?;
        self.active_value_type = None;
        Ok(())
    }

    pub fn shutdown(&mut self) -> Result<(), TypedBridgeError> {
        Self::expect_ack(self.request(BridgeCommand::Shutdown, Vec::new())?)?;
        self.authenticated = false;
        self.active_value_type = None;
        Ok(())
    }

    fn expect_ack(payload: Vec<u8>) -> Result<(), TypedBridgeError> {
        if payload.is_empty() {
            return Ok(());
        }
        decode_string_payload(&payload)
            .map(|_| ())
            .map_err(invalid_response_payload)
    }

    fn request(
        &mut self,
        command: BridgeCommand,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, TypedBridgeError> {
        if command != BridgeCommand::Hello && !self.authenticated {
            return Err(TypedBridgeError::HelloRequired);
        }
        let request_id = self.next_request_id;
        self.next_request_id = self
            .next_request_id
            .checked_add(1)
            .ok_or(TypedBridgeError::RequestIdExhausted)?;
        write_request(
            &mut self.io,
            &RequestFrame {
                command,
                request_id,
                payload,
            },
        )
        .map_err(TypedBridgeError::Frame)?;
        let response = read_response(&mut self.io).map_err(TypedBridgeError::Frame)?;
        if response.request_id != request_id {
            return Err(TypedBridgeError::RequestIdMismatch {
                expected: request_id,
                actual: response.request_id,
            });
        }
        if response.status != BridgeStatus::Ok {
            let message = if response.payload.is_empty() {
                String::new()
            } else {
                decode_string_payload(&response.payload).map_err(invalid_response_payload)?
            };
            return Err(TypedBridgeError::Remote {
                status: response.status,
                message,
            });
        }
        Ok(response.payload)
    }
}

fn invalid_response_payload(error: BridgeFrameError) -> TypedBridgeError {
    TypedBridgeError::InvalidResponsePayload(error)
}

fn validate_pipe_name(name: &str) -> Result<(), TypedBridgeError> {
    if name.is_empty()
        || name.len() > MAX_PIPE_NAME_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(TypedBridgeError::InvalidPipeName);
    }
    Ok(())
}

fn natural_alignment(value_type: ValueType) -> u32 {
    value_type.natural_alignment()
}

fn validate_address(address: u64) -> Result<(), TypedBridgeError> {
    if address == 0 || address > MAX_USERMODE_ADDRESS {
        return Err(TypedBridgeError::InvalidRequest(
            "address is outside the x64 user-mode range",
        ));
    }
    Ok(())
}

fn normalize_value(value_type: ValueType, value: Option<&str>) -> Result<String, TypedBridgeError> {
    let value = value.ok_or(TypedBridgeError::InvalidRequest(
        "exact scan/write requires a value",
    ))?;
    match value_type {
        ValueType::Int8 => value
            .parse::<i8>()
            .map(|parsed| parsed.to_string())
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid Int8 value")),
        ValueType::UInt8 => value
            .parse::<u8>()
            .map(|parsed| parsed.to_string())
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid UInt8 value")),
        ValueType::Int16 => value
            .parse::<i16>()
            .map(|parsed| parsed.to_string())
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid Int16 value")),
        ValueType::UInt16 => value
            .parse::<u16>()
            .map(|parsed| parsed.to_string())
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid UInt16 value")),
        ValueType::Int32 => value
            .parse::<i32>()
            .map(|parsed| parsed.to_string())
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid Int32 value")),
        ValueType::Int64 => value
            .parse::<i64>()
            .map(|parsed| parsed.to_string())
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid Int64 value")),
        ValueType::Float32 => value
            .parse::<f32>()
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid Float32 value"))
            .and_then(|parsed| {
                if parsed.is_finite() {
                    Ok(parsed.to_string())
                } else {
                    Err(TypedBridgeError::InvalidRequest(
                        "Float32 value must be finite",
                    ))
                }
            }),
        ValueType::Float64 => value
            .parse::<f64>()
            .map_err(|_| TypedBridgeError::InvalidRequest("invalid Float64 value"))
            .and_then(|parsed| {
                if parsed.is_finite() {
                    Ok(parsed.to_string())
                } else {
                    Err(TypedBridgeError::InvalidRequest(
                        "Float64 value must be finite",
                    ))
                }
            }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::*;
    use crate::bridge::{
        BridgeCommand, HelloResponse, ResponseFrame, read_request, write_response,
    };

    struct MockDuplex {
        incoming: Cursor<Vec<u8>>,
        outgoing: Vec<u8>,
    }

    impl MockDuplex {
        fn with_response(response: ResponseFrame) -> Self {
            let mut incoming = Vec::new();
            write_response(&mut incoming, &response).expect("encode response");
            Self {
                incoming: Cursor::new(incoming),
                outgoing: Vec::new(),
            }
        }
    }

    impl Read for MockDuplex {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(buffer)
        }
    }

    impl Write for MockDuplex {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.outgoing.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn hello_is_typed_and_request_id_is_preserved() {
        let secret = [0x5a; crate::bridge::SESSION_SECRET_LEN];
        let mut client = TypedBridgeClient::new(
            MockDuplex::with_response(ResponseFrame {
                status: BridgeStatus::Ok,
                request_id: 1,
                payload: HelloResponse {
                    runtime_version: String::from("7.5"),
                    source_commit: String::from("59930b5"),
                }
                .encode()
                .expect("encode hello"),
            }),
            secret,
        );

        let hello = client.hello().expect("hello");
        assert_eq!(hello.runtime_version, "7.5");
        let io = client.into_inner();
        let request = read_request(&mut Cursor::new(io.outgoing)).expect("decode request");
        assert_eq!(request.command, BridgeCommand::Hello);
        assert_eq!(request.request_id, 1);
        assert_eq!(request.payload, secret);
    }

    #[test]
    fn command_before_hello_fails_without_writing() {
        let mut client = TypedBridgeClient::new(
            MockDuplex::with_response(ResponseFrame {
                status: BridgeStatus::Ok,
                request_id: 1,
                payload: Vec::new(),
            }),
            [0; crate::bridge::SESSION_SECRET_LEN],
        );
        assert!(matches!(
            client.attach(42),
            Err(TypedBridgeError::HelloRequired)
        ));
        assert!(client.into_inner().outgoing.is_empty());
    }

    #[test]
    fn mismatched_response_id_fails_closed() {
        let mut client = TypedBridgeClient::new(
            MockDuplex::with_response(ResponseFrame {
                status: BridgeStatus::Ok,
                request_id: 99,
                payload: HelloResponse {
                    runtime_version: String::from("7.5"),
                    source_commit: String::from("59930b5"),
                }
                .encode()
                .expect("encode hello"),
            }),
            [0; crate::bridge::SESSION_SECRET_LEN],
        );
        assert!(matches!(
            client.hello(),
            Err(TypedBridgeError::RequestIdMismatch {
                expected: 1,
                actual: 99
            })
        ));
    }

    #[test]
    fn typed_request_validation_rejects_unrepresentable_values() {
        assert!(matches!(
            normalize_value(ValueType::Int32, Some("2147483648")),
            Err(TypedBridgeError::InvalidRequest("invalid Int32 value"))
        ));
        assert!(matches!(
            normalize_value(ValueType::Float64, Some("NaN")),
            Err(TypedBridgeError::InvalidRequest(
                "Float64 value must be finite"
            ))
        ));
        assert!(validate_pipe_name("\\\\.\\pipe\\anything").is_err());
        assert!(validate_address(0).is_err());
        assert!(validate_address(0x8000_0000_0000).is_err());
        assert!(matches!(
            validate_address(0x8000_0000_0000_0000),
            Err(TypedBridgeError::InvalidRequest(
                "address is outside the x64 user-mode range"
            ))
        ));
    }
}
