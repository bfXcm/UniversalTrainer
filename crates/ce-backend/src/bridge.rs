//! Versioned, typed wire contract for the CE 7.5 worker bridge.
//!
//! This is deliberately separate from the legacy Lua pipe adapter.  No frame
//! in this module carries Lua source or a caller-selected Lua function name.

use std::io::{self, Read, Write};

use thiserror::Error;
use trainer_core::{NextScanFilter, ScanMode, ValueType};

pub const BRIDGE_MAGIC: [u8; 4] = *b"UTB7";
pub const BRIDGE_VERSION: u16 = 1;
pub const SESSION_SECRET_LEN: usize = 32;
pub const MAX_FRAME_PAYLOAD: usize = 1024 * 1024;
pub const MAX_STRING_BYTES: usize = 64 * 1024;
pub const MAX_RESULT_ITEMS: usize = 10_000;

const HEADER_LEN: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum BridgeCommand {
    Hello = 1,
    Attach = 2,
    FirstScan = 3,
    NextScan = 4,
    GetProgress = 5,
    GetResults = 6,
    Read = 7,
    Write = 8,
    CancelScan = 9,
    NewScan = 10,
    Shutdown = 11,
}

impl TryFrom<u16> for BridgeCommand {
    type Error = BridgeFrameError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Attach),
            3 => Ok(Self::FirstScan),
            4 => Ok(Self::NextScan),
            5 => Ok(Self::GetProgress),
            6 => Ok(Self::GetResults),
            7 => Ok(Self::Read),
            8 => Ok(Self::Write),
            9 => Ok(Self::CancelScan),
            10 => Ok(Self::NewScan),
            11 => Ok(Self::Shutdown),
            other => Err(BridgeFrameError::UnknownCommand(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum BridgeStatus {
    Ok = 0,
    BadRequest = 1,
    Unauthorized = 2,
    NotAttached = 3,
    Busy = 4,
    NotFound = 5,
    Unsupported = 6,
    Internal = 7,
    Cancelled = 8,
}

impl TryFrom<u16> for BridgeStatus {
    type Error = BridgeFrameError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::BadRequest),
            2 => Ok(Self::Unauthorized),
            3 => Ok(Self::NotAttached),
            4 => Ok(Self::Busy),
            5 => Ok(Self::NotFound),
            6 => Ok(Self::Unsupported),
            7 => Ok(Self::Internal),
            8 => Ok(Self::Cancelled),
            other => Err(BridgeFrameError::UnknownStatus(other)),
        }
    }
}

#[derive(Debug, Error)]
pub enum BridgeFrameError {
    #[error("unexpected bridge frame magic")]
    InvalidMagic,
    #[error("unsupported bridge protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("unknown bridge command {0}")]
    UnknownCommand(u16),
    #[error("unknown bridge status {0}")]
    UnknownStatus(u16),
    #[error("bridge frame payload is too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("bridge payload is truncated")]
    Truncated,
    #[error("bridge payload is malformed: {0}")]
    Malformed(&'static str),
    #[error("bridge string is too large: {0} bytes")]
    StringTooLarge(usize),
    #[error("bridge session secret must be exactly {SESSION_SECRET_LEN} bytes")]
    InvalidSecretLength,
    #[error("bridge result item count is too large: {0}")]
    TooManyResults(usize),
    #[error("bridge I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestFrame {
    pub command: BridgeCommand,
    pub request_id: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseFrame {
    pub status: BridgeStatus,
    pub request_id: u64,
    pub payload: Vec<u8>,
}

pub fn write_request<W: Write>(
    writer: &mut W,
    frame: &RequestFrame,
) -> Result<(), BridgeFrameError> {
    write_frame(
        writer,
        frame.command as u16,
        frame.request_id,
        &frame.payload,
    )
}

pub fn read_request<R: Read>(reader: &mut R) -> Result<RequestFrame, BridgeFrameError> {
    let (kind, request_id, payload) = read_frame(reader)?;
    Ok(RequestFrame {
        command: BridgeCommand::try_from(kind)?,
        request_id,
        payload,
    })
}

pub fn write_response<W: Write>(
    writer: &mut W,
    frame: &ResponseFrame,
) -> Result<(), BridgeFrameError> {
    write_frame(
        writer,
        frame.status as u16,
        frame.request_id,
        &frame.payload,
    )
}

pub fn read_response<R: Read>(reader: &mut R) -> Result<ResponseFrame, BridgeFrameError> {
    let (kind, request_id, payload) = read_frame(reader)?;
    Ok(ResponseFrame {
        status: BridgeStatus::try_from(kind)?,
        request_id,
        payload,
    })
}

fn write_frame<W: Write>(
    writer: &mut W,
    kind: u16,
    request_id: u64,
    payload: &[u8],
) -> Result<(), BridgeFrameError> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(BridgeFrameError::PayloadTooLarge(payload.len()));
    }
    let mut header = [0_u8; HEADER_LEN];
    header[..4].copy_from_slice(&BRIDGE_MAGIC);
    header[4..6].copy_from_slice(&BRIDGE_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&kind.to_le_bytes());
    header[8..16].copy_from_slice(&request_id.to_le_bytes());
    header[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

fn read_frame<R: Read>(reader: &mut R) -> Result<(u16, u64, Vec<u8>), BridgeFrameError> {
    let mut header = [0_u8; HEADER_LEN];
    reader.read_exact(&mut header).map_err(map_read_error)?;
    if header[..4] != BRIDGE_MAGIC {
        return Err(BridgeFrameError::InvalidMagic);
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != BRIDGE_VERSION {
        return Err(BridgeFrameError::UnsupportedVersion(version));
    }
    let kind = u16::from_le_bytes([header[6], header[7]]);
    let request_id = u64::from_le_bytes(header[8..16].try_into().expect("fixed header slice"));
    let payload_len =
        u32::from_le_bytes(header[16..20].try_into().expect("fixed header slice")) as usize;
    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(BridgeFrameError::PayloadTooLarge(payload_len));
    }
    let mut payload = vec![0_u8; payload_len];
    reader.read_exact(&mut payload).map_err(map_read_error)?;
    Ok((kind, request_id, payload))
}

fn map_read_error(error: io::Error) -> BridgeFrameError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        BridgeFrameError::Truncated
    } else {
        BridgeFrameError::Io(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HelloRequest {
    pub session_secret: [u8; SESSION_SECRET_LEN],
}

impl HelloRequest {
    pub fn encode(&self) -> Vec<u8> {
        self.session_secret.to_vec()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        if payload.len() != SESSION_SECRET_LEN {
            return Err(BridgeFrameError::InvalidSecretLength);
        }
        let mut session_secret = [0_u8; SESSION_SECRET_LEN];
        session_secret.copy_from_slice(payload);
        Ok(Self { session_secret })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HelloResponse {
    pub runtime_version: String,
    pub source_commit: String,
}

impl HelloResponse {
    pub fn encode(&self) -> Result<Vec<u8>, BridgeFrameError> {
        let mut output = Vec::new();
        put_string(&mut output, &self.runtime_version)?;
        put_string(&mut output, &self.source_commit)?;
        Ok(output)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        let mut cursor = Cursor::new(payload);
        let response = Self {
            runtime_version: cursor.string()?,
            source_commit: cursor.string()?,
        };
        cursor.finish()?;
        Ok(response)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachRequest {
    pub pid: u32,
}

impl AttachRequest {
    pub fn encode(self) -> Vec<u8> {
        self.pid.to_le_bytes().to_vec()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        if payload.len() != 4 {
            return Err(BridgeFrameError::Malformed("attach payload"));
        }
        Ok(Self {
            pid: u32::from_le_bytes(payload.try_into().expect("checked attach payload")),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstScanRequest {
    pub value_type: ValueType,
    pub mode: ScanMode,
    pub alignment: u32,
    pub mapped_memory: bool,
    pub value: Option<String>,
    pub value2: Option<String>,
}

impl FirstScanRequest {
    pub fn encode(&self) -> Result<Vec<u8>, BridgeFrameError> {
        let mut output = vec![value_type_code(self.value_type), scan_mode_code(self.mode)];
        output.extend_from_slice(&self.alignment.to_le_bytes());
        output.push(u8::from(self.mapped_memory));
        put_optional_string(&mut output, self.value.as_deref())?;
        put_optional_string(&mut output, self.value2.as_deref())?;
        Ok(output)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        let mut cursor = Cursor::new(payload);
        let request = Self {
            value_type: value_type_from_code(cursor.byte()?)?,
            mode: scan_mode_from_code(cursor.byte()?)?,
            alignment: cursor.u32()?,
            mapped_memory: cursor.byte()? != 0,
            value: cursor.optional_string()?,
            value2: cursor.optional_string()?,
        };
        cursor.finish()?;
        Ok(request)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NextScanRequest {
    pub filter: NextScanFilter,
    pub value: Option<String>,
}

impl NextScanRequest {
    pub fn encode(&self) -> Result<Vec<u8>, BridgeFrameError> {
        let mut output = vec![next_filter_code(self.filter)];
        put_optional_string(&mut output, self.value.as_deref())?;
        Ok(output)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        let mut cursor = Cursor::new(payload);
        let request = Self {
            filter: next_filter_from_code(cursor.byte()?)?,
            value: cursor.optional_string()?,
        };
        cursor.finish()?;
        Ok(request)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GetResultsRequest {
    pub offset: u64,
    pub limit: u32,
}

impl GetResultsRequest {
    pub fn encode(self) -> Vec<u8> {
        [
            self.offset.to_le_bytes().as_slice(),
            self.limit.to_le_bytes().as_slice(),
        ]
        .concat()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        if payload.len() != 12 {
            return Err(BridgeFrameError::Malformed("get-results payload"));
        }
        Ok(Self {
            offset: u64::from_le_bytes(payload[..8].try_into().expect("checked offset")),
            limit: u32::from_le_bytes(payload[8..].try_into().expect("checked limit")),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadRequest {
    pub address: u64,
    pub value_type: ValueType,
}

impl ReadRequest {
    pub fn encode(self) -> Vec<u8> {
        [
            self.address.to_le_bytes().as_slice(),
            &[value_type_code(self.value_type)],
        ]
        .concat()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        if payload.len() != 9 {
            return Err(BridgeFrameError::Malformed("read payload"));
        }
        Ok(Self {
            address: u64::from_le_bytes(payload[..8].try_into().expect("checked address")),
            value_type: value_type_from_code(payload[8])?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteRequest {
    pub address: u64,
    pub value_type: ValueType,
    pub value: String,
}

impl WriteRequest {
    pub fn encode(&self) -> Result<Vec<u8>, BridgeFrameError> {
        let mut output = [
            self.address.to_le_bytes().as_slice(),
            &[value_type_code(self.value_type)],
        ]
        .concat();
        put_string(&mut output, &self.value)?;
        Ok(output)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        let mut cursor = Cursor::new(payload);
        let request = Self {
            address: cursor.u64()?,
            value_type: value_type_from_code(cursor.byte()?)?,
            value: cursor.string()?,
        };
        cursor.finish()?;
        Ok(request)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValuePayload {
    pub value_type: ValueType,
    pub value: String,
}

impl ValuePayload {
    pub fn encode(&self) -> Result<Vec<u8>, BridgeFrameError> {
        let mut output = vec![value_type_code(self.value_type)];
        put_string(&mut output, &self.value)?;
        Ok(output)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        let mut cursor = Cursor::new(payload);
        let value = Self {
            value_type: value_type_from_code(cursor.byte()?)?,
            value: cursor.string()?,
        };
        cursor.finish()?;
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgressPayload {
    pub total_addresses: u64,
    pub scanned_addresses: u64,
    pub results_found: u64,
}

impl ProgressPayload {
    pub fn encode(self) -> Vec<u8> {
        [
            self.total_addresses.to_le_bytes().as_slice(),
            self.scanned_addresses.to_le_bytes().as_slice(),
            self.results_found.to_le_bytes().as_slice(),
        ]
        .concat()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        if payload.len() != 24 {
            return Err(BridgeFrameError::Malformed("progress payload"));
        }
        Ok(Self {
            total_addresses: u64::from_le_bytes(payload[..8].try_into().expect("checked total")),
            scanned_addresses: u64::from_le_bytes(
                payload[8..16].try_into().expect("checked scanned"),
            ),
            results_found: u64::from_le_bytes(payload[16..].try_into().expect("checked found")),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResultItem {
    pub address: u64,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResultsPayload {
    pub total: u64,
    pub items: Vec<ResultItem>,
}

impl ResultsPayload {
    pub fn encode(&self) -> Result<Vec<u8>, BridgeFrameError> {
        if self.items.len() > MAX_RESULT_ITEMS {
            return Err(BridgeFrameError::TooManyResults(self.items.len()));
        }
        let mut output = Vec::new();
        output.extend_from_slice(&self.total.to_le_bytes());
        output.extend_from_slice(&(self.items.len() as u32).to_le_bytes());
        for item in &self.items {
            output.extend_from_slice(&item.address.to_le_bytes());
            put_optional_string(&mut output, item.value.as_deref())?;
        }
        if output.len() > MAX_FRAME_PAYLOAD {
            return Err(BridgeFrameError::PayloadTooLarge(output.len()));
        }
        Ok(output)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, BridgeFrameError> {
        let mut cursor = Cursor::new(payload);
        let total = cursor.u64()?;
        let count = cursor.u32()? as usize;
        if count > MAX_RESULT_ITEMS {
            return Err(BridgeFrameError::TooManyResults(count));
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(ResultItem {
                address: cursor.u64()?,
                value: cursor.optional_string()?,
            });
        }
        cursor.finish()?;
        Ok(Self { total, items })
    }
}

fn put_string(output: &mut Vec<u8>, value: &str) -> Result<(), BridgeFrameError> {
    let bytes = value.as_bytes();
    if bytes.len() > MAX_STRING_BYTES {
        return Err(BridgeFrameError::StringTooLarge(bytes.len()));
    }
    let length =
        u16::try_from(bytes.len()).map_err(|_| BridgeFrameError::StringTooLarge(bytes.len()))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn put_optional_string(output: &mut Vec<u8>, value: Option<&str>) -> Result<(), BridgeFrameError> {
    match value {
        Some(value) => {
            output.push(1);
            put_string(output, value)?;
        }
        None => output.push(0),
    }
    Ok(())
}

pub(crate) fn decode_string_payload(payload: &[u8]) -> Result<String, BridgeFrameError> {
    let mut cursor = Cursor::new(payload);
    let value = cursor.string()?;
    cursor.finish()?;
    Ok(value)
}

fn value_type_code(value_type: ValueType) -> u8 {
    match value_type {
        ValueType::Int32 => 1,
        ValueType::Int64 => 2,
        ValueType::Float32 => 3,
        ValueType::Float64 => 4,
        ValueType::Int8 => 5,
        ValueType::UInt8 => 6,
        ValueType::Int16 => 7,
        ValueType::UInt16 => 8,
    }
}

fn value_type_from_code(code: u8) -> Result<ValueType, BridgeFrameError> {
    match code {
        1 => Ok(ValueType::Int32),
        2 => Ok(ValueType::Int64),
        3 => Ok(ValueType::Float32),
        4 => Ok(ValueType::Float64),
        5 => Ok(ValueType::Int8),
        6 => Ok(ValueType::UInt8),
        7 => Ok(ValueType::Int16),
        8 => Ok(ValueType::UInt16),
        _ => Err(BridgeFrameError::Malformed("value type")),
    }
}

fn scan_mode_code(mode: ScanMode) -> u8 {
    match mode {
        ScanMode::Exact => 1,
        ScanMode::UnknownInitial => 2,
    }
}

fn scan_mode_from_code(code: u8) -> Result<ScanMode, BridgeFrameError> {
    match code {
        1 => Ok(ScanMode::Exact),
        2 => Ok(ScanMode::UnknownInitial),
        _ => Err(BridgeFrameError::Malformed("scan mode")),
    }
}

fn next_filter_code(filter: NextScanFilter) -> u8 {
    match filter {
        NextScanFilter::Exact => 1,
        NextScanFilter::Changed => 2,
        NextScanFilter::Unchanged => 3,
        NextScanFilter::Increased => 4,
        NextScanFilter::Decreased => 5,
        NextScanFilter::Between => 6,
        NextScanFilter::IncreasedBy => 7,
        NextScanFilter::DecreasedBy => 8,
        NextScanFilter::UnchangedFromFirst => 9,
        NextScanFilter::ChangedFromFirst => 10,
    }
}

fn next_filter_from_code(code: u8) -> Result<NextScanFilter, BridgeFrameError> {
    match code {
        1 => Ok(NextScanFilter::Exact),
        2 => Ok(NextScanFilter::Changed),
        3 => Ok(NextScanFilter::Unchanged),
        4 => Ok(NextScanFilter::Increased),
        5 => Ok(NextScanFilter::Decreased),
        6 => Ok(NextScanFilter::Between),
        7 => Ok(NextScanFilter::IncreasedBy),
        8 => Ok(NextScanFilter::DecreasedBy),
        9 => Ok(NextScanFilter::UnchangedFromFirst),
        10 => Ok(NextScanFilter::ChangedFromFirst),
        _ => Err(BridgeFrameError::Malformed("next-scan filter")),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], BridgeFrameError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(BridgeFrameError::Truncated)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(BridgeFrameError::Truncated)?;
        self.offset = end;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, BridgeFrameError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, BridgeFrameError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("fixed u32 slice"),
        ))
    }

    fn u64(&mut self) -> Result<u64, BridgeFrameError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("fixed u64 slice"),
        ))
    }

    fn string(&mut self) -> Result<String, BridgeFrameError> {
        let length =
            u16::from_le_bytes(self.take(2)?.try_into().expect("fixed string length")) as usize;
        if length > MAX_STRING_BYTES {
            return Err(BridgeFrameError::StringTooLarge(length));
        }
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| BridgeFrameError::Malformed("UTF-8 string"))
    }

    fn optional_string(&mut self) -> Result<Option<String>, BridgeFrameError> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => Err(BridgeFrameError::Malformed("optional string flag")),
        }
    }

    fn finish(self) -> Result<(), BridgeFrameError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(BridgeFrameError::Malformed("trailing payload bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor as IoCursor;

    #[test]
    fn request_and_response_frames_round_trip_with_request_id() {
        let request = RequestFrame {
            command: BridgeCommand::Read,
            request_id: 0x0102_0304_0506_0708,
            payload: ReadRequest {
                address: 0x7ff7_1234_5000,
                value_type: ValueType::Int32,
            }
            .encode(),
        };
        let mut bytes = Vec::new();
        write_request(&mut bytes, &request).unwrap();
        let decoded = read_request(&mut IoCursor::new(bytes.clone())).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(
            ReadRequest::decode(&decoded.payload).unwrap(),
            ReadRequest {
                address: 0x7ff7_1234_5000,
                value_type: ValueType::Int32,
            }
        );

        let response = ResponseFrame {
            status: BridgeStatus::Ok,
            request_id: request.request_id,
            payload: ProgressPayload {
                total_addresses: 10,
                scanned_addresses: 5,
                results_found: 1,
            }
            .encode(),
        };
        bytes.clear();
        write_response(&mut bytes, &response).unwrap();
        assert_eq!(read_response(&mut IoCursor::new(bytes)).unwrap(), response);
    }

    #[test]
    fn typed_payloads_round_trip_without_lua() {
        let hello = HelloRequest {
            session_secret: [0x5a; SESSION_SECRET_LEN],
        };
        assert_eq!(HelloRequest::decode(&hello.encode()).unwrap(), hello);

        let first = FirstScanRequest {
            value_type: ValueType::Float64,
            mode: ScanMode::Exact,
            alignment: 8,
            mapped_memory: false,
            value: Some(String::from("1234.5")),
            value2: None,
        };
        assert_eq!(
            FirstScanRequest::decode(&first.encode().unwrap()).unwrap(),
            first
        );

        let results = ResultsPayload {
            total: 2,
            items: vec![
                ResultItem {
                    address: 0x1000,
                    value: Some(String::from("123")),
                },
                ResultItem {
                    address: 0x2000,
                    value: None,
                },
            ],
        };
        assert_eq!(
            ResultsPayload::decode(&results.encode().unwrap()).unwrap(),
            results
        );
    }

    #[test]
    fn malformed_frames_fail_closed() {
        let mut bad_magic = vec![0_u8; HEADER_LEN];
        bad_magic[4..6].copy_from_slice(&BRIDGE_VERSION.to_le_bytes());
        assert!(matches!(
            read_request(&mut IoCursor::new(bad_magic)),
            Err(BridgeFrameError::InvalidMagic)
        ));

        let mut oversized = Vec::new();
        oversized.extend_from_slice(&BRIDGE_MAGIC);
        oversized.extend_from_slice(&BRIDGE_VERSION.to_le_bytes());
        oversized.extend_from_slice(&(BridgeCommand::Hello as u16).to_le_bytes());
        oversized.extend_from_slice(&1_u64.to_le_bytes());
        oversized.extend_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_le_bytes());
        assert!(matches!(
            read_request(&mut IoCursor::new(oversized)),
            Err(BridgeFrameError::PayloadTooLarge(_))
        ));

        assert!(matches!(
            HelloRequest::decode(&[0; SESSION_SECRET_LEN - 1]),
            Err(BridgeFrameError::InvalidSecretLength)
        ));
    }

    #[test]
    fn command_and_status_numbers_are_explicit() {
        assert_eq!(
            BridgeCommand::try_from(11).unwrap(),
            BridgeCommand::Shutdown
        );
        assert_eq!(
            BridgeStatus::try_from(2).unwrap(),
            BridgeStatus::Unauthorized
        );
        assert!(matches!(
            BridgeCommand::try_from(99),
            Err(BridgeFrameError::UnknownCommand(99))
        ));
        assert!(matches!(
            BridgeStatus::try_from(99),
            Err(BridgeFrameError::UnknownStatus(99))
        ));
    }
}
