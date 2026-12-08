//! Decoupled value codec layer.
//!
//! Separates underlying byte storage types (i32, f32, etc.) from encoding rules
//! (raw, XOR mask, linear transforms like y = ax + b).

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum StorageType {
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
}

impl StorageType {
    pub const fn byte_size(self) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 => 8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NumericValue {
    Integer(i64),
    Unsigned(u64),
    Float(f64),
}

impl NumericValue {
    pub fn as_f64(self) -> f64 {
        match self {
            Self::Integer(i) => i as f64,
            Self::Unsigned(u) => u as f64,
            Self::Float(f) => f,
        }
    }

    pub fn as_i64(self) -> i64 {
        match self {
            Self::Integer(i) => i,
            Self::Unsigned(u) => u as i64,
            Self::Float(f) => f.round() as i64,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub enum CodecRule {
    /// Raw unencoded memory bytes
    Identity,
    /// XOR mask on 32-bit values (integers or raw IEEE 754 bits)
    Xor32 { mask: u32 },
    /// XOR mask on 64-bit values
    Xor64 { mask: u64 },
    /// Linear transformation: memory_value = a * display_value + b
    /// decoded: display_value = (memory_value - b) / a
    /// encoded: memory_value = a * display_value + b
    Linear { scale: f64, offset: f64 },
}

#[derive(Debug, Error, PartialEq)]
pub enum CodecError {
    #[error("insufficient buffer: need {expected} bytes, got {actual}")]
    BufferTooSmall { expected: usize, actual: usize },
    #[error("division by zero in linear transform scale")]
    DivideByZero,
    #[error("unsupported conversion between {0:?} and requested storage type")]
    UnsupportedConversion(StorageType),
    #[error("数值非有限数 (NaN 或 Infinity)")]
    NonFiniteValue,
    #[error("无法将负数值转换为无符号存储类型: {0}")]
    NegativeUnsignedValue(f64),
    #[error("数值超出目标存储类型取值范围: {0}")]
    ValueOverflow(String),
    #[error("线性变换 scale 缩放因子无效 (必须为非零有限浮点数)")]
    InvalidScale,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ValueCodec {
    pub storage: StorageType,
    pub rule: CodecRule,
}

impl ValueCodec {
    pub fn new(storage: StorageType, rule: CodecRule) -> Self {
        Self { storage, rule }
    }

    pub fn identity(storage: StorageType) -> Self {
        Self {
            storage,
            rule: CodecRule::Identity,
        }
    }

    /// Decode raw memory bytes into user-facing numeric value.
    pub fn decode(&self, raw: &[u8]) -> Result<NumericValue, CodecError> {
        let expected = self.storage.byte_size();
        if raw.len() < expected {
            return Err(CodecError::BufferTooSmall {
                expected,
                actual: raw.len(),
            });
        }

        let base_val = match self.storage {
            StorageType::I8 => NumericValue::Integer(i64::from(raw[0] as i8)),
            StorageType::U8 => NumericValue::Unsigned(u64::from(raw[0])),
            StorageType::I16 => {
                let v = i16::from_le_bytes(raw[..2].try_into().unwrap());
                NumericValue::Integer(i64::from(v))
            }
            StorageType::U16 => {
                let v = u16::from_le_bytes(raw[..2].try_into().unwrap());
                NumericValue::Unsigned(u64::from(v))
            }
            StorageType::I32 => {
                let mut raw_u32 = u32::from_le_bytes(raw[..4].try_into().unwrap());
                if let CodecRule::Xor32 { mask } = self.rule {
                    raw_u32 ^= mask;
                }
                NumericValue::Integer(i64::from(raw_u32 as i32))
            }
            StorageType::U32 => {
                let mut raw_u32 = u32::from_le_bytes(raw[..4].try_into().unwrap());
                if let CodecRule::Xor32 { mask } = self.rule {
                    raw_u32 ^= mask;
                }
                NumericValue::Unsigned(u64::from(raw_u32))
            }
            StorageType::I64 => {
                let mut raw_u64 = u64::from_le_bytes(raw[..8].try_into().unwrap());
                if let CodecRule::Xor64 { mask } = self.rule {
                    raw_u64 ^= mask;
                }
                NumericValue::Integer(raw_u64 as i64)
            }
            StorageType::U64 => {
                let mut raw_u64 = u64::from_le_bytes(raw[..8].try_into().unwrap());
                if let CodecRule::Xor64 { mask } = self.rule {
                    raw_u64 ^= mask;
                }
                NumericValue::Unsigned(raw_u64)
            }
            StorageType::F32 => {
                let mut bits = u32::from_le_bytes(raw[..4].try_into().unwrap());
                if let CodecRule::Xor32 { mask } = self.rule {
                    bits ^= mask;
                }
                NumericValue::Float(f64::from(f32::from_bits(bits)))
            }
            StorageType::F64 => {
                let mut bits = u64::from_le_bytes(raw[..8].try_into().unwrap());
                if let CodecRule::Xor64 { mask } = self.rule {
                    bits ^= mask;
                }
                NumericValue::Float(f64::from_bits(bits))
            }
        };

        if let CodecRule::Linear { scale, offset } = self.rule {
            if scale == 0.0 || !scale.is_finite() {
                return Err(CodecError::InvalidScale);
            }
            let mem_num = base_val.as_f64();
            if !mem_num.is_finite() {
                return Err(CodecError::NonFiniteValue);
            }
            let display_num = (mem_num - offset) / scale;
            if !display_num.is_finite() {
                return Err(CodecError::NonFiniteValue);
            }
            return Ok(NumericValue::Float(display_num));
        }

        Ok(base_val)
    }

    /// Encode user-facing numeric value into raw memory bytes for writing.
    pub fn encode(&self, display_val: &NumericValue) -> Result<Vec<u8>, CodecError> {
        let f = display_val.as_f64();
        if !f.is_finite() {
            return Err(CodecError::NonFiniteValue);
        }

        let val = if let CodecRule::Linear { scale, offset } = self.rule {
            if scale == 0.0 || !scale.is_finite() {
                return Err(CodecError::InvalidScale);
            }
            if !offset.is_finite() {
                return Err(CodecError::NonFiniteValue);
            }
            let mem_f64 = scale * f + offset;
            if !mem_f64.is_finite() {
                return Err(CodecError::NonFiniteValue);
            }
            NumericValue::Float(mem_f64)
        } else {
            *display_val
        };

        let val_f = val.as_f64();
        if !val_f.is_finite() {
            return Err(CodecError::NonFiniteValue);
        }

        let bytes = match self.storage {
            StorageType::I8 => {
                let i = val.as_i64();
                if !(i8::MIN as i64..=i8::MAX as i64).contains(&i) {
                    return Err(CodecError::ValueOverflow(format!("{i} out of i8 range")));
                }
                vec![i as u8]
            }
            StorageType::U8 => {
                if val_f < 0.0 {
                    return Err(CodecError::NegativeUnsignedValue(val_f));
                }
                let u = val_f.round() as u64;
                if u > u8::MAX as u64 {
                    return Err(CodecError::ValueOverflow(format!(
                        "{val_f} out of u8 range"
                    )));
                }
                vec![u as u8]
            }
            StorageType::I16 => {
                let i = val.as_i64();
                if !(i16::MIN as i64..=i16::MAX as i64).contains(&i) {
                    return Err(CodecError::ValueOverflow(format!("{i} out of i16 range")));
                }
                (i as i16).to_le_bytes().to_vec()
            }
            StorageType::U16 => {
                if val_f < 0.0 {
                    return Err(CodecError::NegativeUnsignedValue(val_f));
                }
                let u = val_f.round() as u64;
                if u > u16::MAX as u64 {
                    return Err(CodecError::ValueOverflow(format!(
                        "{val_f} out of u16 range"
                    )));
                }
                (u as u16).to_le_bytes().to_vec()
            }
            StorageType::I32 => {
                let i = val.as_i64();
                if !(i32::MIN as i64..=i32::MAX as i64).contains(&i) {
                    return Err(CodecError::ValueOverflow(format!("{i} out of i32 range")));
                }
                let mut bits = (i as i32) as u32;
                if let CodecRule::Xor32 { mask } = self.rule {
                    bits ^= mask;
                }
                bits.to_le_bytes().to_vec()
            }
            StorageType::U32 => {
                if val_f < 0.0 {
                    return Err(CodecError::NegativeUnsignedValue(val_f));
                }
                let u = val_f.round() as u64;
                if u > u32::MAX as u64 {
                    return Err(CodecError::ValueOverflow(format!(
                        "{val_f} out of u32 range"
                    )));
                }
                let mut bits = u as u32;
                if let CodecRule::Xor32 { mask } = self.rule {
                    bits ^= mask;
                }
                bits.to_le_bytes().to_vec()
            }
            StorageType::I64 => {
                let i = val.as_i64();
                let mut bits = i as u64;
                if let CodecRule::Xor64 { mask } = self.rule {
                    bits ^= mask;
                }
                bits.to_le_bytes().to_vec()
            }
            StorageType::U64 => {
                if val_f < 0.0 {
                    return Err(CodecError::NegativeUnsignedValue(val_f));
                }
                let mut bits = match val {
                    NumericValue::Unsigned(u) => u,
                    _ => val_f.round() as u64,
                };
                if let CodecRule::Xor64 { mask } = self.rule {
                    bits ^= mask;
                }
                bits.to_le_bytes().to_vec()
            }
            StorageType::F32 => {
                let mut bits = (val_f as f32).to_bits();
                if let CodecRule::Xor32 { mask } = self.rule {
                    bits ^= mask;
                }
                bits.to_le_bytes().to_vec()
            }
            StorageType::F64 => {
                let mut bits = val_f.to_bits();
                if let CodecRule::Xor64 { mask } = self.rule {
                    bits ^= mask;
                }
                bits.to_le_bytes().to_vec()
            }
        };

        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor32_integer_encode_decode_round_trip() {
        let codec = ValueCodec::new(StorageType::I32, CodecRule::Xor32 { mask: 0x5A5A_A5A5 });
        let original = NumericValue::Integer(123456);

        let encoded = codec.encode(&original).unwrap();
        assert_eq!(encoded.len(), 4);

        // 验证内存字节确实经过异或变换
        let raw_i32 = i32::from_le_bytes(encoded[..4].try_into().unwrap());
        assert_ne!(raw_i32, 123456);
        assert_eq!((raw_i32 as u32) ^ 0x5A5A_A5A5, 123456);

        let decoded = codec.decode(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn linear_transform_encode_decode_round_trip() {
        // 游戏内部存储 y = 100 * x + 50 (例如存储分为 100 倍且有基础偏置)
        let codec = ValueCodec::new(
            StorageType::I32,
            CodecRule::Linear {
                scale: 100.0,
                offset: 50.0,
            },
        );

        let display = NumericValue::Float(12.5);
        let encoded = codec.encode(&display).unwrap();
        let raw_mem = i32::from_le_bytes(encoded[..4].try_into().unwrap());
        assert_eq!(raw_mem, 1300); // 100 * 12.5 + 50 = 1300

        let decoded = codec.decode(&encoded).unwrap();
        assert!((decoded.as_f64() - 12.5).abs() < 1e-6);
    }

    #[test]
    fn test_codec_boundary_and_non_finite_errors() {
        let u32_codec = ValueCodec::identity(StorageType::U32);
        // Negative value for unsigned storage must fail
        let neg = NumericValue::Integer(-50);
        assert!(matches!(
            u32_codec.encode(&neg),
            Err(CodecError::NegativeUnsignedValue(_))
        ));

        // NaN value must fail
        let nan_val = NumericValue::Float(f64::NAN);
        assert_eq!(u32_codec.encode(&nan_val), Err(CodecError::NonFiniteValue));

        // Invalid linear scale (0 or infinite) must fail
        let zero_scale_codec = ValueCodec::new(
            StorageType::F32,
            CodecRule::Linear {
                scale: 0.0,
                offset: 0.0,
            },
        );
        let valid_val = NumericValue::Float(10.0);
        assert_eq!(
            zero_scale_codec.encode(&valid_val),
            Err(CodecError::InvalidScale)
        );
        assert_eq!(
            zero_scale_codec.decode(&[0u8; 4]),
            Err(CodecError::InvalidScale)
        );
    }
}
