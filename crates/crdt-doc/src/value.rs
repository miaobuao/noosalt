use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

/// Scalar value stored in CRDT map entries and list elements.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum CrdtValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
}

impl CrdtValue {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(v) => JsonValue::Bool(*v),
            Self::Int(v) => json!(*v),
            Self::Str(s) => JsonValue::String(s.clone()),
            Self::Bytes(b) => json!(b),
        }
    }

    pub fn from_json(value: JsonValue) -> Self {
        match value {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(v) => Self::Bool(v),
            JsonValue::Number(n) => Self::Int(n.as_i64().unwrap_or(0)),
            JsonValue::String(s) => Self::Str(s),
            other => Self::Str(other.to_string()),
        }
    }
}

impl WireValue for CrdtValue {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Null => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Bool(v) => {
                encoder.array(2);
                encoder.unsigned(1);
                encoder.boolean(*v);
            }
            Self::Int(v) => {
                encoder.array(2);
                encoder.unsigned(2);
                encoder.integer(*v);
            }
            Self::Str(s) => {
                encoder.array(2);
                encoder.unsigned(3);
                encoder.text(s);
            }
            Self::Bytes(b) => {
                encoder.array(2);
                encoder.unsigned(4);
                encoder.bytes(b);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        let tag = decoder.unsigned()?;
        match (fields, tag) {
            (1, 0) => Ok(Self::Null),
            (2, 1) => Ok(Self::Bool(decoder.boolean()?)),
            (2, 2) => Ok(Self::Int(decoder.integer()?)),
            (2, 3) => Ok(Self::Str(decoder.text()?.to_owned())),
            (2, 4) => Ok(Self::Bytes(decoder.bytes()?.to_vec())),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
