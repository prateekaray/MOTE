//! Minimal strict JSON parser and escaping helpers shared across RPC and CLI.

use std::collections::BTreeMap;

/// Parsed JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Raw JSON numeric literal string.
    Number(String),
    /// JSON string.
    Str(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns the inner object map if this value is an object.
    pub fn as_object(&self) -> Result<&BTreeMap<String, JsonValue>, String> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err("expected JSON object".to_string()),
        }
    }

    /// Reads a required `u128` field (numeric or numeric string).
    pub fn get_u128(&self, key: &str) -> Result<u128, String> {
        let obj = self.as_object()?;
        let val = obj
            .get(key)
            .ok_or_else(|| format!("missing required field '{key}'"))?;
        match val {
            Self::Number(s) | Self::Str(s) if is_strict_uint(s) => s
                .parse::<u128>()
                .map_err(|_| format!("field '{key}' must be an unsigned integer")),
            _ => Err(format!("field '{key}' must be an unsigned integer")),
        }
    }

    /// Reads a required `u64` field.
    pub fn get_u64(&self, key: &str) -> Result<u64, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            Some(Self::Number(s)) | Some(Self::Str(s)) if is_strict_uint(s) => s
                .parse::<u64>()
                .map_err(|_| format!("field '{key}' must be a u64")),
            _ => Err(format!("field '{key}' must be an unsigned integer")),
        }
    }

    /// Extracts a string slice from a JSON string value.
    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err("expected JSON string".to_string()),
        }
    }

    /// Reads an optional `u128` field with a default.
    pub fn get_u128_or(&self, key: &str, default: u128) -> Result<u128, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Number(s)) | Some(Self::Str(s)) if is_strict_uint(s) => s
                .parse::<u128>()
                .map_err(|_| format!("field '{key}' must be a u128")),
            Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
        }
    }

    /// Reads an optional `u64` field with a default.
    pub fn get_u64_or(&self, key: &str, default: u64) -> Result<u64, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Number(s)) | Some(Self::Str(s)) if is_strict_uint(s) => s
                .parse::<u64>()
                .map_err(|_| format!("field '{key}' must be a u64")),
            Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
        }
    }

    /// Reads an optional `bool` field with a default.
    pub fn get_bool_or(&self, key: &str, default: bool) -> Result<bool, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("field '{key}' must be a boolean")),
        }
    }

    /// Reads a required string field.
    pub fn get_str<'a>(&'a self, key: &str) -> Result<&'a str, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            Some(Self::Str(s)) => Ok(s.as_str()),
            Some(_) => Err(format!("field '{key}' must be a string")),
            None => Err(format!("missing required field '{key}'")),
        }
    }

    /// Reads an optional string field with a default.
    pub fn get_str_or<'a>(&'a self, key: &str, default: &'a str) -> Result<&'a str, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Str(s)) => Ok(s.as_str()),
            Some(_) => Err(format!("field '{key}' must be a string")),
        }
    }

    /// Reads an optional array of strings.
    pub fn get_str_array_or_empty(&self, key: &str) -> Result<Vec<String>, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(Vec::new()),
            Some(Self::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Self::Str(s) => out.push(s.clone()),
                        _ => return Err(format!("field '{key}' must contain strings")),
                    }
                }
                Ok(out)
            }
            Some(_) => Err(format!("field '{key}' must be an array")),
        }
    }
}

/// Escapes a string safely for embedding inside JSON double quotes.
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Maximum JSON nesting depth (defends against stack-overflow DoS).
const MAX_JSON_DEPTH: usize = 64;

#[inline]
fn is_strict_uint(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn consume(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.src.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}', found '{}' at byte {}",
                expected as char, b as char, self.pos
            )),
            None => Err(format!(
                "unexpected EOF waiting for '{}'",
                expected as char
            )),
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
            None => Err("unexpected EOF".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.consume(b'"')?;
        let mut out = Vec::new();
        while let Some(&b) = self.src.get(self.pos) {
            self.pos += 1;
            if b == b'"' {
                return String::from_utf8(out)
                    .map_err(|_| "invalid UTF-8 sequence in JSON string".to_string());
            }
            if b == b'\\' {
                let esc = *self
                    .src
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'u' => {
                        let end = self
                            .pos
                            .checked_add(4)
                            .ok_or_else(|| "unterminated \\u escape".to_string())?;
                        let hex = self
                            .src
                            .get(self.pos..end)
                            .ok_or_else(|| "unterminated \\u escape".to_string())?;
                        if !hex.iter().all(u8::is_ascii_hexdigit) {
                            return Err("invalid \\u hex digits".to_string());
                        }
                        let hex_str = std::str::from_utf8(hex)
                            .map_err(|_| "invalid \\u escape".to_string())?;
                        let code = u16::from_str_radix(hex_str, 16)
                            .map_err(|_| "invalid \\u hex digits".to_string())?;
                        self.pos = end;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self
                                .pos
                                .checked_add(2)
                                .and_then(|e| self.src.get(self.pos..e))
                                != Some(b"\\u")
                            {
                                return Err("missing low surrogate".to_string());
                            }
                            self.pos += 2;
                            let low_end = self
                                .pos
                                .checked_add(4)
                                .ok_or_else(|| "unterminated low surrogate".to_string())?;
                            let low_hex = self
                                .src
                                .get(self.pos..low_end)
                                .ok_or_else(|| "unterminated low surrogate".to_string())?;
                            if !low_hex.iter().all(u8::is_ascii_hexdigit) {
                                return Err("invalid low surrogate hex".to_string());
                            }
                            let low_str = std::str::from_utf8(low_hex)
                                .map_err(|_| "invalid low surrogate".to_string())?;
                            let low = u16::from_str_radix(low_str, 16)
                                .map_err(|_| "invalid low surrogate hex".to_string())?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate range".to_string());
                            }
                            self.pos = low_end;
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            char::from_u32(combined)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?
                        } else {
                            char::from_u32(u32::from(code)).ok_or_else(|| {
                                "invalid unicode scalar value in \\u escape".to_string()
                            })?
                        };
                        let mut enc = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                    }
                    _ => return Err(format!("unsupported escape '\\{}'", esc as char)),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            } else {
                out.push(b);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.src.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.src.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b) if (b'1'..=b'9').contains(b) => {
                while self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.src.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err("invalid JSON fraction".to_string());
            }
            while self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.src.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err("invalid JSON exponent".to_string());
            }
            while self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "invalid utf8 in number".to_string())?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn enter_container(&mut self) -> Result<(), String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.depth += 1;
        Ok(())
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.enter_container()?;
        self.consume(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in array".to_string()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.enter_container()?;
        self.consume(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            let key = self.parse_string()?;
            self.consume(b':')?;
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON object key '{key}'"));
            }
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected ',' or '}' in object".to_string()),
            }
        }
    }
}

/// Parses a JSON document string into a [`JsonValue`].
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(format!("trailing bytes at position {}", parser.pos));
    }
    Ok(val)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rejects_excessive_nesting_depth() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(parse_json(&deep).is_err());
    }

    #[test]
    fn parses_multibyte_utf8_and_unicode_escape() {
        let val = parse_json("{\"label\":\"café\",\"esc\":\"caf\\u00e9\",\"pair\":\"\\uD83D\\uDE00\"}").unwrap();
        assert_eq!(val.get_str("label").unwrap(), "café");
        assert_eq!(val.get_str("esc").unwrap(), "café");
        assert_eq!(val.get_str("pair").unwrap(), "😀");

        // Duplicate object keys, raw control characters, and signed \u escapes must be rejected.
        assert!(parse_json("{\"a\":1,\"a\":2}").is_err());
        assert!(parse_json("{\"a\":\"bad\nline\"}").is_err());
        assert!(parse_json("{\"a\":\"\\u+041\"}").is_err());
        assert!(parse_json("{\"a\":\"\\uD83D\\u+E00\"}").is_err());
    }
}
