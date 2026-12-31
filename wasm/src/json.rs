//! Minimal pure-Rust JSON parser and escaper for `mote-wasm` (zero external dependencies).

use std::collections::BTreeMap;

/// Maximum JSON nesting depth allowed to prevent stack overflow on hostile input.
const MAX_JSON_DEPTH: usize = 64;

#[inline]
fn is_strict_uint(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Parsed JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    /// `null`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Numeric literal kept as exact raw string.
    Number(String),
    /// Decoded UTF-8 string.
    Str(String),
    /// Ordered array.
    Array(Vec<JsonValue>),
    /// Key-value object.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns an object map reference if this value is an object.
    pub fn as_object(&self) -> Result<&BTreeMap<String, JsonValue>, String> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err("expected JSON object".to_string()),
        }
    }

    /// Reads an optional string field, returning `default` if absent.
    pub fn get_str_or<'a>(&'a self, key: &str, default: &'a str) -> Result<&'a str, String> {
        match self.as_object()?.get(key) {
            None | Some(Self::Null) => Ok(default),
            Some(Self::Str(s)) => Ok(s.as_str()),
            Some(_) => Err(format!("field '{key}' must be a string")),
        }
    }

    /// Reads a required string field.
    pub fn get_str(&self, key: &str) -> Result<&str, String> {
        match self.as_object()?.get(key) {
            Some(Self::Str(s)) => Ok(s.as_str()),
            _ => Err(format!("missing or invalid string field '{key}'")),
        }
    }

    /// Reads an optional `u64` field (accepting integer or decimal string).
    pub fn get_u64_or(&self, key: &str, default: u64) -> Result<u64, String> {
        match self.as_object()?.get(key) {
            None | Some(Self::Null) => Ok(default),
            Some(Self::Number(s)) | Some(Self::Str(s)) if is_strict_uint(s) => s
                .parse::<u64>()
                .map_err(|_| format!("field '{key}' is not a valid u64")),
            Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
        }
    }

    /// Reads an optional `u128` field (accepting integer or decimal string).
    pub fn get_u128_or(&self, key: &str, default: u128) -> Result<u128, String> {
        match self.as_object()?.get(key) {
            None | Some(Self::Null) => Ok(default),
            Some(Self::Number(s)) | Some(Self::Str(s)) if is_strict_uint(s) => s
                .parse::<u128>()
                .map_err(|_| format!("field '{key}' is not a valid u128")),
            Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
        }
    }

    /// Reads an optional `bool` field.
    #[cfg(test)]
    pub fn get_bool_or(&self, key: &str, default: bool) -> Result<bool, String> {
        match self.as_object()?.get(key) {
            None | Some(Self::Null) => Ok(default),
            Some(Self::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("field '{key}' must be a bool")),
        }
    }
}

/// Escapes a UTF-8 string for safe embedding in a JSON string literal.
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out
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
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at position {}", expected as char, self.pos))
        }
    }

    fn enter_container(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        Ok(())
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
            Some(c) => Err(format!("unexpected byte '{c}' at position {}", self.pos)),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        self.skip_ws();
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at position {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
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
            _ => return Err("invalid number".to_string()),
        }
        if self.src.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err("invalid number fraction".to_string());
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
                return Err("invalid number exponent".to_string());
            }
            while self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let slice = self
            .src
            .get(self.pos..end)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid hex in \\u escape".to_string());
        }
        let s = std::str::from_utf8(slice).map_err(|_| "invalid \\u escape".to_string())?;
        self.pos = end;
        u16::from_str_radix(s, 16).map_err(|_| "invalid hex in \\u escape".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.consume(b'"')?;
        let mut out = Vec::new();
        while let Some(&b) = self.src.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string());
                }
                b'\\' => {
                    let esc = *self
                        .src
                        .get(self.pos)
                        .ok_or_else(|| "truncated escape sequence".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if self.src.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("missing low surrogate".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate".to_string());
                                }
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                char::from_u32(combined)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?
                            } else {
                                char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid unicode escape".to_string())?
                            };
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(format!("unsupported escape '\\{}'", esc as char)),
                    }
                }
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".to_string());
                }
                c => out.push(c),
            }
        }
        Err("unterminated JSON string".to_string())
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
                Some(b',') => self.pos += 1,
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
                Some(b',') => self.pos += 1,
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

/// Parses a JSON string into a [`JsonValue`].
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
mod tests {
    use super::*;

    #[test]
    fn rejects_signed_unicode_escape() {
        assert!(parse_json("{\"a\":\"\\u+041\"}").is_err());
        assert!(parse_json("{\"a\":\"\\uD83D\\u+E00\"}").is_err());
        assert!(parse_json("{\"a\":\"\\u0041\"}").is_ok());
    }

    #[test]
    fn fuzz_wasm_json_never_panics() {
        let alphabet = b"{}[]:,\"\\0123456789truefalsn+-eE.uAbCdEf/ \t\r\n";
        let mut state: u64 = 0x1337_C0DE_55AA_9988;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = String::new();
        for _ in 0..2000 {
            let len = (next_u64() as usize) % 128;
            s.clear();
            for _ in 0..len {
                s.push(alphabet[(next_u64() as usize) % alphabet.len()] as char);
            }
            let _ = parse_json(&s);
            let _ = escape_json(&s);
        }
    }
}
