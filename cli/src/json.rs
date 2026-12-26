//! Minimal strict JSON parser for zero-dependency CLI witness loading.

use std::collections::BTreeMap;

/// Parsed JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Result<&BTreeMap<String, JsonValue>, String> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err("expected JSON object".to_string()),
        }
    }

    pub fn get_u128(&self, key: &str) -> Result<u128, String> {
        let obj = self.as_object()?;
        let val = obj
            .get(key)
            .ok_or_else(|| format!("missing required field '{key}'"))?;
        match val {
            Self::Number(s) => s
                .parse::<u128>()
                .map_err(|_| format!("field '{key}' must be an unsigned integer")),
            Self::Str(s) => s
                .parse::<u128>()
                .map_err(|_| format!("field '{key}' must be an unsigned integer")),
            _ => Err(format!("field '{key}' must be a number or numeric string")),
        }
    }

    pub fn get_u64_or(&self, key: &str, default: u64) -> Result<u64, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Number(s)) | Some(Self::Str(s)) => s
                .parse::<u64>()
                .map_err(|_| format!("field '{key}' must be a u64")),
            Some(_) => Err(format!("field '{key}' must be a number")),
        }
    }

    pub fn get_u128_or(&self, key: &str, default: u128) -> Result<u128, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Number(s)) | Some(Self::Str(s)) => s
                .parse::<u128>()
                .map_err(|_| format!("field '{key}' must be a u128")),
            Some(_) => Err(format!("field '{key}' must be a number")),
        }
    }

    pub fn get_bool_or(&self, key: &str, default: bool) -> Result<bool, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("field '{key}' must be a boolean")),
        }
    }

    pub fn get_str_or<'a>(&'a self, key: &str, default: &'a str) -> Result<&'a str, String> {
        let obj = self.as_object()?;
        match obj.get(key) {
            None => Ok(default),
            Some(Self::Str(s)) => Ok(s.as_str()),
            Some(_) => Err(format!("field '{key}' must be a string")),
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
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
        let mut out = String::new();
        while let Some(&b) = self.src.get(self.pos) {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .src
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err(format!("unsupported escape '\\{}'", esc as char)),
                }
            } else {
                out.push(b as char);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.src.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.src.get(self.pos) {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "invalid utf8 in number".to_string())?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.consume(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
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
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in array".to_string()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.consume(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            let key = self.parse_string()?;
            self.consume(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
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
