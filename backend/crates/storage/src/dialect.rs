//! SQL 方言适配层。
//!
//! 生产仓储的 SQL 以 MySQL 语法书写；SQLite 模式在**执行前**统一经过本模块的
//! 翻译器，去掉 MySQL 优化器提示并把 MySQL 专属函数改写为 SQLite JSON1 /
//! 标准 SQL 等价形式。绑定参数在翻译前后完全一致，所有用户输入仍走参数绑定。

use std::borrow::Cow;
use std::marker::PhantomData;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{Arguments, Database, Decode, Encode, Executor, FromRow, IntoArguments, Type};
use uuid::Uuid;

/// 运行时后端。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    MySql,
}

impl Backend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::MySql => "mysql",
        }
    }
}

/// 当前 SQL 方言。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dialect {
    pub backend: Backend,
}

impl Dialect {
    pub const SQLITE: Self = Self {
        backend: Backend::Sqlite,
    };
    pub const MYSQL: Self = Self {
        backend: Backend::MySql,
    };
}

/// 两个后端共同支持的类型约束。实现只对 MySQL / SQLite 提供，
/// 因此仓储里的泛型函数只需要 `DB: SqlBackend` 即可得到全部 Encode/Decode 能力。
pub trait SqlBackend: Database
where
    for<'a> <Self as Database>::Arguments<'a>: IntoArguments<'a, Self>,
    for<'c> &'c mut <Self as Database>::Connection:
        Executor<'c, Database = Self>,
    for<'a> String: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> &'a str: Encode<'a, Self> + Type<Self>,
    for<'a> Uuid: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> DateTime<Utc>: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> Value: Type<Self>,
    for<'a> sqlx::types::Json<Value>: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> bool: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> i8: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> i16: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> i32: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> i64: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> u16: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> u32: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
    for<'a> f64: Encode<'a, Self> + Type<Self> + Decode<'a, Self>,
{
}

impl SqlBackend for sqlx::MySql {}
impl SqlBackend for sqlx::Sqlite {}

/// 把 MySQL 方言 SQL 翻译为当前方言。MySQL 原样返回。
pub fn translate_sql<'a>(sql: &'a str, dialect: Dialect) -> Cow<'a, str> {
    if dialect.backend == Backend::MySql {
        return Cow::Borrowed(sql);
    }
    let chars: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len() + 64);
    let mut i = 0usize;
    while i < chars.len() {
        // MySQL 优化器提示：SQLite 不认识，直接删除。
        if starts_at(&chars, i, "/*+") {
            if let Some(end) = find_seq(&chars, i + 3, "*/") {
                i = end + 2;
                continue;
            }
        }
        if is_ident_start(chars[i]) {
            let start = i;
            i += 1;
            while i < chars.len() && is_ident_char(chars[i]) {
                i += 1;
            }
            let name: String = chars[start..i].iter().collect();
            let mut look = i;
            while look < chars.len() && chars[look].is_whitespace() {
                look += 1;
            }
            if look < chars.len() && chars[look] == '(' {
                let end = matching_paren(&chars, look).unwrap_or(chars.len() - 1);
                let args: String = chars[look + 1..end].iter().collect();
                write_function(&name, &args, &mut out);
                i = end + 1;
                continue;
            }
            if name.eq_ignore_ascii_case("CHARACTER")
                || name.eq_ignore_ascii_case("COLLATE")
                || name.eq_ignore_ascii_case("UNSIGNED")
            {
                // 由 CAST 参数变换与下方规则处理；此处保留普通标识符。
            }
            out.push_str(&name);
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    // 去掉残留的 MySQL 字符集与排序规则声明。
    let out = strip_case_insensitive(&out, "CHARACTER SET UTF8MB4");
    let out = strip_case_insensitive(&out, "COLLATE UTF8MB4_0900_AI_CI");
    let out = strip_case_insensitive(&out, "COLLATE UTF8MB4_UNICODE_CI");
    // MySQL 索引提示（如 `FORCE INDEX (idx_type_time)`）在 SQLite 中是语法
    // 错误（`near "FORCE"`）：SQLite 无对应语法，且删除不影响语义正确性。
    let out = strip_index_hints(&out);
    let out = regex_replace_ci(&out, "INSERT IGNORE INTO", "INSERT OR IGNORE INTO");
    let out = regex_replace_ci(&out, "ON DUPLICATE KEY UPDATE", "ON CONFLICT DO UPDATE SET");
    let out = replace_values_calls(&out);
    Cow::Owned(out)
}

/// 剥离 MySQL 索引提示：`[FORCE|IGNORE|USE] INDEX (name[, ...])` 整段删除。
/// 只在提示词前是非标识符字符（或串首）时生效，避免误伤含 index 的列名/别名。
fn strip_index_hints(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let lower: Vec<char> = input.to_ascii_lowercase().chars().collect();
    let words: [&[char]; 3] = [&['f', 'o', 'r', 'c', 'e'], &['i', 'g', 'n', 'o', 'r', 'e'], &['u', 's', 'e']];
    let index_word: &[char] = &['i', 'n', 'd', 'e', 'x'];
    let mut i = 0usize;
    while i < chars.len() {
        let boundary_before = i == 0 || !lower[i - 1].is_ascii_alphanumeric() && lower[i - 1] != '_';
        let mut matched = false;
        if boundary_before {
            for word in words {
                if lower[i..].starts_with(word) {
                    let mut j = i + word.len();
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                    if lower[j..].starts_with(index_word) {
                        j += index_word.len();
                        while j < chars.len() && chars[j].is_whitespace() {
                            j += 1;
                        }
                        if j < chars.len() && chars[j] == '(' {
                            if let Some(end) = matching_paren(&chars, j) {
                                i = end + 1;
                                while i < chars.len() && chars[i].is_whitespace() {
                                    i += 1;
                                }
                                matched = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if matched {
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn starts_at(chars: &[char], at: usize, needle: &str) -> bool {
    let needle: Vec<char> = needle.chars().collect();
    if at + needle.len() > chars.len() {
        return false;
    }
    chars[at..at + needle.len()] == needle[..]
}

fn find_seq(chars: &[char], from: usize, needle: &str) -> Option<usize> {
    let needle: Vec<char> = needle.chars().collect();
    (from..chars.len().saturating_sub(needle.len() - 1))
        .find(|&i| chars[i..i + needle.len()] == needle[..])
}

fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut i = open;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == q {
                if i + 1 < chars.len() && chars[i + 1] == q {
                    i += 1;
                } else {
                    quote = None;
                }
            }
        } else if c == '\'' || c == '"' || c == '`' {
            quote = Some(c);
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// 按顶层逗号切分函数参数（保留引号与嵌套括号）。
fn split_args(args: &str) -> Vec<String> {
    let chars: Vec<char> = args.chars().collect();
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            current.push(c);
            if c == q {
                if i + 1 < chars.len() && chars[i + 1] == q {
                    current.push(chars[i + 1]);
                    i += 1;
                } else {
                    quote = None;
                }
            }
        } else if c == '\'' || c == '"' || c == '`' {
            quote = Some(c);
            current.push(c);
        } else if c == '(' {
            depth += 1;
            current.push(c);
        } else if c == ')' {
            depth -= 1;
            current.push(c);
        } else if c == ',' && depth == 0 {
            parts.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(c);
        }
        i += 1;
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    parts
}

fn inner_translate(args: &str) -> String {
    match translate_sql(args, Dialect::SQLITE) {
        Cow::Borrowed(s) => s.to_string(),
        Cow::Owned(s) => s,
    }
}

/// JSON_QUOTE(?)/JSON_QUOTE('"x"') 在 SQLite 下的等价形式。
///
/// 返回值必须是可以直接出现在 `value = <这里>` 的 SQL 片段：
/// - `'"command_line"'` 这类 MySQL JSON 字符串字面量 → SQL 单引号字面量 `'command_line'`；
///   绝不能输出裸标识符（`value = command_line` 会被解析为列名，
///   在 DQS=0 的 SQLite 下报 `no such column`）。
/// - `JSON_QUOTE(?)` 绑定形式 → 裸 `?`：`json_each` 的 `value` 已是去引号
///   的标量文本，与 MySQL `JSON_CONTAINS` 的成员匹配语义一致；
///   输出 `json_quote(?)` 会得到带引号的 JSON 文本，永远匹配不上。
fn unquote_json_literal(arg: &str) -> String {
    let arg = arg.trim();
    if arg.len() >= 2 && arg.starts_with('\'') && arg.ends_with('\'') {
        let raw = &arg[1..arg.len() - 1].replace("''", "'");
        if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
            // JSON 字符串字面量文本 -> SQL 单引号字面量（去掉 JSON 引号）。
            let inner = raw[1..raw.len() - 1].replace('\'', "''");
            return format!("'{inner}'");
        }
        let escaped = raw.replace('\'', "''");
        return format!("'{escaped}'");
    }
    if arg.to_ascii_uppercase().starts_with("JSON_QUOTE(") {
        // 绑定参数是裸字符串值，与 json_each 的 value 直接比较。
        let chars: Vec<char> = arg.chars().collect();
        if let Some(end) = matching_paren(&chars, chars.iter().position(|c| *c == '(').unwrap()) {
            let inner: String = chars[chars.iter().position(|c| *c == '(').unwrap() + 1..end]
                .iter()
                .collect();
            return inner_translate(inner.trim());
        }
    }
    inner_translate(arg)
}

fn write_function(name: &str, args: &str, out: &mut String) {
    let upper = name.to_ascii_uppercase();
    let parts = split_args(args);
    match upper.as_str() {
        "JSON_UNQUOTE" => {
            // SQLite 的 json_extract 直接返回反引号外的标量文本。
            let inner = args.trim();
            if inner.to_ascii_uppercase().starts_with("JSON_EXTRACT(") {
                out.push_str(&inner_translate(inner));
            } else if let Some(first) = parts.first() {
                out.push_str(&inner_translate(first));
            } else {
                out.push_str("NULL");
            }
        }
        "JSON_EXTRACT" => {
            out.push_str("json_extract(");
            out.push_str(&inner_translate(args));
            out.push(')');
        }
        "JSON_TYPE" => {
            // MySQL 返回大写类型名（ARRAY/OBJECT），SQLite 返回小写；统一大写。
            out.push_str("upper(json_type(");
            out.push_str(&inner_translate(args));
            out.push_str("))");
        }
        "JSON_LENGTH" => {
            // 数组与对象都可用 json_each 计数，语义与 MySQL JSON_LENGTH 的一级元素数一致。
            out.push_str("(SELECT count(*) FROM json_each(");
            out.push_str(&inner_translate(args));
            out.push_str("))");
        }
        "JSON_CONTAINS_PATH" => {
            if parts.len() >= 3 {
                out.push_str("json_extract(");
                out.push_str(&inner_translate(&parts[0]));
                out.push_str(", ");
                out.push_str(&inner_translate(&parts[2]));
                out.push_str(") IS NOT NULL");
            } else {
                out.push_str("json_valid(");
                out.push_str(&inner_translate(args));
                out.push(')');
            }
        }
        "JSON_CONTAINS" => {
            if parts.len() >= 2 {
                out.push_str("EXISTS (SELECT 1 FROM json_each(");
                out.push_str(&inner_translate(&parts[0]));
                out.push_str(") WHERE value = ");
                out.push_str(&unquote_json_literal(&parts[1]));
                out.push(')');
            } else {
                out.push_str("json_valid(");
                out.push_str(&inner_translate(args));
                out.push(')');
            }
        }
        "JSON_QUOTE" => {
            out.push_str("json_quote(");
            out.push_str(&inner_translate(args));
            out.push(')');
        }
        "JSON_STORAGE_SIZE" => {
            if let Some(first) = parts.first() {
                out.push_str("length(cast(");
                out.push_str(&inner_translate(first));
                out.push_str(" as blob))");
            } else {
                out.push_str("0");
            }
        }
        "JSON_SEARCH" => {
            // 生产查询不使用 JSON_SEARCH；此处保留保守等价，避免静默错误。
            out.push_str("json_extract(");
            out.push_str(&inner_translate(args));
            out.push(')');
        }
        "CONCAT" => {
            out.push('(');
            for (index, part) in parts.iter().enumerate() {
                if index > 0 {
                    out.push_str(" || ");
                }
                out.push_str(&inner_translate(part));
            }
            out.push(')');
        }
        "SUBSTRING" => {
            out.push_str("substr(");
            out.push_str(&inner_translate(args));
            out.push(')');
        }
        "CAST" => {
            let translated = inner_translate(args);
            let translated = translated
                .replace("AS CHAR CHARACTER SET UTF8MB4", "AS TEXT")
                .replace("AS CHAR CHARACTER SET utf8mb4", "AS TEXT")
                .replace("AS SIGNED INTEGER", "AS INTEGER")
                .replace("AS SIGNED", "AS INTEGER")
                .replace("AS UNSIGNED", "AS INTEGER")
                .replace("AS DECIMAL", "AS REAL");
            out.push_str("cast(");
            out.push_str(&translated);
            out.push(')');
        }
        _ => {
            out.push_str(name);
            out.push('(');
            out.push_str(&inner_translate(args));
            out.push(')');
        }
    }
}

fn strip_case_insensitive(input: &str, needle: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find(&needle_lower) {
        let start = offset + pos;
        out.push_str(&rest[..start]);
        rest = &rest[start + needle.len()..];
        offset = start + needle.len();
    }
    out.push_str(rest);
    out
}

/// 绑定参数的拥有值表示。构造时即转为拥有类型，-build 时可编码到任意
/// 生命周期的 `Arguments`，避免把 builder 的 borrow 生命周期和绑定值生命周期耦合。
#[derive(Debug, Clone)]
enum Arg {
    Text(String),
    Uuid(Uuid),
    Time(DateTime<Utc>),
    Json(Value),
    Bool(bool),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    U16(i64),
    U32(i64),
    F64(f64),
    Null,
}

impl From<String> for Arg { fn from(v: String) -> Self { Self::Text(v) } }
impl From<&str> for Arg { fn from(v: &str) -> Self { Self::Text(v.to_string()) } }
impl From<&String> for Arg { fn from(v: &String) -> Self { Self::Text(v.clone()) } }
impl From<Uuid> for Arg { fn from(v: Uuid) -> Self { Self::Uuid(v) } }
impl From<DateTime<Utc>> for Arg { fn from(v: DateTime<Utc>) -> Self { Self::Time(v) } }
impl From<Value> for Arg { fn from(v: Value) -> Self { Self::Json(v) } }
impl From<sqlx::types::Json<Value>> for Arg {
    fn from(v: sqlx::types::Json<Value>) -> Self { Self::Json(v.0) }
}
impl From<bool> for Arg { fn from(v: bool) -> Self { Self::Bool(v) } }
impl From<i8> for Arg { fn from(v: i8) -> Self { Self::I8(v) } }
impl From<i16> for Arg { fn from(v: i16) -> Self { Self::I16(v) } }
impl From<i32> for Arg { fn from(v: i32) -> Self { Self::I32(v) } }
impl From<i64> for Arg { fn from(v: i64) -> Self { Self::I64(v) } }
impl From<u16> for Arg { fn from(v: u16) -> Self { Self::U16(v as i64) } }
impl From<u32> for Arg { fn from(v: u32) -> Self { Self::U32(v as i64) } }
impl From<f64> for Arg { fn from(v: f64) -> Self { Self::F64(v) } }
impl<T: Into<Arg>> From<Option<T>> for Arg {
    fn from(v: Option<T>) -> Self { v.map(Into::into).unwrap_or(Arg::Null) }
}

impl Arg {
    fn add_to<'a, DB: Database>(&self, arguments: &mut DB::Arguments<'a>)
    where
        for<'b> String: Encode<'b, DB> + Type<DB>,
        for<'b> Option<String>: Encode<'b, DB> + Type<DB>,
        for<'b> Uuid: Encode<'b, DB> + Type<DB>,
        for<'b> DateTime<Utc>: Encode<'b, DB> + Type<DB>,
        for<'b> sqlx::types::Json<Value>: Encode<'b, DB> + Type<DB>,
        for<'b> bool: Encode<'b, DB> + Type<DB>,
        for<'b> i8: Encode<'b, DB> + Type<DB>,
        for<'b> i16: Encode<'b, DB> + Type<DB>,
        for<'b> i32: Encode<'b, DB> + Type<DB>,
        for<'b> i64: Encode<'b, DB> + Type<DB>,
        for<'b> f64: Encode<'b, DB> + Type<DB>,
    {
        match self {
            Self::Text(v) => { let _ = arguments.add(v.clone()); }
            Self::Uuid(v) => { let _ = arguments.add(*v); }
            Self::Time(v) => { let _ = arguments.add(*v); }
            Self::Json(v) => { let _ = arguments.add(sqlx::types::Json(v.clone())); }
            Self::Bool(v) => { let _ = arguments.add(*v); }
            Self::I8(v) => { let _ = arguments.add(*v); }
            Self::I16(v) => { let _ = arguments.add(*v); }
            Self::I32(v) => { let _ = arguments.add(*v); }
            Self::I64(v) => { let _ = arguments.add(*v); }
            Self::U16(v) => { let _ = arguments.add(*v); }
            Self::U32(v) => { let _ = arguments.add(*v); }
            Self::F64(v) => { let _ = arguments.add(*v); }
            Self::Null => { let _ = arguments.add(Option::<String>::None); }
        }
    }
}


fn regex_replace_ci(input: &str, from: &str, to: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = from.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find(&needle) {
        let start = offset + pos;
        out.push_str(&rest[..start]);
        out.push_str(to);
        rest = &rest[start + from.len()..];
        offset = start + from.len();
    }
    out.push_str(rest);
    out
}

/// MySQL `VALUES(col)`  upsert 引用改写为 SQLite `excluded.col`。
fn replace_values_calls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let slice: String = chars[i..].iter().take(6).collect();
        let prev = chars[..i].iter().rev().find(|c| !c.is_whitespace()).copied();
        if slice.eq_ignore_ascii_case("VALUES") && prev == Some('=') {
            let mut j = i + 6;
            while j < chars.len() && chars[j].is_whitespace() { j += 1; }
            if j < chars.len() && chars[j] == '(' {
                if let Some(end) = matching_paren(&chars, j) {
                    let column: String = chars[j + 1..end].iter().collect();
                    if column.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        out.push_str("excluded.");
                        out.push_str(column.trim());
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 方言感知的查询构造器：保留 sqlx 的参数绑定，同时把最终 SQL 交给翻译器。
pub struct DialectQueryBuilder<DB: Database> {
    sql: String,
    args: Vec<Arg>,
    dialect: Dialect,
    _db: PhantomData<DB>,
}

impl<DB: Database> DialectQueryBuilder<DB>
where
    for<'a> DB::Arguments<'a>: IntoArguments<'a, DB>,
    for<'a> String: Encode<'a, DB> + Type<DB>,
    for<'a> Option<String>: Encode<'a, DB> + Type<DB>,
    for<'a> Uuid: Encode<'a, DB> + Type<DB>,
    for<'a> DateTime<Utc>: Encode<'a, DB> + Type<DB>,
    for<'a> sqlx::types::Json<Value>: Encode<'a, DB> + Type<DB>,
    for<'a> bool: Encode<'a, DB> + Type<DB>,
    for<'a> i8: Encode<'a, DB> + Type<DB>,
    for<'a> i16: Encode<'a, DB> + Type<DB>,
    for<'a> i32: Encode<'a, DB> + Type<DB>,
    for<'a> i64: Encode<'a, DB> + Type<DB>,
    for<'a> f64: Encode<'a, DB> + Type<DB>,
{
    pub fn new(dialect: Dialect, initial: impl Into<String>) -> Self {
        Self { sql: initial.into(), args: Vec::new(), dialect, _db: PhantomData }
    }

    pub fn push(&mut self, fragment: impl AsRef<str>) -> &mut Self {
        self.sql.push_str(fragment.as_ref());
        self
    }

    pub fn push_bind<T: Into<Arg>>(&mut self, value: T) -> &mut Self {
        self.sql.push('?');
        self.args.push(value.into());
        self
    }

    pub fn push_values<'a, I, T, F>(&'a mut self, values: I, mut make: F) -> &mut Self
    where
        I: IntoIterator<Item = T>,
        F: FnMut(Separated<'_, DB>, T),
    {
        self.push(" VALUES ");
        let mut first_row = true;
        for item in values {
            if !first_row { self.push(", "); }
            first_row = false;
            self.push("(");
            make(self.separated(", "), item);
            self.push(")");
        }
        self
    }

    pub fn separated(&mut self, separator: impl std::fmt::Display) -> Separated<'_, DB> {
        Separated { builder: self, separator: separator.to_string(), first: true }
    }

    pub fn build_query_as<'a, T>(&'a mut self) -> sqlx::query::QueryAs<'a, DB, T, DB::Arguments<'a>>
    where
        T: for<'r> FromRow<'r, DB::Row>,
    {
        let arguments = self.take_arguments();
        let sql = self.translated_sql();
        sqlx::query_as_with::<DB, T, _>(sql, arguments)
    }

    pub fn build_query<'a>(&'a mut self) -> sqlx::query::Query<'a, DB, DB::Arguments<'a>> {
        let arguments = self.take_arguments();
        let sql = self.translated_sql();
        sqlx::query_with::<DB, _>(sql, arguments)
    }

    pub fn build_query_scalar<'a, T>(&'a mut self) -> sqlx::query::QueryScalar<'a, DB, T, DB::Arguments<'a>>
    where
        (T,): for<'r> FromRow<'r, DB::Row>,
    {
        let arguments = self.take_arguments();
        let sql = self.translated_sql();
        sqlx::query_scalar_with::<DB, T, _>(sql, arguments)
    }

    fn take_arguments<'a>(&mut self) -> DB::Arguments<'a> {
        let mut arguments = <DB::Arguments<'a> as Default>::default();
        for value in &self.args {
            value.add_to(&mut arguments);
        }
        arguments
    }

    fn translated_sql(&mut self) -> &str {
        let translated = match translate_sql(&self.sql, self.dialect) {
            Cow::Borrowed(s) => s.to_string(),
            Cow::Owned(s) => s,
        };
        self.sql = translated;
        &self.sql
    }

    pub fn sql(&self) -> &str { &self.sql }
}

pub struct Separated<'a, DB: Database> {
    builder: &'a mut DialectQueryBuilder<DB>,
    separator: String,
    first: bool,
}

impl<DB: Database> Separated<'_, DB>
where
    for<'a> DB::Arguments<'a>: IntoArguments<'a, DB>,
    for<'a> String: Encode<'a, DB> + Type<DB>,
    for<'a> Option<String>: Encode<'a, DB> + Type<DB>,
    for<'a> Uuid: Encode<'a, DB> + Type<DB>,
    for<'a> DateTime<Utc>: Encode<'a, DB> + Type<DB>,
    for<'a> sqlx::types::Json<Value>: Encode<'a, DB> + Type<DB>,
    for<'a> bool: Encode<'a, DB> + Type<DB>,
    for<'a> i8: Encode<'a, DB> + Type<DB>,
    for<'a> i16: Encode<'a, DB> + Type<DB>,
    for<'a> i32: Encode<'a, DB> + Type<DB>,
    for<'a> i64: Encode<'a, DB> + Type<DB>,
    for<'a> f64: Encode<'a, DB> + Type<DB>,
{
    pub fn push(&mut self, fragment: impl AsRef<str>) -> &mut Self {
        if !self.first { self.builder.push(&self.separator); }
        self.first = false;
        self.builder.push(fragment);
        self
    }

    pub fn push_unseparated(&mut self, fragment: impl AsRef<str>) -> &mut Self {
        self.builder.push(fragment);
        self
    }

    pub fn push_bind<T: Into<Arg>>(&mut self, value: T) -> &mut Self {
        if !self.first { self.builder.push(&self.separator); }
        self.first = false;
        self.builder.push_bind(value);
        self
    }
}

/// 根据运行时后端把泛型实现分派到具体的连接池。
#[macro_export]
macro_rules! with_db {
    ($db:expr, |$pool:ident, $dialect:ident| $body:expr) => {{
        match $db.inner() {
            $crate::dialect::DbInner::MySql(pool) => {
                let $pool = pool;
                let $dialect = $crate::dialect::Dialect::MYSQL;
                $body
            }
            $crate::dialect::DbInner::Sqlite(pool) => {
                let $pool = pool;
                let $dialect = $crate::dialect::Dialect::SQLITE;
                $body
            }
        }
    }};
}

/// `with_db` 使用的池枚举；对 storage 外部不可见。
#[derive(Debug)]
pub enum DbInner<'a> {
    MySql(&'a sqlx::MySqlPool),
    Sqlite(&'a sqlx::SqlitePool),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_sql_is_untouched() {
        let sql = "SELECT /*+ MAX_EXECUTION_TIME(750) */ JSON_EXTRACT(payload, '$.x') FROM security_event";
        assert_eq!(translate_sql(sql, Dialect::MYSQL), sql);
    }

    #[test]
    fn sqlite_translates_hints_json_and_cast() {
        let sql = "SELECT /*+ MAX_EXECUTION_TIME(750) */ CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path')) AS CHAR CHARACTER SET utf8mb4), CAST(JSON_EXTRACT(payload, '$.n') AS SIGNED), CONCAT('a', 'b'), JSON_TYPE(payload) FROM security_event";
        let out = translate_sql(sql, Dialect::SQLITE);
        assert!(!out.contains("MAX_EXECUTION_TIME"));
        assert!(out.contains("json_extract(payload, '$.path')"));
        assert!(out.contains("cast("));
        assert!(out.contains("AS INTEGER"));
        assert!(out.contains("'a' || 'b'"));
        assert!(out.contains("upper(json_type(payload))"));
        assert!(!out.to_ascii_lowercase().contains("character set"));
    }

    #[test]
    fn sqlite_translates_json_contains() {
        let sql = "JSON_CONTAINS(JSON_EXTRACT(payload, '$.answer_ips'), JSON_QUOTE(?))";
        let out = translate_sql(sql, Dialect::SQLITE);
        // json_each 的 value 是去引号的标量文本，绑定值本身即裸字符串，直接比较。
        assert_eq!(
            out,
            "EXISTS (SELECT 1 FROM json_each(json_extract(payload, '$.answer_ips')) WHERE value = ?)"
        );
    }

    /// MySQL 双引号 JSON 字符串字面量必须翻译成 SQL 字面量；裸标识符会在
    /// DQS=0 的 SQLite 下报 `no such column`（进程列表 503 的根因）。
    #[test]
    fn sqlite_translates_json_contains_literal() {
        let sql = "JSON_CONTAINS(JSON_EXTRACT(payload, '$.completeness'), '\"command_line\"') = 0";
        let out = translate_sql(sql, Dialect::SQLITE);
        assert!(
            out.contains("WHERE value = 'command_line') = 0"),
            "actual: {out}"
        );
        assert!(!out.contains("= command_line"), "actual: {out}");
    }

    /// FORCE INDEX / IGNORE INDEX 在 SQLite 是语法错误，必须整体剥离。
    #[test]
    fn sqlite_strips_index_hints() {
        let sql = "SELECT event_id FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'network' ORDER BY event_time DESC LIMIT ?";
        let out = translate_sql(sql, Dialect::SQLITE);
        assert!(!out.to_ascii_uppercase().contains("FORCE INDEX"), "actual: {out}");
        assert!(!out.to_ascii_uppercase().contains("(IDX_TYPE_TIME)"), "actual: {out}");
        assert!(out.contains("WHERE event_type = 'network'"), "actual: {out}");
        // 不误伤含 "index" 的普通标识符。
        let plain = "SELECT index_name FROM t_index WHERE index_name = 'x'";
        let out2 = translate_sql(plain, Dialect::SQLITE);
        assert_eq!(out2, plain);
    }
}
