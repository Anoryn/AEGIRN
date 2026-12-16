//! 排除路径匹配（R1-2）：按卷根与路径组件匹配，而不是原始子串包含。
//!
//! 旧实现 `path.to_lowercase().contains(fragment)` 存在两类缺陷：
//! - 子串误匹配：`\target\release\` 会命中包含该字面量的任何位置，无法区分
//!   路径组件边界、`..` 穿越、盘符限定等；
//! - 扩展路径漏配：`\\?\C:\Windows\System32\...`、正斜杠、UNC 路径与配置中的
//!   目录片段形态不一致时，`contains` 匹配不到。
//!
//! 本模块的规则（仅在无法确认时**保留**事件，绝不扩大过滤范围）：
//! - 只匹配纯 `Open`（由调用方/入口保证）；路径缺失、无法解析、命名空间不明
//!   （`\Device\...`、`\??\...`、`\\.\...`、`\\?\Volume{...}`、相对路径等）、
//!   含 `.` / `..` / `:`（ADS）组件的路径一律不匹配；
//! - `\\?\C:\...` 与 `C:/...` 归一到盘符路径，`\\?\UNC\server\share\...` 与
//!   `\\server\share\...` 归一到 UNC 根；
//! - 规则按路径组件连续匹配且要求对齐目录边界：命中项必须位于被排除目录的
//!   **后代**（存在后续组件），目录自身的事件保留；
//! - 带盘符/UNC 根的规则只匹配同一卷；无根规则（如 `\node_modules\`）在任意
//!   已识别卷根之后按完整组件匹配；
//! - 大小写按 Windows 默认不区分大小写（Unicode `to_lowercase`）；
//! - 重解析点（junction/symlink/挂载点）的目标无法从路径字符串判定：调用方
//!   已知对象为重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）时一律保留，本模块
//!   不解析、也不猜测任何链接目标。

use crate::file_event::FileEventKind;

/// Win32 文件属性：重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）。
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Root {
    Drive(char),
    Unc { server: String, share: String },
}

#[derive(Debug, Clone)]
struct ExclusionRule {
    /// `None` 表示卷无关的目录片段（如 `\target\release\`）。
    root: Option<Root>,
    /// 已小写化的目录路径组件（不含首尾分隔符）。
    components: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedPath {
    root: Root,
    components: Vec<String>,
}

/// 排除路径匹配器。构造时解析配置，运行期只做路径解析与组件比较。
#[derive(Debug, Clone, Default)]
pub struct ExcludedPathMatcher {
    rules: Vec<ExclusionRule>,
    invalid_entries: usize,
}

impl ExcludedPathMatcher {
    /// 解析配置中的排除目录。无法解析的条目被忽略（即保留对应事件），
    /// 不会退化为子串匹配。
    pub fn new(entries: &[String]) -> Self {
        let mut rules = Vec::new();
        let mut invalid_entries = 0;
        for entry in entries {
            match parse_rule(entry) {
                Some(rule) => rules.push(rule),
                None => invalid_entries += 1,
            }
        }
        Self {
            rules,
            invalid_entries,
        }
    }

    /// 有效规则数量。
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// 因格式无效被忽略的配置条目数量（事件按保留处理）。
    pub fn invalid_entries(&self) -> usize {
        self.invalid_entries
    }

    /// 判定事件是否应被路径过滤器抑制。
    ///
    /// 只有纯 `Open` 且路径明确位于已排除目录后代内才返回 `true`；
    /// `reparse_point` 为真（打开对象本身是重解析点、目标未知）时返回 `false`。
    pub fn should_filter(
        &self,
        kind: FileEventKind,
        path: Option<&str>,
        reparse_point: bool,
    ) -> bool {
        if kind != FileEventKind::Open || reparse_point {
            return false;
        }
        let Some(path) = path else {
            return false;
        };
        let Some(parsed) = parse_volume_path(path) else {
            return false;
        };
        self.rules.iter().any(|rule| rule.matches(&parsed))
    }
}

impl ExclusionRule {
    fn matches(&self, path: &ParsedPath) -> bool {
        let len = self.components.len();
        if len == 0 || path.components.len() <= len {
            // 必须位于被排除目录内部（存在至少一个后续组件）。
            return false;
        }
        let start = match &self.root {
            Some(root) => {
                if root != &path.root {
                    return false;
                }
                0
            }
            None => {
                let last_start = path.components.len() - len - 1;
                match (0..=last_start).find(|&start| {
                    path.components[start..start + len] == self.components[..]
                }) {
                    Some(start) => start,
                    None => return false,
                }
            }
        };
        path.components[start..start + len] == self.components[..]
    }
}

fn parse_rule(entry: &str) -> Option<ExclusionRule> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('/', "\\");
    let (root, components) = if normalized.starts_with("\\\\") || is_drive_absolute(&normalized) {
        // 带卷根的规则（盘符、UNC、扩展长度路径）。
        let parsed = parse_volume_path(&normalized)?;
        (Some(parsed.root), parsed.components)
    } else if let Some(rest) = normalized.strip_prefix('\\') {
        // 卷无关的目录片段：`\target\release\`。
        let components = normalize_components(rest.split('\\'))?;
        (None, components)
    } else {
        // 裸组件序列（不带前导分隔符）：按完整组件匹配，不做前缀匹配。
        let components = normalize_components(normalized.split('\\'))?;
        (None, components)
    };
    if components.is_empty() {
        return None;
    }
    Some(ExclusionRule { root, components })
}

fn is_drive_absolute(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
}

fn parse_volume_path(raw: &str) -> Option<ParsedPath> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let normalized = raw.replace('/', "\\");
    // 扩展长度前缀：`\\?\C:\...` / `\\?\UNC\server\share\...`。
    // `\\?\Volume{...}`、`\\?\GLOBALROOT\...` 等未知命名空间一律不解析。
    if let Some(rest) = normalized.strip_prefix("\\\\?\\") {
        if rest.len() >= 4 && rest.as_bytes()[..4].eq_ignore_ascii_case(b"unc\\") {
            return parse_unc(&rest[4..]);
        }
        return parse_drive(rest);
    }
    // 设备/本地对象命名空间：不做映射，保留事件。
    if normalized.starts_with("\\\\.\\") || normalized.starts_with("\\??\\") {
        return None;
    }
    if let Some(rest) = normalized.strip_prefix("\\\\") {
        return parse_unc(rest);
    }
    // 单反斜杠开头（`\Device\...`、`\SystemRoot\...`、根相对路径）或相对路径：保留。
    if normalized.starts_with('\\') {
        return None;
    }
    parse_drive(&normalized)
}

fn parse_drive(text: &str) -> Option<ParsedPath> {
    if !is_drive_absolute(text) {
        // 仅有 `C:` 或 `C:relative` 属于驱动相对路径，无法唯一确定卷上位置。
        return None;
    }
    let bytes = text.as_bytes();
    let letter = bytes[0].to_ascii_lowercase() as char;
    let components = normalize_components(text[3..].split('\\'))?;
    Some(ParsedPath {
        root: Root::Drive(letter),
        components,
    })
}

fn parse_unc(rest: &str) -> Option<ParsedPath> {
    let mut parts = rest.split('\\');
    let server = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    if server.is_empty() || share.is_empty() {
        return None;
    }
    if server.contains(':') || share.contains(':') {
        return None;
    }
    let components = normalize_components(parts)?;
    Some(ParsedPath {
        root: Root::Unc {
            server: server.to_lowercase(),
            share: share.to_lowercase(),
        },
        components,
    })
}

/// 归一化路径组件：折叠重复分隔符；任何 `.` / `..` / 含 `:`（备用数据流）的
/// 组件都视为不确定路径，整体拒绝（保留事件）。
fn normalize_components<'a>(parts: impl Iterator<Item = &'a str>) -> Option<Vec<String>> {
    let mut components = Vec::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." || part.contains(':') {
            return None;
        }
        components.push(part.to_lowercase());
    }
    Some(components)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(entries: &[&str]) -> ExcludedPathMatcher {
        ExcludedPathMatcher::new(&entries.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    fn filters(m: &ExcludedPathMatcher, path: &str) -> bool {
        m.should_filter(FileEventKind::Open, Some(path), false)
    }

    #[test]
    fn matches_directory_components_at_boundaries_only() {
        let m = matcher(&[r"\target\release\", r"\node_modules\", r"\.git\", r"\.workbuddy\"]);

        // 命中：完整组件且后方还有路径。
        assert!(filters(&m, r"D:\proj\target\release\app.exe"));
        assert!(filters(&m, r"D:\app\node_modules\pkg\index.js"));
        assert!(filters(&m, r"D:\repo\.git\objects\ab\cdef"));
        assert!(filters(&m, r"D:\AEGIRN\.workbuddy\memory\x.md"));

        // 子串误匹配不再命中。
        assert!(!filters(&m, r"D:\proj\target\release_notes\app.exe"));
        assert!(!filters(&m, r"D:\proj\target\release-old\app.exe"));
        assert!(!filters(&m, r"D:\proj\target\debug\app.exe"));
        assert!(!filters(&m, r"D:\proj\release\target\app.exe"));
        assert!(!filters(&m, r"D:\app\node_modules_backup\a.js"));
        assert!(!filters(&m, r"D:\app\my_node_modules\pkg\a.js"));
        assert!(!filters(&m, r"D:\repo\.gitattributes"));
        assert!(!filters(&m, r"D:\repo\.github\workflows\ci.yml"));
        assert!(!filters(&m, r"D:\repo\my.git\config"));
        assert!(!filters(&m, r"D:\AEGIRN\.workbuddy-backup\a.md"));

        // 目录自身（无后续组件）与祖先不命中。
        assert!(!filters(&m, r"D:\proj\target\release"));
        assert!(!filters(&m, r"D:\proj\target"));

        // 重复分隔符折叠后仍按组件边界匹配。
        assert!(filters(&m, r"D:\proj\\target\\release\\app.exe"));
    }

    #[test]
    fn traversal_and_alternate_data_streams_are_retained() {
        let m = matcher(&[r"\target\release\", r"\.git\"]);
        // `..` 可能逃逸出被排除目录：路径不确定，保留事件。
        assert!(!filters(&m, r"D:\proj\target\release\..\..\secret\data.txt"));
        assert!(!filters(&m, r"D:\repo\.git\..\secret.txt"));
        // 备用数据流（ADS）：含冒号组件视为不确定路径。
        assert!(!filters(&m, r"D:\repo\.git\config:stream"));
        // 合法目录名只是以点开头（不是 `..` 组件）：仍在 `.git` 目录内，正常命中。
        assert!(filters(&m, r"D:\repo\.git\..hidden\a"));
        // 相似目录名不是排除组件。
        assert!(!filters(&m, r"D:\repo\.gitx\a"));
        assert!(!filters(&m, r"D:\repo\.hidden\a"));
    }

    #[test]
    fn case_insensitive_matching() {
        let m = matcher(&[r"C:\Windows\System32\", r"\TARGET\RELEASE\"]);
        assert!(filters(&m, r"C:\Windows\System32\kernel32.dll"));
        assert!(filters(&m, r"c:\WINDOWS\system32\KERNEL32.DLL"));
        assert!(filters(&m, r"d:\Proj\Target\Release\App.EXE"));
        assert!(!filters(&m, r"C:\Windows\System32_backup\a.dll"));
    }

    #[test]
    fn volume_and_separator_forms_are_normalized() {
        let m = matcher(&[r"C:\Windows\System32\", r"\node_modules\"]);

        // 盘符限定规则只匹配同一卷。
        assert!(!filters(&m, r"D:\Windows\System32\a.dll"));
        assert!(!filters(&m, r"E:\Windows\System32\a.dll"));

        // 正斜杠与混合分隔符。
        assert!(filters(&m, "C:/Windows/System32/drivers/a.sys"));
        assert!(filters(&m, "c:/windows/system32/a.dll"));
        assert!(filters(&m, r"D:/proj/node_modules/pkg/a.js"));

        // 扩展长度前缀（盘符 / UNC）。
        assert!(filters(&m, r"\\?\C:\Windows\System32\a.dll"));
        assert!(filters(&m, r"\\?\c:\windows\system32\a.dll"));
        assert!(filters(&m, r"\\?\D:\proj\node_modules\pkg\a.js"));
        assert!(!filters(&m, r"\\?\D:\Windows\System32\a.dll"));

        // UNC 根：卷无关规则匹配共享根之后的完整组件，盘符规则不匹配 UNC。
        assert!(filters(&m, r"\\server\share\proj\node_modules\pkg\a.js"));
        assert!(filters(&m, r"\\?\UNC\server\share\proj\node_modules\pkg\a.js"));
        assert!(!filters(&m, r"\\server\share\proj\node_modules_backup\a.js"));
        assert!(!filters(&m, r"\\server\share\C:\Windows\System32\a.dll"));
        assert!(!filters(&m, r"\\server\share\node_modules"));

        // 共享名/服务器名大小写不敏感，组件仍需位于共享根之下。
        let unc = matcher(&[r"\\FileServer\Share\build\"]);
        assert!(filters(&unc, r"\\fileserver\share\build\out.dll"));
        assert!(!filters(&unc, r"\\fileserver\other\build\out.dll"));
        assert!(!filters(&unc, r"\\fileserver\share\sub\build\out.dll"));
    }

    #[test]
    fn unknown_or_incomplete_namespaces_are_retained() {
        let m = matcher(&[r"\target\release\", r"C:\Windows\System32\"]);

        // 未映射的 NT 设备路径 / 本地对象 / 卷 GUID / 根相对 / 相对路径。
        assert!(!filters(&m, r"\Device\HarddiskVolume3\Windows\System32\a.dll"));
        assert!(!filters(&m, r"\Device\HarddiskVolume3\proj\target\release\a.exe"));
        assert!(!filters(&m, r"\??\C:\Windows\System32\a.dll"));
        assert!(!filters(&m, r"\\.\C:\Windows\System32\a.dll"));
        assert!(!filters(&m, r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Windows\System32\a.dll"));
        assert!(!filters(&m, r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows\System32\a.dll"));
        assert!(!filters(&m, r"\SystemRoot\System32\a.dll"));
        assert!(!filters(&m, r"Windows\System32\a.dll"));
        assert!(!filters(&m, r"target\release\app.exe"));
        assert!(!filters(&m, r"C:Windows\System32\a.dll"));

        // 不完整路径 / 根路径 / 空路径。
        assert!(!filters(&m, r"C:\"));
        assert!(!filters(&m, ""));
        assert!(!filter_missing_path(&m));
    }

    fn filter_missing_path(m: &ExcludedPathMatcher) -> bool {
        m.should_filter(FileEventKind::Open, None, false)
    }

    #[test]
    fn reparse_points_and_non_open_kinds_are_never_filtered() {
        let m = matcher(&[r"D:\AEGIRN\backend\target\release\", r"\node_modules\"]);

        // 已知打开对象是重解析点：目标未知，一律保留。
        assert!(!m.should_filter(
            FileEventKind::Open,
            Some(r"D:\AEGIRN\backend\target\release\link.exe"),
            true
        ));
        // 非重解析点属性不影响匹配（由调用方传入派生布尔值）。
        assert!(m.should_filter(
            FileEventKind::Open,
            Some(r"D:\AEGIRN\backend\target\release\app.exe"),
            false
        ));

        // 仅纯 Open 允许过滤；其余操作即使位于排除目录内也保留。
        for kind in [
            FileEventKind::Create,
            FileEventKind::Read,
            FileEventKind::Write,
            FileEventKind::Rename,
            FileEventKind::Delete,
            FileEventKind::Close,
        ] {
            assert!(!m.should_filter(
                kind,
                Some(r"D:\AEGIRN\backend\target\release\app.exe"),
                false
            ));
        }

        // 规则位未设置（重解析点常量边界）。
        assert_eq!(FILE_ATTRIBUTE_REPARSE_POINT, 0x400);
    }

    #[test]
    fn anchored_rule_requires_complete_directory_components() {
        let m = matcher(&[r"D:\AEGIRN-cargo-cache-", r"C:\Windows\System32\"]);
        // 精确组件匹配：动态后缀目录不会被前缀规则误吞。
        assert!(filters(&m, r"D:\AEGIRN-cargo-cache-\registry\index\a.crate"));
        assert!(!filters(&m, r"D:\AEGIRN-cargo-cache-prod\registry\a.crate"));
        assert!(!filters(&m, r"D:\AEGIRN-cargo-cache\registry\a.crate"));
        assert!(!filters(&m, r"D:\other\AEGIRN-cargo-cache-\a.crate"));
        // 锚定盘符 + 组件完整性（相似前缀目录不命中）。
        assert!(!filters(&m, r"C:\Windows\System32_backup\a.dll"));
        assert!(filters(&m, r"C:\Windows\System32\drivers\a.sys"));
    }

    #[test]
    fn invalid_rules_are_ignored_without_substring_fallback() {
        let entries = vec![
            "".to_string(),
            "   ".to_string(),
            r"\..\".to_string(),
            r"\target\release\..\".to_string(),
            r"C:relative\".to_string(),
            r"\target\release\".to_string(),
        ];
        let m = ExcludedPathMatcher::new(&entries);
        assert_eq!(m.rule_count(), 1);
        assert_eq!(m.invalid_entries(), 5);
        assert!(filters(&m, r"D:\proj\target\release\app.exe"));
        assert!(!filters(&m, r"D:\proj\target\debug\app.exe"));
    }

    #[test]
    fn default_config_rules_parse_and_match_expected_paths() {
        let config = crate::config::FileCollectorConfig::default();
        let m = ExcludedPathMatcher::new(&config.excluded_paths);
        assert_eq!(m.invalid_entries(), 0);
        assert!(filters(&m, r"C:\Windows\System32\ntdll.dll"));
        assert!(filters(&m, r"C:\Windows\Temp\a.tmp"));
        assert!(filters(&m, r"D:\AEGIRN\backend\target\debug\app.exe"));
        assert!(filters(&m, r"D:\app\node_modules\typescript\lib\tsc.js"));
        assert!(filters(&m, r"C:\Users\alice\AppData\Local\Temp\x.tmp"));
        assert!(filters(&m, r"C:\Program Files\WindowsApps\pkg\x.dll"));
        assert!(filters(&m, r"D:\$Recycle.Bin\S-1-5-21\x"));
        assert!(!filters(&m, r"D:\Windows\System32\ntdll.dll"));
        assert!(!filters(&m, r"D:\work\project\src\main.rs"));
        assert!(!filters(&m, r"C:\Users\alice\Documents\report.docx"));
    }
}
