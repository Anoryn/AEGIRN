//! 字节数的人类可读格式化（1024 进制）。
//!
//! 告警文案与展示字段统一使用本函数，禁止在文案里直接出现原始字节数：
//! - < 1024 → `{n} B`；
//! - 依次换算 KB / MB / GB / TB；
//! - 保留最多 2 位小数，并去掉多余的 0（`50 MB`、`1.5 KB`，不是 `50.00 MB`）。
//!
//! 前端 `frontend/src/lib/format.ts` 的 `formatBytes` 保持同一语义，
//! 两侧修改必须同步。

/// 把字节数格式化为人类可读字符串。
pub fn format_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    const UNIT: f64 = 1024.0;

    if value < 1024 {
        return format!("{value} B");
    }

    let mut scaled = value as f64;
    let mut unit = 0usize;
    while scaled >= UNIT && unit < UNITS.len() - 1 {
        scaled /= UNIT;
        unit += 1;
    }

    // 最多 2 位小数，去掉多余的 0：50.00 -> 50，1.50 -> 1.5。
    let text = format!("{scaled:.2}");
    let text = text.trim_end_matches('0').trim_end_matches('.');
    format!("{text} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_below_1024_stay_in_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1), "1 B");
        assert_eq!(format_bytes(1023), "1023 B");
    }

    #[test]
    fn exact_1024_boundaries_convert() {
        assert_eq!(format_bytes(1024), "1 KB");
        assert_eq!(format_bytes(1024 * 1024), "1 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1 GB");
        assert_eq!(format_bytes(1024u64 * 1024 * 1024 * 1024), "1 TB");
    }

    #[test]
    fn threshold_values_render_without_trailing_zeros() {
        // 50 MB 阈值：整数值不得出现 "50.00 MB"。
        assert_eq!(format_bytes(50 * 1024 * 1024), "50 MB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10 MB");
    }

    #[test]
    fn fractional_values_keep_up_to_two_decimals() {
        // 50 MB + 16384 B = 50.02 MB（0.015625 -> 0.02）。
        assert_eq!(format_bytes(50 * 1024 * 1024 + 16 * 1024), "50.02 MB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        // 第三位小数四舍五入：50.0039 -> 50 MB。
        assert_eq!(format_bytes(52432840), "50 MB");
    }

    #[test]
    fn very_large_values_cap_at_tb() {
        let pebibyte = 1024u64 * 1024 * 1024 * 1024 * 1024;
        // 超出 TB 后不再换算，避免出现未知单位。
        assert_eq!(format_bytes(pebibyte), "1024 TB");
    }
}
