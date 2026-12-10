//! Windows 时间转换。ETW 使用 FILETIME（1601-01-01 起的 100ns 计数）。

use chrono::{DateTime, Utc};

/// 1601-01-01 到 1970-01-01 之间的 100ns 计数。
const FILETIME_UNIX_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;
#[cfg(test)]
const TICKS_PER_MILLISECOND: u64 = 10_000;

/// FILETIME → UTC。早于 Unix 纪元或明显越界时返回 `None`（宁可缺失，不猜测）。
pub fn filetime_to_utc(value: u64) -> Option<DateTime<Utc>> {
    if value < FILETIME_UNIX_EPOCH_OFFSET {
        return None;
    }
    let ticks = value - FILETIME_UNIX_EPOCH_OFFSET;
    let seconds = (ticks / TICKS_PER_SECOND) as i64;
    let nanos = ((ticks % TICKS_PER_SECOND) * 100) as u32;
    let time = DateTime::from_timestamp(seconds, nanos)?;
    // 拒绝明显不合理的未来时间（超过 2100 年），避免解码错误污染事件时间。
    (time.timestamp() < 4_102_444_800).then_some(time)
}

/// 判断载荷给出的进程创建时间是否可信：不得晚于事件时间 60 秒，也不得早于事件时间 10 年。
pub fn is_plausible_creation(created: DateTime<Utc>, recorded: DateTime<Utc>) -> bool {
    let delta = recorded - created;
    if delta.num_seconds() < -60 {
        return false;
    }
    delta.num_seconds() <= 10 * 365 * 86_400
}

#[cfg(test)]
pub fn unix_millis_to_filetime(millis: u64) -> u64 {
    millis * TICKS_PER_MILLISECOND + FILETIME_UNIX_EPOCH_OFFSET
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_known_filetime() {
        // 2026-12-10T00:00:00Z = 1796774400 秒
        let millis = 1_796_774_400_000u64;
        let filetime = unix_millis_to_filetime(millis);
        let time = filetime_to_utc(filetime).expect("valid filetime");
        assert_eq!(time.timestamp(), 1_796_774_400);
        assert_eq!(time.timestamp_subsec_nanos(), 0);
    }

    #[test]
    fn rejects_pre_epoch_and_absurd_values() {
        assert!(filetime_to_utc(0).is_none());
        assert!(filetime_to_utc(FILETIME_UNIX_EPOCH_OFFSET - 1).is_none());
        assert!(filetime_to_utc(u64::MAX).is_none());
    }

    #[test]
    fn plausibility_window_is_asymmetric() {
        let recorded = Utc::now();
        assert!(is_plausible_creation(recorded, recorded));
        assert!(is_plausible_creation(recorded - chrono::Duration::days(30), recorded));
        assert!(!is_plausible_creation(recorded + chrono::Duration::minutes(5), recorded));
        assert!(!is_plausible_creation(recorded - chrono::Duration::days(11 * 365), recorded));
    }
}
