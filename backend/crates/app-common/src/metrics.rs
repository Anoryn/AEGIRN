use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const BUCKETS: usize = u64::BITS as usize + 1;

/// Cumulative duration histogram with logarithmic microsecond buckets.
#[derive(Debug)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; BUCKETS],
    min: AtomicU64,
    max: AtomicU64,
    sum: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            min: AtomicU64::new(u64::MAX),
            max: AtomicU64::new(0),
            sum: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencySnapshot {
    pub count: u64,
    pub min_us: u64,
    pub max_us: u64,
    pub average_us: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
}

impl LatencyHistogram {
    pub fn record(&self, duration: Duration) {
        let micros = duration.as_micros().min(u64::MAX as u128) as u64;
        let bucket = (u64::BITS - micros.leading_zeros()) as usize;
        self.min.fetch_min(micros, Relaxed);
        self.max.fetch_max(micros, Relaxed);
        self.sum.fetch_add(micros, Relaxed);
        self.buckets[bucket].fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Reads cumulative counters without holding a lock on writers.
    pub fn snapshot(&self) -> Option<LatencySnapshot> {
        let buckets = self
            .buckets
            .each_ref()
            .map(|bucket| bucket.load(std::sync::atomic::Ordering::Acquire));
        let count: u64 = buckets.iter().sum();
        if count == 0 {
            return None;
        }

        let min = self.min.load(Relaxed);
        let max = self.max.load(Relaxed);
        let percentile = |percent: u128| {
            let rank = (u128::from(count) * percent).div_ceil(100);
            let mut seen = 0;
            for (index, &entries) in buckets.iter().enumerate() {
                seen += u128::from(entries);
                if seen >= rank {
                    let upper = u64::MAX.checked_shr((64 - index) as u32).unwrap_or(0);
                    return upper.min(max);
                }
            }
            max
        };
        Some(LatencySnapshot {
            count,
            min_us: min,
            max_us: max,
            average_us: (self.sum.load(Relaxed) as f64 / count as f64)
                .clamp(min as f64, max as f64),
            p50_us: percentile(50),
            p95_us: percentile(95),
            p99_us: percentile(99),
        })
    }
}

/// State owned by one sampler. Snapshot readers consume published values.
pub struct SampleWindow<T> {
    capacity: usize,
    samples: VecDeque<T>,
    previous: Option<(Instant, u64)>,
}

impl<T> SampleWindow<T> {
    pub const MAX_SAMPLES: usize = 3600;

    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.min(Self::MAX_SAMPLES);
        Self {
            capacity,
            samples: VecDeque::with_capacity(capacity),
            previous: None,
        }
    }

    pub fn rate(&mut self, now: Instant, total: u64) -> Option<f64> {
        let (previous_time, previous_total) = self.previous.replace((now, total))?;
        let elapsed = now.checked_duration_since(previous_time)?.as_secs_f64();
        let delta = total.checked_sub(previous_total)?;
        (elapsed > 0.0).then(|| delta as f64 / elapsed)
    }

    pub fn push(&mut self, sample: T) {
        if self.capacity == 0 {
            return;
        }
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn samples(&self) -> &VecDeque<T> {
        &self.samples
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_is_bounded_and_counts_parallel_writers() {
        let histogram = LatencyHistogram::default();
        assert!(histogram.snapshot().is_none());
        std::thread::scope(|scope| {
            for micros in [0, 2, 4, 8] {
                let histogram = &histogram;
                scope.spawn(move || {
                    for _ in 0..10_000 {
                        histogram.record(Duration::from_micros(micros));
                        assert!(histogram.snapshot().is_some());
                    }
                });
            }
        });
        let sample = histogram.snapshot().unwrap();
        assert_eq!(sample.count, 40_000);
        assert_eq!(
            (sample.min_us, sample.max_us, sample.average_us),
            (0, 8, 3.5)
        );
        assert_eq!((sample.p50_us, sample.p95_us, sample.p99_us), (3, 8, 8));
        assert!(LatencyHistogram::default().snapshot().is_none());
    }

    #[test]
    fn sample_window_has_rate_boundaries_and_evicts_oldest() {
        let start = Instant::now();
        let mut window = SampleWindow::new(2);
        assert_eq!(window.rate(start, 10), None);
        assert_eq!(window.rate(start, 10), None);
        assert_eq!(
            window.rate(start + Duration::from_millis(500), 11),
            Some(2.0)
        );
        assert_eq!(window.rate(start + Duration::from_secs(1), 0), None);
        for value in 0..3 {
            window.push(value);
        }
        assert_eq!(window.samples(), &[1, 2]);
        assert!(SampleWindow::<u64>::new(2).samples().is_empty());
    }
}
