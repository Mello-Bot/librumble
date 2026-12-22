//! How long to wait before connecting again after a lost or failed connection.
//!
//! The wait before retry `n` (counting from 0) is drawn from `[d/2, d]`, where `d = min(initial × 2ⁿ, max)`. The half
//! that is not random keeps retries from bunching up at zero, the random half spreads clients that lost their
//! connection at the same moment.
//!
//! Murmur bans an address that opens more than 10 connections in 120 seconds, successful ones included
//! (`autobanAttempts`, `autobanTimeframe`). The defaults of [`Backoff::default`] stay below that for one client that
//! only follows them. They cannot count what the user or other clients at the same address do.
//!
//! Whether to retry at all is the caller's decision;
//! [`RejectKind::is_configuration`](crate::handshake::RejectKind::is_configuration) helps with refusals.
//!
//! # Example
//!
//! ```
//! use std::time::Duration;
//! use mumble_client::backoff::Backoff;
//!
//! let mut backoff = Backoff::default();
//! let first = backoff.next_delay();
//! assert!(first >= Duration::from_millis(500) && first <= Duration::from_secs(1));
//! let second = backoff.next_delay();
//! assert!(second >= Duration::from_secs(1) && second <= Duration::from_secs(2));
//!
//! // A connection that stayed up long enough starts the delays over.
//! backoff.connection_ended(Duration::from_secs(300));
//! assert!(backoff.next_delay() <= Duration::from_secs(1));
//! ```

use std::hash::{BuildHasher as _, RandomState};
use std::time::Duration;

/// The first delay of [`Backoff::default`].
pub const INITIAL_DELAY: Duration = Duration::from_secs(1);

/// The longest delay of [`Backoff::default`].
pub const MAX_DELAY: Duration = Duration::from_secs(60);

/// How long a connection must stay up to start the delays of [`Backoff::default`] over.
pub const RESET_AFTER: Duration = Duration::from_secs(60);

/// The delays between the attempts of one client.
#[derive(Debug, Clone)]
pub struct Backoff {
    initial: Duration,
    max: Duration,
    reset_after: Duration,
    failures: u32,
    random: RandomState,
    counter: u64,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(INITIAL_DELAY, MAX_DELAY)
    }
}

impl Backoff {
    /// Delays that start at `initial` and double up to `max`. They start over after [`RESET_AFTER`] of connection.
    pub fn new(initial: Duration, max: Duration) -> Self {
        Self { initial, max, reset_after: RESET_AFTER, failures: 0, random: RandomState::new(), counter: 0 }
    }

    /// Changes how long a connection must stay up to start the delays over.
    #[must_use]
    pub fn with_reset_after(mut self, reset_after: Duration) -> Self {
        self.reset_after = reset_after;
        self
    }

    /// The delay before the next attempt. Each call waits longer, up to the maximum.
    pub fn next_delay(&mut self) -> Duration {
        let base = self.base_delay();
        self.failures = self.failures.saturating_add(1);
        equal_jitter(base, self.sample())
    }

    /// The maximum delay, partly random, for a refusal that trying sooner cannot change. It does not advance
    /// [`Backoff::next_delay`].
    pub fn max_delay(&mut self) -> Duration {
        equal_jitter(self.max, self.sample())
    }

    /// Reports that a connection ended after `uptime`: a long enough one starts the delays over.
    pub fn connection_ended(&mut self, uptime: Duration) {
        if uptime >= self.reset_after {
            self.failures = 0;
        }
    }

    /// `min(initial × 2^failures, max)`, without the random part.
    fn base_delay(&self) -> Duration {
        let factor = 1_u32.checked_shl(self.failures).unwrap_or(u32::MAX);
        self.initial.saturating_mul(factor).min(self.max)
    }

    fn sample(&mut self) -> u64 {
        let sample = self.random.hash_one(self.counter);
        self.counter = self.counter.wrapping_add(1);
        sample
    }
}

/// Maps `sample` onto `[base/2, base]`: `base/2` for 0, and up to `base` for large values.
fn equal_jitter(base: Duration, sample: u64) -> Duration {
    let lower = base / 2;
    let span = base.saturating_sub(lower);
    // The modulo bias is below 2⁻³² for any realistic span.
    let offset = u128::from(sample) % span.as_nanos().saturating_add(1);
    lower + Duration::from_nanos(u64::try_from(offset).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn base_delays_double_and_cap_at_the_maximum() {
        let mut backoff = Backoff::default();
        let bases: Vec<Duration> = (0..9)
            .map(|_| {
                let base = backoff.base_delay();
                backoff.next_delay();
                base
            })
            .collect();
        assert_eq!(bases, [1, 2, 4, 8, 16, 32, 60, 60, 60].map(secs));
    }

    #[test]
    fn delays_stay_within_equal_jitter_bounds() {
        for round in 0..200 {
            let mut backoff = Backoff::default();
            for attempt in 0..10_u32 {
                let base = secs(1u64 << attempt.min(6)).min(secs(60));
                let delay = backoff.next_delay();
                assert!(
                    base / 2 <= delay && delay <= base,
                    "round {round} attempt {attempt}: {delay:?}, base {base:?}"
                );
            }
        }
    }

    #[test]
    fn delays_are_spread_not_constant() {
        let mut backoff = Backoff::default();
        let delays: std::collections::HashSet<Duration> = (0..200).map(|_| backoff.max_delay()).collect();
        assert!(delays.len() > 150, "only {} distinct delays in 200 draws", delays.len());
    }

    #[test]
    fn equal_jitter_covers_the_whole_range() {
        assert_eq!(equal_jitter(secs(10), 0), secs(5));
        // A sample that is a multiple of span + 1 maps to the lower end, the one just before it to the upper end.
        let span_plus_one = 5_000_000_001_u64;
        assert_eq!(equal_jitter(secs(10), span_plus_one), secs(5));
        assert_eq!(equal_jitter(secs(10), span_plus_one - 1), secs(10));
        assert_eq!(equal_jitter(Duration::ZERO, 12345), Duration::ZERO);
    }

    #[test]
    fn max_delay_does_not_advance_the_sequence() {
        let mut backoff = Backoff::default();
        let delay = backoff.max_delay();
        assert!(secs(30) <= delay && delay <= secs(60));
        assert_eq!(backoff.base_delay(), secs(1));
    }

    #[test]
    fn only_a_stable_connection_starts_the_delays_over() {
        let mut backoff = Backoff::default();
        for _ in 0..5 {
            backoff.next_delay();
        }
        backoff.connection_ended(secs(59));
        assert_eq!(backoff.base_delay(), secs(32));
        backoff.connection_ended(secs(60));
        assert_eq!(backoff.base_delay(), secs(1));

        let mut patient = Backoff::default().with_reset_after(secs(600));
        patient.next_delay();
        patient.connection_ended(secs(60));
        assert_eq!(patient.base_delay(), secs(2));
    }

    #[test]
    fn a_huge_failure_count_and_huge_durations_saturate() {
        let mut backoff = Backoff { failures: u32::MAX, ..Backoff::default() };
        assert_eq!(backoff.base_delay(), secs(60));
        backoff.next_delay();
        assert_eq!(backoff.failures, u32::MAX);
        let mut endless = Backoff::new(Duration::MAX, Duration::MAX);
        assert!(endless.next_delay() >= Duration::MAX / 2);
    }

    #[test]
    fn custom_delays_are_followed() {
        let mut backoff = Backoff::new(Duration::from_millis(100), Duration::from_millis(350));
        let bases: Vec<Duration> = (0..4)
            .map(|_| {
                let base = backoff.base_delay();
                backoff.next_delay();
                base
            })
            .collect();
        assert_eq!(bases, [100, 200, 350, 350].map(Duration::from_millis));
    }

    #[test]
    fn the_default_delays_stay_below_murmurs_ban() {
        // The shortest delay every time is the worst case.
        let mut start = Duration::ZERO;
        let mut starts = vec![start];
        for attempt in 0..30_u32 {
            start += (INITIAL_DELAY * 2_u32.pow(attempt.min(6))).min(MAX_DELAY) / 2;
            starts.push(start);
        }
        let most =
            starts.iter().map(|from| starts.iter().filter(|at| *at >= from && **at <= *from + secs(120)).count()).max();
        assert!(most <= Some(10), "{most:?} attempts in 120 s");
    }
}
