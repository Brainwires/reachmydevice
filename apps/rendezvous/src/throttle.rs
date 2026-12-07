//! In-memory login throttle: exponential backoff / lockout after repeated
//! password failures, to slow credential stuffing beyond the per-IP rate limit.
//!
//! Two tiers (L2 — the old single per-username lock let anyone who knew a
//! username keep its owner locked out for up to an hour):
//!
//! - **Per (username, client IP):** five free failures, then exponential backoff
//!   up to an hour. A guesser on one address is slowed hard, and it locks only
//!   *its own* pair — the owner signing in from elsewhere is unaffected.
//! - **Global per username:** a slower limit across every address (thirty free
//!   failures, then backoff capped at five minutes) so IP rotation still cannot
//!   guess at full speed. An address that has signed in to the account
//!   successfully is exempt from the global tier, so a distributed lockout
//!   attempt cannot keep a returning owner out.
//!
//! Passkey sign-in never consults this throttle (it has no password to guess).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failures from one (username, IP) pair before backoff kicks in.
const FREE_ATTEMPTS: u32 = 5;
/// Cap on a single per-pair lockout window.
const MAX_BACKOFF: Duration = Duration::from_secs(3600);
/// Failures for a username across all addresses before the global backoff.
const GLOBAL_FREE_ATTEMPTS: u32 = 30;
/// Cap on a single global lockout window (short: it also hits the owner, unless
/// they sign in from an address that has succeeded before).
const GLOBAL_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Addresses remembered per username as "has signed in successfully".
const MAX_KNOWN_GOOD: usize = 8;
/// Forget an entry after this long idle (housekeeping).
const IDLE_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Default)]
struct Attempt {
    fails: u32,
    locked_until: Option<Instant>,
    last: Option<Instant>,
}

impl Attempt {
    fn locked(&self, now: Instant) -> Option<u64> {
        match self.locked_until {
            Some(until) if now < until => Some((until - now).as_secs() + 1),
            _ => None,
        }
    }

    fn fail(&mut self, now: Instant, free: u32, cap: Duration) {
        self.fails += 1;
        self.last = Some(now);
        if self.fails > free {
            let secs = 2u64.saturating_pow(self.fails - free).min(cap.as_secs());
            self.locked_until = Some(now + Duration::from_secs(secs));
        }
    }

    fn fresh(&self, now: Instant) -> bool {
        self.last
            .map(|t| now.duration_since(t) < IDLE_TTL)
            .unwrap_or(false)
    }
}

#[derive(Default)]
struct UserState {
    global: Attempt,
    /// Addresses that have signed in to this username, most recent last.
    known_good: Vec<(String, Instant)>,
}

#[derive(Default)]
struct Inner {
    pairs: HashMap<(String, String), Attempt>,
    users: HashMap<String, UserState>,
}

/// Login failure tracker, keyed per (username, client IP) with a slower global
/// per-username tier. See the module docs.
#[derive(Default)]
pub struct LoginThrottle {
    inner: Mutex<Inner>,
}

impl LoginThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    /// If `user` may not try a password from `ip` right now, returns
    /// `Err(retry_after_secs)`.
    pub fn check(&self, user: &str, ip: &str) -> Result<(), u64> {
        let m = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(retry) = m
            .pairs
            .get(&(user.to_string(), ip.to_string()))
            .and_then(|a| a.locked(now))
        {
            return Err(retry);
        }
        if let Some(u) = m.users.get(user) {
            let known = u.known_good.iter().any(|(k, _)| k == ip);
            if !known {
                if let Some(retry) = u.global.locked(now) {
                    return Err(retry);
                }
            }
        }
        Ok(())
    }

    /// Record a failed attempt from `ip`; arms backoff past the free attempts.
    pub fn record_failure(&self, user: &str, ip: &str) {
        let mut m = self.inner.lock().unwrap();
        let now = Instant::now();
        m.pairs
            .entry((user.to_string(), ip.to_string()))
            .or_default()
            .fail(now, FREE_ATTEMPTS, MAX_BACKOFF);
        m.users.entry(user.to_string()).or_default().global.fail(
            now,
            GLOBAL_FREE_ATTEMPTS,
            GLOBAL_MAX_BACKOFF,
        );
        // Opportunistic housekeeping.
        m.pairs.retain(|_, a| a.fresh(now));
        m.users.retain(|_, u| {
            u.known_good
                .retain(|(_, t)| now.duration_since(*t) < IDLE_TTL);
            u.global.fresh(now) || !u.known_good.is_empty()
        });
    }

    /// A successful login from `ip`: clear that pair's failures and remember the
    /// address as one the owner uses (exempt from the global tier). The global
    /// failure count is kept — a success says nothing about other addresses.
    pub fn record_success(&self, user: &str, ip: &str) {
        let mut m = self.inner.lock().unwrap();
        let now = Instant::now();
        m.pairs.remove(&(user.to_string(), ip.to_string()));
        let u = m.users.entry(user.to_string()).or_default();
        u.known_good.retain(|(k, _)| k != ip);
        u.known_good.push((ip.to_string(), now));
        if u.known_good.len() > MAX_KNOWN_GOOD {
            u.known_good.remove(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_out_after_repeated_failures() {
        let t = LoginThrottle::new();
        assert!(t.check("bob", "1.1.1.1").is_ok());
        for _ in 0..FREE_ATTEMPTS {
            t.record_failure("bob", "1.1.1.1");
        }
        // Still ok at exactly FREE_ATTEMPTS (backoff arms on the next one).
        assert!(t.check("bob", "1.1.1.1").is_ok());
        t.record_failure("bob", "1.1.1.1");
        assert!(
            t.check("bob", "1.1.1.1").is_err(),
            "should be locked out now"
        );
        // A success clears it.
        t.record_success("bob", "1.1.1.1");
        assert!(t.check("bob", "1.1.1.1").is_ok());
    }

    /// L2 regression: failures from one address lock that (username, IP) pair
    /// only; the owner signing in from another address is not locked out.
    #[test]
    fn failures_from_one_address_do_not_lock_the_owner_elsewhere() {
        let t = LoginThrottle::new();
        for _ in 0..(FREE_ATTEMPTS + 3) {
            t.record_failure("bob", "203.0.113.9");
        }
        assert!(t.check("bob", "203.0.113.9").is_err());
        assert!(
            t.check("bob", "198.51.100.7").is_ok(),
            "an attacker's failures must not lock the owner out from another IP"
        );
    }

    /// The global tier still slows IP rotation: past the global free attempts
    /// a fresh address is refused too — but an address that has signed in to
    /// the account before stays exempt.
    #[test]
    fn global_tier_slows_rotation_but_spares_known_good_addresses() {
        let t = LoginThrottle::new();
        t.record_success("bob", "198.51.100.7");
        for i in 0..=GLOBAL_FREE_ATTEMPTS {
            // One failure per address: no pair ever reaches its own limit.
            t.record_failure("bob", &format!("10.0.{}.{}", i / 256, i % 256));
        }
        let retry = t.check("bob", "192.0.2.1").unwrap_err();
        assert!(retry <= GLOBAL_MAX_BACKOFF.as_secs() + 1);
        assert!(
            t.check("bob", "198.51.100.7").is_ok(),
            "a known-good address must be exempt from the global lock"
        );
        // Another username is untouched.
        assert!(t.check("alice", "192.0.2.1").is_ok());
    }
}
