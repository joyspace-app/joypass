use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Default)]
pub struct Known(Mutex<HashMap<(String, IpAddr), Instant>>);

impl Known {
    fn lock(&self) -> MutexGuard<'_, HashMap<(String, IpAddr), Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn remember(&self, user: &str, source: IpAddr, now: Instant) {
        let mut pairs = self.lock();
        pairs.retain(|_, signed_in| now.duration_since(*signed_in) < LIFETIME);
        pairs.insert((user.to_owned(), source), now);
    }

    pub fn forget(&self, user: &str, source: IpAddr) {
        self.lock().remove(&(user.to_owned(), source));
    }

    pub fn contains(&self, user: &str, source: IpAddr, now: Instant) -> bool {
        self.lock()
            .get(&(user.to_owned(), source))
            .is_some_and(|signed_in| now.duration_since(*signed_in) < LIFETIME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_is_kept_for_a_week_or_until_cancel() {
        let known = Known::default();
        let start = Instant::now();
        let home = IpAddr::from([203, 0, 113, 1]);
        let other = IpAddr::from([203, 0, 113, 2]);
        known.remember("capybara", home, start);
        assert!(known.contains("capybara", home, start + LIFETIME / 2));
        assert!(!known.contains("capybara", other, start));
        assert!(!known.contains("quokka", home, start));
        assert!(!known.contains("capybara", home, start + LIFETIME));
        known.remember("capybara", home, start + LIFETIME / 2);
        assert!(known.contains("capybara", home, start + LIFETIME));
        known.forget("capybara", home);
        assert!(!known.contains("capybara", home, start + LIFETIME));
    }
}
