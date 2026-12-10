//! One-time use of WPT `jti` values, per Workload Identifier.
//!
//! The cache lives in this process: replicas behind a load balancer do not
//! share it (draft-ietf-wimse-wpt §4).

use std::collections::HashMap;
use std::sync::Mutex;

pub(crate) struct ReplayCache {
    max_entries: usize,
    seen: Mutex<HashMap<(String, String), u64>>,
}

impl ReplayCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Record `jti` for `subject` until `expires_at`; refuse one already seen.
    pub(crate) fn admit(
        &self,
        subject: &str,
        jti: &str,
        expires_at: u64,
        now: u64,
    ) -> Result<(), String> {
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| "the proof replay cache is unavailable".to_owned())?;
        let key = (subject.to_owned(), jti.to_owned());
        if seen.get(&key).is_some_and(|&exp| exp > now) {
            return Err("the WPT `jti` was already used".to_owned());
        }
        if seen.len() >= self.max_entries {
            seen.retain(|_, exp| *exp > now);
            if seen.len() >= self.max_entries {
                return Err("the proof replay cache is full".to_owned());
            }
        }
        seen.insert(key, expires_at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_jti_is_admitted_once_per_subject() {
        let cache = ReplayCache::new(10);
        assert!(cache.admit("wimse://a/x", "j1", 100, 10).is_ok());
        assert!(cache.admit("wimse://a/x", "j1", 100, 11).is_err());
        assert!(cache.admit("wimse://a/y", "j1", 100, 11).is_ok());
    }

    #[test]
    fn expired_entries_make_room_and_a_full_cache_refuses() {
        let cache = ReplayCache::new(2);
        cache.admit("s", "a", 20, 10).unwrap();
        cache.admit("s", "b", 50, 10).unwrap();
        assert!(
            cache.admit("s", "c", 60, 15).is_err(),
            "full of live entries"
        );
        assert!(cache.admit("s", "c", 60, 30).is_ok(), "`a` expired");
    }
}
