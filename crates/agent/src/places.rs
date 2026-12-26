use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const GUARANTEED: Duration = Duration::from_secs(15);

struct Waiting {
    source: IpAddr,
    is_known: bool,
    since: Instant,
    evicted: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct Places(Arc<Mutex<Vec<Waiting>>>);

pub struct Place {
    places: Arc<Mutex<Vec<Waiting>>>,
    evicted: Arc<AtomicBool>,
}

fn lock(places: &Mutex<Vec<Waiting>>) -> MutexGuard<'_, Vec<Waiting>> {
    places.lock().unwrap_or_else(PoisonError::into_inner)
}

fn for_strangers(limit: usize) -> usize {
    (limit * 2 / 3).max(1)
}

impl Places {
    pub fn take(
        &self,
        source: IpAddr,
        is_known: bool,
        limit: usize,
        now: Instant,
    ) -> Option<Place> {
        let mut waiting = lock(&self.0);
        let strangers = waiting.iter().filter(|one| !one.is_known).count();
        let share = for_strangers(limit);
        let has_room = waiting.len() < limit && (is_known || strangers < share);
        if !has_room {
            let from_known = is_known && strangers == 0;
            let index = choose_to_evict(&waiting, source, from_known, share, now)?;
            waiting.remove(index).evicted.store(true, Ordering::Relaxed);
        }
        let evicted = Arc::new(AtomicBool::new(false));
        waiting.push(Waiting {
            source,
            is_known,
            since: now,
            evicted: Arc::clone(&evicted),
        });
        Some(Place {
            places: Arc::clone(&self.0),
            evicted,
        })
    }
}

fn choose_to_evict(
    waiting: &[Waiting],
    source: IpAddr,
    from_known: bool,
    share: usize,
    now: Instant,
) -> Option<usize> {
    let mut held: HashMap<IpAddr, usize> = HashMap::new();
    for one in waiting {
        *held.entry(one.source).or_default() += 1;
    }
    let places = |source| held.get(&source).copied().unwrap_or_default();
    let own = places(source);
    waiting
        .iter()
        .enumerate()
        .filter(|(_, one)| {
            let theirs = places(one.source);
            let has_waited = now.duration_since(one.since) >= GUARANTEED;
            let has_too_many = theirs > share / 2 && own + 1 < theirs;
            one.is_known == from_known && theirs >= own && (has_waited || has_too_many)
        })
        .max_by_key(|(index, one)| {
            (
                places(one.source),
                now.duration_since(one.since),
                usize::MAX - index,
            )
        })
        .map(|(index, _)| index)
}

impl Place {
    pub fn is_evicted(&self) -> bool {
        self.evicted.load(Ordering::Relaxed)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.places).retain(|one| !Arc::ptr_eq(&one.evicted, &self.evicted));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn address(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    fn fill(places: &Places, sources: &[u8], start: Instant) -> Vec<Place> {
        let taken = sources.iter().zip(0u32..);
        taken
            .filter_map(|(source, i)| places.take(address(*source), false, 6, start + SECOND * i))
            .collect()
    }

    fn evicted(taken: &[Place]) -> Vec<bool> {
        taken.iter().map(Place::is_evicted).collect()
    }

    #[test]
    fn strangers_share_four_places() {
        let places = Places::default();
        let start = Instant::now();
        let taken = fill(&places, &[1; 4], start);
        assert_eq!(taken.len(), 4);
        assert!(
            places
                .take(address(1), false, 6, start + SECOND * 5)
                .is_none()
        );
        assert_eq!(evicted(&taken), [false; 4]);
    }

    #[test]
    fn known_people_use_the_reserve_at_once() {
        let places = Places::default();
        let start = Instant::now();
        let taken = fill(&places, &[1, 2, 3, 4], start);
        let first = places.take(address(9), true, 6, start + SECOND * 5);
        let second = places.take(address(9), true, 6, start + SECOND * 5);
        assert!(first.is_some() && second.is_some());
        assert!(
            places
                .take(address(8), true, 6, start + SECOND * 5)
                .is_none()
        );
        assert_eq!(evicted(&taken), [false; 4]);
    }

    #[test]
    fn a_stranger_never_pushes_out_a_known_person() {
        let places = Places::default();
        let start = Instant::now();
        let known: Vec<Place> = (1..=6)
            .filter_map(|last| places.take(address(last), true, 6, start))
            .collect();
        assert_eq!(known.len(), 6);
        assert!(
            places
                .take(address(9), false, 6, start + SECOND * 50)
                .is_none()
        );
        assert_eq!(evicted(&known), [false; 6]);
        assert!(
            places
                .take(address(9), true, 6, start + SECOND * 50)
                .is_some()
        );
        assert_eq!(evicted(&known), [true, false, false, false, false, false]);
    }

    #[test]
    fn nobody_is_pushed_out_during_the_guaranteed_time() {
        let places = Places::default();
        let start = Instant::now();
        let taken = fill(&places, &[1, 2, 3, 4], start);
        assert!(
            places
                .take(address(7), false, 6, start + SECOND * 14)
                .is_none()
        );
        assert_eq!(evicted(&taken), [false; 4]);
        assert!(
            places
                .take(address(7), false, 6, start + SECOND * 15)
                .is_some()
        );
        assert_eq!(evicted(&taken), [true, false, false, false]);
    }

    #[test]
    fn an_address_with_most_places_gives_one_up_at_once() {
        let places = Places::default();
        let start = Instant::now();
        let taken = fill(&places, &[1; 4], start);
        let mut others = Vec::new();
        for source in [2, 3, 4] {
            others.extend(places.take(address(source), false, 6, start + SECOND * 5));
        }
        assert_eq!(others.len(), 2);
        assert_eq!(evicted(&taken), [true, true, false, false]);
    }

    #[test]
    fn an_address_with_many_places_cannot_push_out_others() {
        let places = Places::default();
        let start = Instant::now();
        let person = places.take(address(2), false, 6, start);
        let taken = fill(&places, &[1; 3], start + SECOND);
        assert!(
            places
                .take(address(1), false, 6, start + SECOND * 15)
                .is_none()
        );
        assert!(
            places
                .take(address(1), false, 6, start + SECOND * 17)
                .is_some()
        );
        assert_eq!(person.map(|place| place.is_evicted()), Some(false));
        assert_eq!(evicted(&taken), [true, false, false]);
    }

    #[test]
    fn a_finished_wait_frees_its_place() {
        let places = Places::default();
        let start = Instant::now();
        let mut taken = fill(&places, &[1; 4], start);
        taken.pop();
        assert!(
            places
                .take(address(2), false, 6, start + SECOND * 5)
                .is_some()
        );
        assert_eq!(evicted(&taken), [false; 3]);
    }
}
