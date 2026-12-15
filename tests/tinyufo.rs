//! Vendored TinyUFO (cache index and gzip variants): weight accounting under concurrent
//! put/evict (cloudflare/pingora#768, PR #823), remove + re-put (PR #1089) and the 4-row
//! frequency sketch (PR #1172). A wrapped weight counter makes every later put evict everything.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tinyufo::TinyUfo;

/// After the workload the cache still admits and serves items.
fn holds_working_set(ufo: &TinyUfo<String, String>, threads: usize) -> bool {
    let keys: Vec<String> = (0..threads).flat_map(|id| (0..5).map(move |k| format!("{id}_{k}"))).collect();
    ufo.force_put(keys[0].clone(), "v".into(), 1);
    keys.iter().any(|k| ufo.get(k).is_some())
}

#[test]
fn concurrent_put_evict_keeps_weights_consistent() {
    let ufo = Arc::new(TinyUfo::<String, String>::new(5, 5));
    let stop = Instant::now() + Duration::from_millis(1500);
    let threads: Vec<_> = (0..8)
        .map(|id| {
            let ufo = ufo.clone();
            std::thread::spawn(move || {
                let keys: Vec<String> = (0..5).map(|k| format!("{id}_{k}")).collect();
                let mut n = 0u64;
                while Instant::now() < stop {
                    for k in &keys {
                        ufo.put(k.clone(), format!("V_{n}"), 1);
                        ufo.get(k);
                        ufo.get(k);
                        if id % 2 == 0 && n.is_multiple_of(7) {
                            ufo.remove(k);
                        }
                    }
                    n += 1;
                }
            })
        })
        .collect();
    for t in threads {
        t.join().expect("no panic in TinyUFO under concurrency");
    }
    assert!(holds_working_set(&ufo, 8), "weights corrupted: everything is evicted");
}

#[test]
fn remove_then_reput() {
    let ufo = TinyUfo::<u8, u8>::new(7, 8);
    ufo.force_put(5, 0, 1);
    ufo.put(3, 0, 1);
    ufo.force_put(3, 0, 1);
    assert_eq!(ufo.remove(&5), Some(0));
    ufo.put(3, 0, 2);
    ufo.put(5, 0, 1);
    ufo.put(5, 0, 2);
    assert_eq!(ufo.get(&5), Some(0));
    ufo.put(0, 0, 2);
    ufo.put(1, 0, 2);
    // still admits and keeps items afterwards
    for i in 10..14u8 {
        ufo.put(i, i, 1);
        ufo.get(&i);
    }
    assert!((10..14u8).any(|i| ufo.get(&i).is_some()));
}

#[test]
fn large_sketch_is_fast_enough() {
    // 4 rows instead of log2(n): a 1M-entry estimate builds and takes puts quickly
    let t0 = Instant::now();
    let ufo = TinyUfo::<u64, u64>::new(1_000_000, 1_000_000);
    for i in 0..200_000u64 {
        ufo.put(i, i, 1);
    }
    assert!(ufo.get(&199_999).is_some() || ufo.get(&0).is_some());
    assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
}
