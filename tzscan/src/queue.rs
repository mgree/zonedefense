//! A stack of work shared by threads, where doing one item can add more: the walk's
//! directories, each of which may hold more directories.
//!
//! The work is over when the stack is empty and no thread is still doing an item, since
//! only a thread doing one can add more. So the queue counts, in `pending`, the items on
//! the stack and those being done: it is never less than the stack's length, and the work
//! is over exactly when it reaches 0. Every change happens under one lock, and a thread
//! with nothing to take waits on a condition variable until another thread adds items or
//! finishes the work.
//!
//! The model checks at the end of this file run every interleaving of a few threads
//! with [loom](https://docs.rs/loom), in under a second: `RUSTFLAGS="--cfg loom" cargo
//! test -p tzscan --release --bin tzscan`.

use std::sync::PoisonError;
use std::thread;

#[cfg(all(test, loom))]
use loom::sync::{Condvar, Mutex, MutexGuard};
#[cfg(not(all(test, loom)))]
use std::sync::{Condvar, Mutex, MutexGuard};

pub struct WorkQueue<T> {
    state: Mutex<State<T>>,
    /// Signalled when items are added, when the work is over, and when it is abandoned.
    ready: Condvar,
}

struct State<T> {
    stack: Vec<T>,
    /// Items on the stack or being done.
    pending: usize,
    /// A thread panicked while doing an item, so the items it would have added will never
    /// come: the other threads stop rather than wait for them.
    abandoned: bool,
}

impl<T> WorkQueue<T> {
    pub fn new(items: Vec<T>) -> Self {
        let pending = items.len();
        WorkQueue { state: Mutex::new(State { stack: items, pending, abandoned: false }), ready: Condvar::new() }
    }

    /// The lock. A thread can panic only while doing an item, never while holding the
    /// lock, so the state is consistent even if the lock is poisoned.
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Do items until the work is over, adding the items `work` returns for each. Every
    /// thread sharing the queue calls this. If `work` panics, the other threads return
    /// once they finish the item they are doing, and the panic carries on in this one.
    pub fn run(&self, mut work: impl FnMut(T) -> Vec<T>) {
        while let Some(item) = self.take() {
            let guard = AbandonOnPanic(self);
            let more = work(item);
            drop(guard);
            self.finish(more);
        }
    }

    /// The next item, waiting while the stack is empty but other threads may add to it;
    /// `None` once the work is over or abandoned.
    fn take(&self) -> Option<T> {
        let mut state = self.lock();
        loop {
            if state.abandoned {
                return None;
            }
            if let Some(item) = state.stack.pop() {
                return Some(item);
            }
            if state.pending == 0 {
                return None;
            }
            state = self.ready.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Finish an item, adding the items it led to.
    fn finish(&self, more: Vec<T>) {
        let mut state = self.lock();
        let added = more.len();
        state.pending = state.pending + added - 1;
        state.stack.extend(more);
        if state.pending == 0 {
            // The work is over: every waiting thread must see that and return.
            self.ready.notify_all();
        } else {
            // This thread takes one of the new items itself; wake a thread for each other.
            for _ in 1..added {
                self.ready.notify_one();
            }
        }
    }
}

/// Abandons the queue if dropped while its thread is panicking, so that the other
/// threads don't wait forever for items the panicking one would have added.
struct AbandonOnPanic<'a, T>(&'a WorkQueue<T>);

impl<T> Drop for AbandonOnPanic<'_, T> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.lock().abandoned = true;
            self.0.ready.notify_all();
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    /// Items are nodes of a binary tree numbered as in a heap, from 1: node `n` above
    /// `depth` adds `2n` and `2n + 1`, so every item is distinct.
    fn binary_tree(depth: u32) -> impl Fn(u32) -> Vec<u32> {
        move |n| if n < 1 << depth { vec![2 * n, 2 * n + 1] } else { vec![] }
    }

    #[test]
    fn does_every_item_once() {
        for threads in [1, 2, 3, 8, 64] {
            let queue = WorkQueue::new(vec![1]);
            let done = Mutex::new(Vec::new());
            let grow = binary_tree(10);
            thread::scope(|s| {
                for _ in 0..threads {
                    s.spawn(|| {
                        queue.run(|n| {
                            done.lock().unwrap().push(n);
                            grow(n)
                        })
                    });
                }
            });
            let mut done = done.into_inner().unwrap();
            done.sort_unstable();
            assert!(done.iter().copied().eq(1..1 << 11), "{threads} threads");
        }
    }

    #[test]
    fn starts_empty_or_with_many() {
        let queue: WorkQueue<u8> = WorkQueue::new(vec![]);
        queue.run(|_| unreachable!());
        let queue = WorkQueue::new(vec![0; 5]);
        let done = AtomicUsize::new(0);
        queue.run(|_| {
            done.fetch_add(1, Ordering::Relaxed);
            vec![]
        });
        assert_eq!(done.into_inner(), 5);
    }

    /// A panic in one thread stops the rest, instead of leaving them waiting for the
    /// items that thread would have added.
    #[test]
    fn a_panic_stops_every_thread() {
        let (sent, finished) = mpsc::channel();
        thread::spawn(move || {
            let queue = WorkQueue::new(vec![1]);
            let grow = binary_tree(12);
            let joined: Vec<bool> = thread::scope(|s| {
                let workers: Vec<_> = (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            queue.run(|n| {
                                if n == 9 {
                                    panic!("injected");
                                }
                                grow(n)
                            })
                        })
                    })
                    .collect();
                workers.into_iter().map(|w| w.join().is_err()).collect()
            });
            sent.send(joined).unwrap();
        });
        let joined = finished.recv_timeout(Duration::from_secs(30)).expect("the threads hung");
        assert!(joined.iter().any(|&panicked| panicked));
    }
}

/// Every interleaving of a few threads: each item is done exactly once, every thread
/// returns (loom reports a deadlock if all of them wait), and nothing waits forever.
#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;

    use super::*;

    /// `threads` threads, `initial` trees to start, each node splitting in two until
    /// `depth`. An item is a tree and a node in it, numbered as in a heap from 1, so every
    /// item is distinct. Bugs in a protocol like this one show up within a few
    /// preemptions, and bounding them keeps larger models tractable: unbounded, three
    /// threads take hours.
    fn check(threads: usize, initial: usize, depth: u32, preemptions: Option<usize>) {
        let mut model = loom::model::Builder::new();
        model.preemption_bound = preemptions;
        model.check(move || {
            let queue = Arc::new(WorkQueue::new((0..initial).map(|tree| (tree, 1u32)).collect()));
            let done = Arc::new(Mutex::new(Vec::new()));
            let work = {
                let done = done.clone();
                move |(tree, n): (usize, u32)| {
                    done.lock().unwrap().push((tree, n));
                    if n < 1 << depth { vec![(tree, 2 * n), (tree, 2 * n + 1)] } else { vec![] }
                }
            };
            let workers: Vec<_> = (1..threads)
                .map(|_| {
                    let (queue, work) = (queue.clone(), work.clone());
                    loom::thread::spawn(move || queue.run(work))
                })
                .collect();
            queue.run(work);
            for w in workers {
                w.join().unwrap();
            }
            let mut done = done.lock().unwrap().clone();
            done.sort_unstable();
            let every: Vec<(usize, u32)> =
                (0..initial).flat_map(|tree| (1..1 << (depth + 1)).map(move |n| (tree, n))).collect();
            assert_eq!(done, every);
        });
    }

    #[test]
    fn two_threads_one_split() {
        check(2, 1, 1, None);
    }

    #[test]
    fn two_threads_two_splits() {
        check(2, 1, 2, Some(4));
    }

    #[test]
    fn three_threads_one_split() {
        check(3, 1, 1, Some(2));
    }

    #[test]
    fn three_threads_two_splits() {
        check(3, 1, 2, Some(2));
    }

    #[test]
    fn three_threads_two_roots() {
        check(3, 2, 1, Some(2));
    }
}
