//! A stack of work shared by threads, where doing one item can add more: the walk's
//! directories, each of which may hold more directories.
//!
//! The work is over when no item is left to do and no thread is still doing one, since
//! only a thread doing one can add more. So the queue counts, in `pending`, the items
//! not yet done: on the stack, waiting to be tried again, or being done. The work is over
//! exactly when it reaches 0. Every change happens under one lock, and a thread with
//! nothing to take waits on a condition variable until another thread adds items or
//! finishes the work.
//!
//! An item can be put off, to be tried again once another item is done: the walk puts
//! off a directory it can't open for want of file descriptors, which finishing other
//! items frees. Only a [`MayRetry`] the queue hands out allows it, and an item's last try
//! comes without one. That try comes once no thread is doing an item, when nothing can
//! free anything, so every item ends done: between two items done, each item is put off
//! at most once, and items are done only once each.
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
    /// Items put off until another item is done.
    put_off: Vec<T>,
    /// Items put off with nothing left that could help them: their last tries.
    last_tries: Vec<T>,
    /// Threads doing an item.
    busy: usize,
    /// Items not yet done: on the stack, put off, on their last tries, or being done.
    pending: usize,
    /// A thread panicked while doing an item, so the items it would have added will never
    /// come: the other threads stop rather than wait for them.
    abandoned: bool,
}

/// Leave to put an item off and try it again later; see [`Outcome::PutOff`]. Only the
/// queue makes one, and it can't be copied.
pub struct MayRetry(());

/// What became of an item.
pub enum Outcome<T> {
    /// It is done, and led to these items.
    Done(Vec<T>),
    /// Try it again once another item is done.
    PutOff(T, MayRetry),
}

impl<T> WorkQueue<T> {
    pub fn new(items: Vec<T>) -> Self {
        let pending = items.len();
        let state =
            State { stack: items, put_off: Vec::new(), last_tries: Vec::new(), busy: 0, pending, abandoned: false };
        WorkQueue { state: Mutex::new(state), ready: Condvar::new() }
    }

    /// The lock. A thread can panic only while doing an item, never while holding the
    /// lock, so the state is consistent even if the lock is poisoned.
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Do items until the work is over. Every thread sharing the queue calls this. `work`
    /// gets each item with leave to put it off, except on its last try. If `work` panics,
    /// the other threads return once they finish the item they are doing, and the panic
    /// carries on in this one.
    pub fn run(&self, mut work: impl FnMut(T, Option<MayRetry>) -> Outcome<T>) {
        while let Some((item, may_retry)) = self.take() {
            let guard = AbandonOnPanic(self);
            let outcome = work(item, may_retry);
            drop(guard);
            match outcome {
                Outcome::Done(more) => self.finish(more),
                Outcome::PutOff(item, MayRetry(())) => self.put_off(item),
            }
        }
    }

    /// The next item, and leave to put it off unless it's its last try; waiting while
    /// there is none but a thread doing an item may add one; `None` once the work is over
    /// or abandoned.
    fn take(&self) -> Option<(T, Option<MayRetry>)> {
        let mut state = self.lock();
        loop {
            if state.abandoned {
                return None;
            }
            if let Some(item) = state.stack.pop() {
                state.busy += 1;
                return Some((item, Some(MayRetry(()))));
            }
            if let Some(item) = state.last_tries.pop() {
                state.busy += 1;
                return Some((item, None));
            }
            if state.pending == 0 {
                return None;
            }
            if state.busy == 0 {
                // Only put-off items are left, and nothing is being done that could help
                // them: give each its last try.
                let state = &mut *state;
                debug_assert!(!state.put_off.is_empty(), "items pending but none anywhere");
                std::mem::swap(&mut state.last_tries, &mut state.put_off);
                self.ready.notify_all();
                continue;
            }
            state = self.ready.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Finish an item, adding the items it led to, and give the put-off items another
    /// try.
    fn finish(&self, more: Vec<T>) {
        let mut state = self.lock();
        state.busy -= 1;
        let added = more.len();
        state.pending = state.pending + added - 1;
        state.stack.extend(more);
        let state = &mut *state;
        let retried = state.put_off.len();
        state.stack.append(&mut state.put_off);
        if state.pending == 0 {
            // The work is over: every waiting thread must see that and return.
            self.ready.notify_all();
        } else {
            // This thread takes one of the items itself; wake a thread for each other.
            for _ in 1..added + retried {
                self.ready.notify_one();
            }
        }
    }

    /// Put an item off until another item is done. If none is being done, this thread
    /// gives the put-off items their last tries when it next takes one.
    fn put_off(&self, item: T) {
        let mut state = self.lock();
        state.busy -= 1;
        state.put_off.push(item);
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

/// How the tests' work puts items off.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
enum Policy {
    Never,
    /// The first try of each item.
    Once,
    /// Every try but the last.
    Always,
}

/// A test item: a node of a binary tree, numbered as in a heap from 1, and how often it
/// was put off.
#[cfg(test)]
#[derive(Clone, Copy)]
struct Node {
    tree: usize,
    n: u32,
    put_off: u32,
}

#[cfg(test)]
impl Node {
    fn root(tree: usize) -> Node {
        Node { tree, n: 1, put_off: 0 }
    }
}

/// Test work over binary trees: node `n` above `depth` adds `2n` and `2n + 1`, so every
/// item is distinct. `done` gets each item done.
#[cfg(test)]
fn tree_work(
    depth: u32,
    policy: Policy,
    mut done: impl FnMut(Done),
) -> impl FnMut(Node, Option<MayRetry>) -> Outcome<Node> {
    move |node, may_retry| match (policy, may_retry) {
        (Policy::Once, Some(may)) if node.put_off == 0 => Outcome::PutOff(Node { put_off: 1, ..node }, may),
        (Policy::Always, Some(may)) => Outcome::PutOff(Node { put_off: node.put_off + 1, ..node }, may),
        (_, may_retry) => {
            let Node { tree, n, put_off } = node;
            done((tree, n, put_off, may_retry.is_none()));
            let child = |n| Node { tree, n, put_off: 0 };
            Outcome::Done(if n < 1 << depth { vec![child(2 * n), child(2 * n + 1)] } else { vec![] })
        }
    }
}

/// An item done: its tree and node, how often it was put off, and whether it was done
/// on its last try.
#[cfg(test)]
type Done = (usize, u32, u32, bool);

/// Check what [`tree_work`] did over `trees` trees of `depth` under `policy`: it did each
/// item exactly once, and as the policy has it.
/// - Never: never put off, so never on a last try.
/// - Once: put off once, then done on its next try, whichever kind that was.
/// - Always: put off until its last try, and done on that.
#[cfg(test)]
fn check_done(mut done: Vec<Done>, trees: usize, depth: u32, policy: Policy) {
    done.sort_unstable();
    let items: Vec<(usize, u32)> = done.iter().map(|&(tree, n, ..)| (tree, n)).collect();
    let every: Vec<(usize, u32)> = (0..trees).flat_map(|tree| (1..1 << (depth + 1)).map(move |n| (tree, n))).collect();
    assert_eq!(items, every, "{policy:?}");
    for &(tree, n, put_off, last) in &done {
        let as_it_should = match policy {
            Policy::Never => put_off == 0 && !last,
            Policy::Once => put_off == 1,
            Policy::Always => put_off >= 1 && last,
        };
        assert!(as_it_should, "{policy:?}: tree {tree} node {n} was put off {put_off} times; last try: {last}");
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    /// Run `threads` threads over `trees` trees of `depth`, and check what they did.
    fn run(threads: usize, trees: usize, depth: u32, policy: Policy) {
        let queue = WorkQueue::new((0..trees).map(Node::root).collect());
        let done = Mutex::new(Vec::new());
        thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| queue.run(tree_work(depth, policy, |d| done.lock().unwrap().push(d))));
            }
        });
        check_done(done.into_inner().unwrap(), trees, depth, policy);
    }

    #[test]
    fn does_every_item_once() {
        for policy in [Policy::Never, Policy::Once, Policy::Always] {
            for threads in [1, 2, 3, 8, 64] {
                run(threads, 1, 10, policy);
            }
        }
    }

    #[test]
    fn starts_empty_or_with_many() {
        run(4, 0, 3, Policy::Never);
        run(4, 5, 0, Policy::Once);
        run(4, 5, 0, Policy::Always);
    }

    /// Items put off whenever they may be end on their last tries, which come once no
    /// thread is doing an item.
    #[test]
    fn last_tries_come_when_nothing_else_can() {
        let queue = WorkQueue::new(vec![1, 2, 3]);
        let (put_off, last) = (Mutex::new(0), Mutex::new(Vec::new()));
        queue.run(|n, may_retry| match may_retry {
            Some(may) => {
                *put_off.lock().unwrap() += 1;
                Outcome::PutOff(n, may)
            }
            None => {
                last.lock().unwrap().push(n);
                Outcome::Done(vec![])
            }
        });
        assert_eq!(put_off.into_inner().unwrap(), 3);
        let mut last = last.into_inner().unwrap();
        last.sort_unstable();
        assert_eq!(last, [1, 2, 3]);
    }

    /// A panic in one thread stops the rest, instead of leaving them waiting for the
    /// items that thread would have added.
    #[test]
    fn a_panic_stops_every_thread() {
        let (sent, finished) = mpsc::channel();
        thread::spawn(move || {
            let queue = WorkQueue::new(vec![Node::root(0)]);
            let joined: Vec<bool> = thread::scope(|s| {
                let workers: Vec<_> = (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            queue.run(tree_work(12, Policy::Once, |(_, n, ..)| {
                                if n == 9 {
                                    panic!("injected");
                                }
                            }))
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

    /// `threads` threads, `trees` trees of `depth` to start. Bugs in a protocol like this
    /// one show up within a few preemptions, and bounding them keeps larger models
    /// tractable: unbounded, three threads take hours.
    fn check(threads: usize, trees: usize, depth: u32, policy: Policy, preemptions: Option<usize>) {
        let mut model = loom::model::Builder::new();
        model.preemption_bound = preemptions;
        model.check(move || {
            let queue = Arc::new(WorkQueue::new((0..trees).map(Node::root).collect()));
            let done = Arc::new(Mutex::new(Vec::new()));
            let work = || {
                let done = done.clone();
                tree_work(depth, policy, move |d| done.lock().unwrap().push(d))
            };
            let workers: Vec<_> = (1..threads)
                .map(|_| {
                    let (queue, work) = (queue.clone(), work());
                    loom::thread::spawn(move || queue.run(work))
                })
                .collect();
            queue.run(work());
            for w in workers {
                w.join().unwrap();
            }
            check_done(done.lock().unwrap().clone(), trees, depth, policy);
        });
    }

    #[test]
    fn two_threads_one_split() {
        check(2, 1, 1, Policy::Never, None);
    }

    #[test]
    fn two_threads_two_splits() {
        check(2, 1, 2, Policy::Never, Some(4));
    }

    #[test]
    fn three_threads_one_split() {
        check(3, 1, 1, Policy::Never, Some(2));
    }

    #[test]
    fn three_threads_two_splits() {
        check(3, 1, 2, Policy::Never, Some(2));
    }

    #[test]
    fn three_threads_two_roots() {
        check(3, 2, 1, Policy::Never, Some(2));
    }

    #[test]
    fn two_threads_put_off_once() {
        check(2, 1, 1, Policy::Once, Some(3));
    }

    #[test]
    fn two_threads_put_off_always() {
        check(2, 1, 1, Policy::Always, Some(3));
    }

    #[test]
    fn three_threads_put_off_once() {
        check(3, 1, 1, Policy::Once, Some(2));
    }

    #[test]
    fn three_threads_put_off_always() {
        check(3, 2, 0, Policy::Always, Some(2));
    }
}
