//! Live camera preview broadcast from active captures to per-user subscribers.
//!
//! Each user has a single latest-frame slot. Slow subscribers skip intermediate
//! frames and never stall camera capture. When no subscriber is connected for a
//! user, the scanner skips frame copies.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pam_biometrics_protocol::PreviewEvent;

/// How long a matched auth scan keeps the preview open while waiting for a
/// pending follow-up capture (for example `Op::Enroll` after polkit approval).
const HANDOFF_GRACE: Duration = Duration::from_secs(2);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
struct ChannelState {
    seq: u64,
    active: bool,
    latest: Arc<PreviewEvent>,
    active_captures: usize,
    pending_handoffs: usize,
    capture_gen: u64,
}

#[derive(Debug)]
struct UserChannel {
    state: Mutex<ChannelState>,
    changed: Condvar,
    handoff_changed: Condvar,
    subscribers: AtomicUsize,
}

impl UserChannel {
    fn new() -> Self {
        Self {
            state: Mutex::new(ChannelState {
                seq: 0,
                active: false,
                latest: Arc::new(PreviewEvent::Idle),
                active_captures: 0,
                pending_handoffs: 0,
                capture_gen: 0,
            }),
            changed: Condvar::new(),
            handoff_changed: Condvar::new(),
            subscribers: AtomicUsize::new(0),
        }
    }

    fn publish_locked(&self, state: &mut ChannelState, event: PreviewEvent) {
        let active = !matches!(event, PreviewEvent::Idle);
        state.seq = state.seq.wrapping_add(1);
        state.active = active;
        state.latest = Arc::new(event);
        self.changed.notify_all();
    }

    fn publish(&self, event: PreviewEvent) {
        let mut state = lock(&self.state);
        self.publish_locked(&mut state, event);
    }

    fn has_subscribers(&self) -> bool {
        self.subscribers.load(Ordering::Acquire) > 0
    }
}

/// Manages per-user live preview channels.
#[derive(Debug, Default)]
pub struct PreviewHub {
    channels: Mutex<HashMap<String, Arc<UserChannel>>>,
}

impl PreviewHub {
    /// Creates an empty hub.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn channel(&self, user: &str) -> Arc<UserChannel> {
        let mut channels = lock(&self.channels);
        Arc::clone(
            channels
                .entry(user.to_owned())
                .or_insert_with(|| Arc::new(UserChannel::new())),
        )
    }

    /// Starts an active capture session for `user`. Dropping the guard
    /// publishes [`PreviewEvent::Idle`] so every subscriber hides its window,
    /// unless a follow-up capture handoff is pending and requested via
    /// [`PreviewSink::hold_for_handoff`].
    #[must_use]
    pub fn begin_capture(&self, user: &str) -> PreviewSink {
        let channel = self.channel(user);
        {
            let mut state = lock(&channel.state);
            state.active_captures += 1;
            state.capture_gen = state.capture_gen.wrapping_add(1);
        }
        channel.handoff_changed.notify_all();
        PreviewSink {
            channel,
            sent_frame: Arc::new(AtomicUsize::new(0)),
            handoff_grace: false,
            handoff_timeout: HANDOFF_GRACE,
        }
    }

    /// Marks that a follow-up capture for `user` is expected once the current
    /// authorization check completes. Dropping the guard releases the hold and
    /// hides the preview immediately if no capture is running.
    #[must_use]
    pub fn hold_handoff(&self, user: &str) -> PreviewHandoffGuard {
        let channel = self.channel(user);
        lock(&channel.state).pending_handoffs += 1;
        PreviewHandoffGuard { channel }
    }

    /// Subscribes to live preview events for `user`.
    #[must_use]
    pub fn subscribe(&self, user: &str) -> PreviewSubscription {
        let channel = self.channel(user);
        channel.subscribers.fetch_add(1, Ordering::AcqRel);
        let state = lock(&channel.state);
        // If a capture is already running, deliver its latest frame at once.
        let last_seq = if state.active {
            state.seq.wrapping_sub(1)
        } else {
            state.seq
        };
        drop(state);
        PreviewSubscription { channel, last_seq }
    }
}

/// RAII guard indicating a follow-up capture is pending for a user.
#[derive(Debug)]
pub struct PreviewHandoffGuard {
    channel: Arc<UserChannel>,
}

impl Drop for PreviewHandoffGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.channel.state);
        state.pending_handoffs = state.pending_handoffs.saturating_sub(1);
        if state.pending_handoffs == 0 && state.active_captures == 0 && state.active {
            self.channel.publish_locked(&mut state, PreviewEvent::Idle);
        }
        drop(state);
        self.channel.handoff_changed.notify_all();
    }
}

/// Sink passed to the scanner during one capture.
#[derive(Debug)]
pub struct PreviewSink {
    channel: Arc<UserChannel>,
    sent_frame: Arc<AtomicUsize>,
    handoff_grace: bool,
    handoff_timeout: Duration,
}

/// Cloneable publisher handle that sends frames without ending the capture on drop.
#[derive(Clone, Debug)]
pub struct PreviewHandle {
    channel: Arc<UserChannel>,
    sent_frame: Arc<AtomicUsize>,
}

impl PreviewHandle {
    /// Returns true if at least one subscriber is listening for frames.
    #[must_use]
    pub fn has_subscribers(&self) -> bool {
        self.channel.has_subscribers()
    }

    /// Publishes a frame to subscribers.
    pub fn publish(&self, event: PreviewEvent) {
        if !matches!(event, PreviewEvent::Idle) {
            self.sent_frame.store(1, Ordering::Release);
        }
        self.channel.publish(event);
    }
}

impl PreviewSink {
    /// Returns a cloneable handle for background reader threads.
    #[must_use]
    pub fn handle(&self) -> PreviewHandle {
        PreviewHandle {
            channel: Arc::clone(&self.channel),
            sent_frame: Arc::clone(&self.sent_frame),
        }
    }

    /// Keeps the preview open briefly on drop when a follow-up capture is
    /// already pending for the same user, avoiding a close-and-reopen blink.
    pub fn hold_for_handoff(&mut self) {
        self.handoff_grace = true;
    }
}

impl Drop for PreviewSink {
    fn drop(&mut self) {
        let sent = self.sent_frame.load(Ordering::Acquire) != 0;
        let mut state = lock(&self.channel.state);
        state.active_captures = state.active_captures.saturating_sub(1);
        if state.active_captures > 0 {
            return;
        }
        if self.handoff_grace && state.pending_handoffs > 0 && state.active {
            let capture_gen = state.capture_gen;
            let channel = Arc::clone(&self.channel);
            let grace = self.handoff_timeout;
            drop(state);
            thread::spawn(move || {
                let deadline = Instant::now() + grace;
                let mut state = lock(&channel.state);
                while state.capture_gen == capture_gen
                    && state.active_captures == 0
                    && state.pending_handoffs > 0
                    && state.active
                {
                    let now = Instant::now();
                    if now >= deadline {
                        channel.publish_locked(&mut state, PreviewEvent::Idle);
                        return;
                    }
                    let (guard, _) = channel
                        .handoff_changed
                        .wait_timeout(state, deadline - now)
                        .unwrap_or_else(PoisonError::into_inner);
                    state = guard;
                }
            });
            return;
        }
        if sent || self.channel.has_subscribers() {
            self.channel.publish_locked(&mut state, PreviewEvent::Idle);
        }
    }
}

/// Subscription for one connected preview client.
#[derive(Debug)]
pub struct PreviewSubscription {
    channel: Arc<UserChannel>,
    last_seq: u64,
}

impl PreviewSubscription {
    /// Waits up to `timeout` for the next preview event. Returns `None` on timeout.
    #[must_use]
    pub fn next_timeout(&mut self, timeout: Duration) -> Option<Arc<PreviewEvent>> {
        let mut state = lock(&self.channel.state);
        if state.seq == self.last_seq {
            let (guard, _) = self
                .channel
                .changed
                .wait_timeout(state, timeout)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
        }
        if state.seq == self.last_seq {
            return None;
        }
        self.last_seq = state.seq;
        Some(Arc::clone(&state.latest))
    }
}

impl Drop for PreviewSubscription {
    fn drop(&mut self) {
        self.channel.subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use pam_biometrics_protocol::PreviewStatus;

    use super::*;

    #[test]
    fn subscriber_receives_frames_and_idle_on_drop() {
        let hub = PreviewHub::new();
        let mut sub = hub.subscribe("alice");
        assert!(sub.next_timeout(Duration::from_millis(5)).is_none());

        let sink = hub.begin_capture("alice");
        let handle = sink.handle();
        assert!(handle.has_subscribers());
        let frame = PreviewEvent::Frame {
            width: 1,
            height: 1,
            status: PreviewStatus::Scanning,
            brightness: 42.0,
            progress_num: 0,
            progress_den: 0,
            progress_min: 0,
            remaining_ms: 4000,
            total_ms: 4000,
            faces: vec![],
            rgb: vec![10, 20, 30],
        };
        handle.publish(frame.clone());
        assert_eq!(*sub.next_timeout(Duration::from_millis(50)).unwrap(), frame);

        drop(handle);
        drop(sink);
        assert_eq!(
            *sub.next_timeout(Duration::from_millis(50)).unwrap(),
            PreviewEvent::Idle
        );
    }

    #[test]
    fn late_subscriber_sees_active_frame() {
        let hub = PreviewHub::new();
        let sink = hub.begin_capture("alice");
        let handle = sink.handle();
        let frame = PreviewEvent::Frame {
            width: 1,
            height: 1,
            status: PreviewStatus::Good,
            brightness: 100.0,
            progress_num: 1,
            progress_den: 10,
            progress_min: 3,
            remaining_ms: 5000,
            total_ms: 6000,
            faces: vec![],
            rgb: vec![1, 2, 3],
        };
        handle.publish(frame.clone());
        let mut sub = hub.subscribe("alice");
        assert_eq!(*sub.next_timeout(Duration::from_millis(50)).unwrap(), frame);
    }

    fn sample_frame(status: PreviewStatus, progress_num: u16) -> PreviewEvent {
        PreviewEvent::Frame {
            width: 1,
            height: 1,
            status,
            brightness: 100.0,
            progress_num,
            progress_den: 10,
            progress_min: 3,
            remaining_ms: 4000,
            total_ms: 6000,
            faces: vec![],
            rgb: vec![1, 2, 3],
        }
    }

    #[test]
    fn handoff_bridges_matched_scan_into_enroll_without_idle() {
        let hub = PreviewHub::new();
        let mut sub = hub.subscribe("alice");
        let handoff = hub.hold_handoff("alice");

        let mut scan_sink = hub.begin_capture("alice");
        let auth_frame = sample_frame(PreviewStatus::Good, 0);
        scan_sink.handle().publish(auth_frame.clone());
        assert_eq!(
            *sub.next_timeout(Duration::from_millis(50)).unwrap(),
            auth_frame
        );
        scan_sink.hold_for_handoff();
        drop(scan_sink);

        // No Idle while waiting for enroll to start.
        assert!(sub.next_timeout(Duration::from_millis(30)).is_none());

        // Enroll capture takes over seamlessly and emits Idle immediately on drop.
        let enroll_sink = hub.begin_capture("alice");
        let enroll_frame = sample_frame(PreviewStatus::Scanning, 1);
        enroll_sink.handle().publish(enroll_frame.clone());
        assert_eq!(
            *sub.next_timeout(Duration::from_millis(50)).unwrap(),
            enroll_frame
        );
        drop(enroll_sink);
        assert_eq!(
            *sub.next_timeout(Duration::from_millis(50)).unwrap(),
            PreviewEvent::Idle
        );
        drop(handoff);
    }

    #[test]
    fn handoff_emits_idle_immediately_when_guard_drops() {
        let hub = PreviewHub::new();
        let mut sub = hub.subscribe("alice");
        let handoff = hub.hold_handoff("alice");

        let mut scan_sink = hub.begin_capture("alice");
        scan_sink
            .handle()
            .publish(sample_frame(PreviewStatus::Good, 0));
        let _ = sub.next_timeout(Duration::from_millis(50)).unwrap();
        scan_sink.hold_for_handoff();
        drop(scan_sink);
        assert!(sub.next_timeout(Duration::from_millis(20)).is_none());

        drop(handoff);
        assert_eq!(
            *sub.next_timeout(Duration::from_millis(50)).unwrap(),
            PreviewEvent::Idle
        );
    }

    #[test]
    fn handoff_emits_idle_after_grace_timeout() {
        let hub = PreviewHub::new();
        let mut sub = hub.subscribe("alice");
        let _handoff = hub.hold_handoff("alice");

        let mut scan_sink = hub.begin_capture("alice");
        scan_sink.handoff_timeout = Duration::from_millis(30);
        scan_sink
            .handle()
            .publish(sample_frame(PreviewStatus::Good, 0));
        let _ = sub.next_timeout(Duration::from_millis(50)).unwrap();
        scan_sink.hold_for_handoff();
        drop(scan_sink);

        assert_eq!(
            *sub.next_timeout(Duration::from_millis(200)).unwrap(),
            PreviewEvent::Idle
        );
    }
}
