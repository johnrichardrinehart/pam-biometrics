//! The fingerprint factor through fprintd on the system D-Bus.
//!
//! The factor verifies until a match, a reject, or a stop. After a device
//! error, it starts a new verification on the same claim after a pause.
//! After a bus error or a missing device, it releases the device and claims
//! it again after a pause.
//!
//! The factor never releases the device because of a device error. A
//! suspend cancels a running verification with a device error, and a
//! `Release` during the suspend fails in libfprint while fprintd forgets
//! the claim anyway: the device stays open, and every later `Claim` fails
//! with "The device has already been opened!" until fprintd exits.
//!
//! No D-Bus call runs while holding the session mutex, every D-Bus call uses
//! a bounded timeout, and non-root callers verify non-interactive polkit
//! authorization before `Claim` so `fprintd` cannot stall behind a screen
//! locker on an unreachable polkit prompt.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pam_biometrics_policy::{Factor, Outcome};
use zbus::blocking::proxy::SignalIterator;
use zbus::blocking::{Connection, Proxy, connection};
use zbus::zvariant::{OwnedObjectPath, Value};

use crate::diag;
use crate::fprintd::{DEVICE_INTERFACE, MANAGER_INTERFACE, MANAGER_PATH, SERVICE};
use crate::session::{Event, FactorTask, Stop, pause};

/// The first pause before a new verification after an error. It doubles
/// up to [`MAX_BACKOFF`] while the errors repeat.
const MIN_BACKOFF: Duration = Duration::from_secs(1);

/// The longest pause before a new verification.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Method timeout for every fprintd and polkit D-Bus call in a PAM session.
const DBUS_CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time `FingerprintStop::stop` waits for `VerifyStop`/`Release`
/// before abandoning cleanup so PAM can exit.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

const POLKIT_SERVICE: &str = "org.freedesktop.PolicyKit1";
const POLKIT_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const POLKIT_INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
const FPRINT_VERIFY_ACTION: &str = "net.reactivated.fprint.device.verify";
const NO_USER_INTERACTION: u32 = 0;

/// The message after a wrong finger when tries remain.
pub const RETRY_MESSAGE: &str = "Fingerprint not recognized. Try again.";

/// What the factor does after a `VerifyStatus` signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Keep the verification. Show the message, if any.
    Wait(Option<&'static str>),
    /// Stop the verification and start a new one. Show the message.
    Restart(&'static str),
    /// End the factor with an outcome.
    Finish(Outcome),
    /// The device failed. Keep the claim, pause, and start a new
    /// verification.
    Fail,
}

/// Counts the tries of one verification.
#[derive(Clone, Copy, Debug)]
pub struct Tries {
    used: u32,
    max: u32,
}

impl Tries {
    /// Allows `max` wrong fingers before a reject.
    #[must_use]
    pub const fn new(max: u32) -> Self {
        Self { used: 0, max }
    }

    /// Returns the action for a `VerifyStatus(result, done)` signal.
    pub fn on_status(&mut self, result: &str, done: bool) -> Action {
        let retry = |message| {
            if done {
                Action::Restart(message)
            } else {
                Action::Wait(Some(message))
            }
        };
        match result {
            "verify-match" => Action::Finish(Outcome::Match),
            "verify-no-match" => {
                self.used += 1;
                if self.used >= self.max {
                    Action::Finish(Outcome::Reject)
                } else {
                    Action::Restart(RETRY_MESSAGE)
                }
            }
            "verify-retry-scan" => retry("Scan your finger again."),
            "verify-swipe-too-short" => retry("The swipe was too short. Try again."),
            "verify-finger-not-centered" => retry("Center your finger on the reader. Try again."),
            "verify-remove-and-retry" => retry("Remove your finger. Then try again."),
            // verify-disconnected, verify-unknown-error, and unknown results.
            _ => Action::Fail,
        }
    }
}

/// D-Bus operations on one fprintd device, abstracted for deadlock tests.
trait DeviceClient: Send + Sync + 'static {
    fn claim(&self, user: &str) -> zbus::Result<()>;
    fn verify_start(&self, finger: &str) -> zbus::Result<()>;
    fn verify_stop(&self) -> zbus::Result<()>;
    fn release(&self) -> zbus::Result<()>;
}

impl DeviceClient for Proxy<'static> {
    fn claim(&self, user: &str) -> zbus::Result<()> {
        self.call("Claim", &(user,))
    }

    fn verify_start(&self, finger: &str) -> zbus::Result<()> {
        self.call("VerifyStart", &(finger,))
    }

    fn verify_stop(&self) -> zbus::Result<()> {
        self.call("VerifyStop", &())
    }

    fn release(&self) -> zbus::Result<()> {
        self.call("Release", &())
    }
}

fn is_timeout_error(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::InputOutput(io_error) => io_error.kind() == ErrorKind::TimedOut,
        zbus::Error::MethodError(name, _, _) => {
            name.as_str() == "org.freedesktop.DBus.Error.NoReply"
        }
        _ => false,
    }
}

fn log_if_timeout(operation: &str, user: &str, started: Instant, error: &zbus::Error) {
    let elapsed = started.elapsed();
    if is_timeout_error(error) || elapsed >= DBUS_CALL_TIMEOUT {
        diag::log_error(&format!(
            "DEADLOCK/TIMEOUT: {operation} for {user} timed out after {:.1} s ({error}); \
             possible fprintd deadlock or blocked polkit prompt",
            elapsed.as_secs_f64()
        ));
    }
}

#[derive(Default)]
struct Session {
    device: Option<Arc<dyn DeviceClient>>,
    claimed: bool,
    verifying: bool,
    stopped: bool,
}

type Shared = Arc<Mutex<Session>>;

fn lock(session: &Shared) -> MutexGuard<'_, Session> {
    session.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes any active device claim out of `session` without performing I/O
/// under the mutex.
fn take_release(
    session: &Shared,
    mark_stopped: bool,
) -> Option<(Arc<dyn DeviceClient>, bool, bool)> {
    let mut guard = lock(session);
    if mark_stopped {
        guard.stopped = true;
    }
    let device = guard.device.take();
    let claimed = std::mem::replace(&mut guard.claimed, false);
    let verifying = std::mem::replace(&mut guard.verifying, false);
    drop(guard);
    device
        .filter(|_| claimed || verifying)
        .map(|device| (device, verifying, claimed))
}

/// Stops verification and releases the device without holding any mutex.
/// Errors do not matter here: the device is unusable or already free.
fn release_device(device: &dyn DeviceClient, user: &str, verifying: bool, claimed: bool) {
    if verifying {
        let started = Instant::now();
        if let Err(error) = device.verify_stop() {
            log_if_timeout("fprintd VerifyStop", user, started, &error);
        }
    }
    if claimed {
        let started = Instant::now();
        if let Err(error) = device.release() {
            log_if_timeout("fprintd Release", user, started, &error);
        }
    }
}

fn release_session(session: &Shared, user: &str) {
    if let Some((device, verifying, claimed)) = take_release(session, false) {
        release_device(device.as_ref(), user, verifying, claimed);
    }
}

/// Marks the session stopped and releases any claimed device, bounding the
/// wait to `timeout` so a wedged `fprintd` cannot block PAM helper exit.
fn stop_session(session: &Shared, user: &str, timeout: Duration, on_timeout: impl FnOnce(&str)) {
    let Some((device, verifying, claimed)) = take_release(session, true) else {
        return;
    };
    let (done_tx, done_rx) = mpsc::channel();
    let owner = user.to_owned();
    thread::spawn(move || {
        release_device(device.as_ref(), &owner, verifying, claimed);
        let _ = done_tx.send(());
    });
    if matches!(
        done_rx.recv_timeout(timeout),
        Err(RecvTimeoutError::Timeout)
    ) {
        let message = format!(
            "DEADLOCK/TIMEOUT: fprintd cleanup (VerifyStop/Release) for {user} did not finish \
             within {:.1} s during stop; abandoning device release so PAM can exit",
            timeout.as_secs_f64()
        );
        on_timeout(&message);
    }
}

/// The fingerprint factor for one user.
#[derive(Debug)]
pub struct FingerprintTask {
    /// The user name for `Claim`.
    pub user: String,
    /// Wrong fingers before a reject.
    pub max_tries: u32,
}

struct FingerprintStop {
    session: Shared,
    user: String,
}

impl Stop for FingerprintStop {
    fn stop(self: Box<Self>) {
        stop_session(&self.session, &self.user, STOP_TIMEOUT, diag::log_error);
    }
}

impl FactorTask for FingerprintTask {
    fn start(self: Box<Self>, events: Sender<Event>) -> Box<dyn Stop> {
        let session = Shared::default();
        let shared = Arc::clone(&session);
        let stop_user = self.user.clone();
        thread::spawn(move || {
            // Wrong fingers count across restarts.
            let mut tries = Tries::new(self.max_tries);
            let mut backoff = Backoff::default();
            loop {
                let outcome = verify(&shared, &self.user, &mut tries, &mut backoff, &events)
                    .unwrap_or(Outcome::NoDecision);
                release_session(&shared, &self.user);
                if outcome != Outcome::NoDecision {
                    let _ = events.send(Event::Finished(Factor::Fingerprint, outcome));
                    return;
                }
                if !backoff.pause(&shared) {
                    return;
                }
            }
        });
        Box::new(FingerprintStop {
            session,
            user: stop_user,
        })
    }
}

/// The pause before a new verification after an error.
struct Backoff(Duration);

impl Default for Backoff {
    fn default() -> Self {
        Self(MIN_BACKOFF)
    }
}

impl Backoff {
    /// A verification started: the next pause is the shortest again.
    fn reset(&mut self) {
        self.0 = MIN_BACKOFF;
    }

    /// Pauses, then doubles the next pause. Returns false if the step
    /// stopped the factor.
    fn pause(&mut self, session: &Shared) -> bool {
        let resumed = pause(self.0, || lock(session).stopped);
        self.0 = (self.0 * 2).min(MAX_BACKOFF);
        resumed
    }
}

/// Checks non-interactively whether polkit allows `net.reactivated.fprint.device.verify`
/// for this D-Bus connection.
///
/// `fprintd`'s `Claim` checks `verify | enroll` with `AllowUserInteraction`
/// hardcoded. If a non-root caller (such as a screen locker during suspend/resume)
/// calls `Claim` while its session is momentarily inactive, `verify` fails and
/// `fprintd` falls through to `enroll`, opening an unreachable polkit prompt
/// behind the lock screen. Pre-checking `verify` with flags=0 avoids triggering
/// that interactive prompt.
fn can_verify_without_interaction(connection: &Connection, user: &str) -> zbus::Result<bool> {
    if nix::unistd::geteuid().is_root() {
        return Ok(true);
    }
    let Some(unique_name) = connection.unique_name() else {
        return Ok(true);
    };
    let authority = Proxy::new(connection, POLKIT_SERVICE, POLKIT_PATH, POLKIT_INTERFACE)?;
    let subject: HashMap<&str, Value<'_>> =
        HashMap::from([("name", Value::Str(unique_name.as_str().into()))]);
    let details: HashMap<&str, &str> = HashMap::new();
    let started = Instant::now();
    let result: zbus::Result<(bool, bool, HashMap<String, String>)> = authority.call(
        "CheckAuthorization",
        &(
            ("system-bus-name", subject),
            FPRINT_VERIFY_ACTION,
            details,
            NO_USER_INTERACTION,
            "",
        ),
    );
    match result {
        Ok((authorized, _challenge, _details)) => Ok(authorized),
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.DBus.Error.ServiceUnknown" =>
        {
            Ok(true)
        }
        Err(error) => {
            log_if_timeout(
                "polkit CheckAuthorization(net.reactivated.fprint.device.verify)",
                user,
                started,
                &error,
            );
            Err(error)
        }
    }
}

/// Claims `device` for `user` without holding the session mutex across the
/// D-Bus call. Returns `Ok(false)` if the session was stopped before or
/// during `Claim`.
fn claim_device(session: &Shared, device: Arc<dyn DeviceClient>, user: &str) -> zbus::Result<bool> {
    if lock(session).stopped {
        return Ok(false);
    }
    let started = Instant::now();
    if let Err(error) = device.claim(user) {
        log_if_timeout("fprintd Claim", user, started, &error);
        return Err(error);
    }
    let mut guard = lock(session);
    if guard.stopped {
        drop(guard);
        release_device(device.as_ref(), user, false, true);
        return Ok(false);
    }
    guard.device = Some(device);
    guard.claimed = true;
    Ok(true)
}

/// Starts a verification unless the step stopped the factor.
fn start_verify(session: &Shared, user: &str) -> zbus::Result<bool> {
    let device = {
        let guard = lock(session);
        if guard.stopped {
            return Ok(false);
        }
        Arc::clone(
            guard
                .device
                .as_ref()
                .expect("the device is set before verification"),
        )
    };
    // "any" accepts every enrolled finger. Without it, fprintd checks only
    // the first enrolled finger.
    let started = Instant::now();
    if let Err(error) = device.verify_start("any") {
        log_if_timeout("fprintd VerifyStart", user, started, &error);
        return Err(error);
    }
    let mut guard = lock(session);
    if guard.stopped {
        drop(guard);
        release_device(device.as_ref(), user, true, false);
        return Ok(false);
    }
    guard.verifying = true;
    Ok(true)
}

/// Stops the verification and keeps the claim.
fn stop_verify(session: &Shared, user: &str) -> zbus::Result<()> {
    let device = {
        let mut guard = lock(session);
        guard.verifying = false;
        guard.device.clone()
    };
    if let Some(device) = device {
        let started = Instant::now();
        if let Err(error) = device.verify_stop() {
            log_if_timeout("fprintd VerifyStop", user, started, &error);
            return Err(error);
        }
    }
    Ok(())
}

/// How one verification ended.
enum Ended {
    /// A match, a reject, or no decision after a stop or a lost fprintd.
    Outcome(Outcome),
    /// The device failed. The claim is still valid.
    DeviceError,
}

/// Claims the device and verifies until an outcome. After a device error,
/// it keeps the claim and starts a new verification after a pause. Returns
/// [`Outcome::NoDecision`] after a stop or a lost fprintd, and an error
/// after a bus error. The caller releases the device in every case.
fn verify(
    session: &Shared,
    user: &str,
    tries: &mut Tries,
    backoff: &mut Backoff,
    events: &Sender<Event>,
) -> zbus::Result<Outcome> {
    let connection = connection::Builder::system()?
        .method_timeout(DBUS_CALL_TIMEOUT)
        .build()?;
    if !can_verify_without_interaction(&connection, user)? {
        return Ok(Outcome::NoDecision);
    }
    let manager = Proxy::new(&connection, SERVICE, MANAGER_PATH, MANAGER_INTERFACE)?;
    let started = Instant::now();
    let path: OwnedObjectPath = manager.call("GetDefaultDevice", &()).inspect_err(|error| {
        log_if_timeout("fprintd GetDefaultDevice", user, started, error);
    })?;
    let device = Proxy::new(&connection, SERVICE, path.into_inner(), DEVICE_INTERFACE)?;
    // Subscribe before VerifyStart, so that no signal gets lost.
    let mut statuses = device.receive_signal("VerifyStatus")?;
    let client: Arc<dyn DeviceClient> = Arc::new(device);
    if !claim_device(session, client, user)? {
        return Ok(Outcome::NoDecision);
    }

    loop {
        if !start_verify(session, user)? {
            return Ok(Outcome::NoDecision);
        }
        backoff.reset();
        match watch(session, user, &mut statuses, tries, events)? {
            Ended::Outcome(outcome) => return Ok(outcome),
            Ended::DeviceError => {
                stop_verify(session, user)?;
                if !backoff.pause(session) {
                    return Ok(Outcome::NoDecision);
                }
            }
        }
    }
}

/// Follows a started verification until it ends.
fn watch(
    session: &Shared,
    user: &str,
    statuses: &mut SignalIterator<'_>,
    tries: &mut Tries,
    events: &Sender<Event>,
) -> zbus::Result<Ended> {
    for message in statuses.by_ref() {
        let (result, done): (String, bool) = message.body().deserialize()?;
        match tries.on_status(&result, done) {
            Action::Wait(message) => {
                if let Some(message) = message {
                    let _ = events.send(Event::Message(message.to_owned()));
                }
            }
            Action::Restart(message) => {
                let _ = events.send(Event::Message(message.to_owned()));
                stop_verify(session, user)?;
                if !start_verify(session, user)? {
                    return Ok(Ended::Outcome(Outcome::NoDecision));
                }
            }
            Action::Finish(outcome) => return Ok(Ended::Outcome(outcome)),
            Action::Fail => return Ok(Ended::DeviceError),
        }
    }
    // The bus closed the stream: fprintd is gone.
    Ok(Ended::Outcome(Outcome::NoDecision))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct BlockingDevice {
        claim_entered: Option<Sender<()>>,
        claim_gate: Mutex<Option<mpsc::Receiver<()>>>,
        release_gate: Mutex<Option<mpsc::Receiver<()>>>,
        releases: Arc<AtomicUsize>,
    }

    impl DeviceClient for BlockingDevice {
        fn claim(&self, _user: &str) -> zbus::Result<()> {
            if let Some(entered) = &self.claim_entered {
                let _ = entered.send(());
            }
            if let Some(gate) = self
                .claim_gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                let _ = gate.recv();
            }
            Ok(())
        }

        fn verify_start(&self, _finger: &str) -> zbus::Result<()> {
            Ok(())
        }

        fn verify_stop(&self) -> zbus::Result<()> {
            Ok(())
        }

        fn release(&self) -> zbus::Result<()> {
            if let Some(gate) = self
                .release_gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                let _ = gate.recv();
            }
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn match_finishes() {
        let mut tries = Tries::new(3);
        assert_eq!(
            tries.on_status("verify-match", true),
            Action::Finish(Outcome::Match)
        );
    }

    #[test]
    fn wrong_finger_restarts_until_max_tries() {
        let mut tries = Tries::new(3);
        assert_eq!(
            tries.on_status("verify-no-match", true),
            Action::Restart(RETRY_MESSAGE)
        );
        assert_eq!(
            tries.on_status("verify-no-match", true),
            Action::Restart(RETRY_MESSAGE)
        );
        assert_eq!(
            tries.on_status("verify-no-match", true),
            Action::Finish(Outcome::Reject)
        );

        let mut once = Tries::new(1);
        assert_eq!(
            once.on_status("verify-no-match", true),
            Action::Finish(Outcome::Reject)
        );
    }

    #[test]
    fn match_after_wrong_finger() {
        let mut tries = Tries::new(3);
        assert_eq!(
            tries.on_status("verify-no-match", true),
            Action::Restart(RETRY_MESSAGE)
        );
        assert_eq!(
            tries.on_status("verify-match", true),
            Action::Finish(Outcome::Match)
        );
    }

    #[test]
    fn retry_statuses_do_not_use_tries() {
        let mut tries = Tries::new(1);
        for result in [
            "verify-retry-scan",
            "verify-swipe-too-short",
            "verify-finger-not-centered",
            "verify-remove-and-retry",
        ] {
            assert!(
                matches!(tries.on_status(result, false), Action::Wait(Some(_))),
                "{result}"
            );
            assert!(
                matches!(tries.on_status(result, true), Action::Restart(_)),
                "{result}"
            );
        }
        assert_eq!(
            tries.on_status("verify-no-match", true),
            Action::Finish(Outcome::Reject)
        );
    }

    #[test]
    fn device_errors_keep_the_claim() {
        let mut tries = Tries::new(1);
        for result in [
            "verify-disconnected",
            "verify-unknown-error",
            "verify-something-new",
        ] {
            assert_eq!(tries.on_status(result, true), Action::Fail, "{result}");
        }
        assert_eq!(
            tries.on_status("verify-no-match", true),
            Action::Finish(Outcome::Reject)
        );
    }

    #[test]
    fn stop_does_not_deadlock_while_claim_blocks() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (unblock_tx, unblock_rx) = mpsc::channel();
        let releases = Arc::new(AtomicUsize::new(0));
        let device: Arc<dyn DeviceClient> = Arc::new(BlockingDevice {
            claim_entered: Some(entered_tx),
            claim_gate: Mutex::new(Some(unblock_rx)),
            release_gate: Mutex::new(None),
            releases: Arc::clone(&releases),
        });
        let session = Shared::default();
        let worker_session = Arc::clone(&session);
        let worker = thread::spawn(move || claim_device(&worker_session, device, "alice"));

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered Claim");

        let started = Instant::now();
        let mut timed_out = false;
        stop_session(&session, "alice", Duration::from_secs(1), |_| {
            timed_out = true;
        });
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "stop blocked on in-flight Claim: {:?}",
            started.elapsed()
        );
        assert!(!timed_out);

        // Once Claim unblocks after stop, the worker releases the claim itself.
        drop(unblock_tx);
        assert!(!worker.join().unwrap().unwrap());
        assert_eq!(releases.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn stop_times_out_and_logs_when_release_blocks() {
        let (unblock_tx, unblock_rx) = mpsc::channel();
        let releases = Arc::new(AtomicUsize::new(0));
        let device: Arc<dyn DeviceClient> = Arc::new(BlockingDevice {
            claim_entered: None,
            claim_gate: Mutex::new(None),
            release_gate: Mutex::new(Some(unblock_rx)),
            releases: Arc::clone(&releases),
        });
        let session = Shared::default();
        assert!(claim_device(&session, device, "alice").unwrap());

        let started = Instant::now();
        let mut logged = None;
        stop_session(&session, "alice", Duration::from_millis(50), |msg| {
            logged = Some(msg.to_owned());
        });
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert!(started.elapsed() < Duration::from_secs(1));
        let message = logged.expect("timeout should be logged noisily");
        assert!(message.contains("DEADLOCK/TIMEOUT"), "{message}");

        drop(unblock_tx);
    }
}
