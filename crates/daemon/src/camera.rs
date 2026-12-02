//! RGB frames from a V4L2 device through an ffmpeg subprocess.
//!
//! A background reader thread continuously drains ffmpeg's stdout into a single
//! latest-frame slot. That keeps the camera pipeline from backing up with stale
//! frames while dlib encodes a face, and lets live preview subscribers receive
//! smooth real-time video concurrently with face recognition.

use std::io::{self, Read as _};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

/// The time that ffmpeg gets after the capture duration before the watchdog
/// kills it.
const WATCHDOG_GRACE: Duration = Duration::from_secs(5);

/// A V4L2 camera.
#[derive(Clone, Debug)]
pub struct Camera {
    /// The device path.
    pub device: String,
    /// The V4L2 input format, for example `mjpeg`.
    pub input_format: Option<String>,
    /// The frame width in pixels.
    pub width: usize,
    /// The frame height in pixels.
    pub height: usize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
struct LatestFrame {
    seq: u64,
    closed: bool,
    rgb: Vec<u8>,
}

impl Camera {
    /// Returns the ffmpeg arguments that capture from the device.
    fn arguments(&self) -> Vec<String> {
        let mut arguments: Vec<String> = [
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "v4l2",
        ]
        .map(str::to_owned)
        .into();
        if let Some(format) = &self.input_format {
            arguments.extend([
                "-input_format".to_owned(),
                format.clone(),
                "-video_size".to_owned(),
                format!("{}x{}", self.width, self.height),
            ]);
        }
        arguments.extend([
            "-i".to_owned(),
            self.device.clone(),
            "-vf".to_owned(),
            format!("scale={}:{}", self.width, self.height),
            "-pix_fmt".to_owned(),
            "rgb24".to_owned(),
            "-f".to_owned(),
            "rawvideo".to_owned(),
            "pipe:1".to_owned(),
        ]);
        arguments
    }

    /// Starts a capture that delivers frames for `duration`. `on_frame` is
    /// called on the reader thread for every captured RGB24 frame as it arrives.
    pub fn capture_with_hook<F>(&self, duration: Duration, mut on_frame: F) -> io::Result<Capture>
    where
        F: FnMut(&[u8]) + Send + 'static,
    {
        let mut child = Command::new("ffmpeg")
            .args(self.arguments())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let mut stdout = child.stdout.take().expect("stdout is piped");
        let pid = Pid::from_raw(i32::try_from(child.id()).expect("PIDs fit in i32"));
        // A stalled device blocks read(). The watchdog kills ffmpeg so that
        // read() returns.
        let (stop, stopped) = mpsc::channel::<()>();
        let watchdog_device = self.device.clone();
        let watchdog_limit = duration + WATCHDOG_GRACE;
        let watchdog = thread::spawn(move || {
            if stopped.recv_timeout(watchdog_limit) == Err(RecvTimeoutError::Timeout) {
                eprintln!(
                    "DEADLOCK/TIMEOUT: camera capture on {watchdog_device} stalled past {} s; \
                     killing ffmpeg pid {pid}",
                    watchdog_limit.as_secs()
                );
                let _ = kill(pid, Signal::SIGKILL);
            }
        });

        let frame_bytes = self.width * self.height * 3;
        let deadline = Instant::now() + duration;
        let shared = Arc::new((
            Mutex::new(LatestFrame {
                seq: 0,
                closed: false,
                rgb: Vec::new(),
            }),
            Condvar::new(),
        ));
        let reader_shared = Arc::clone(&shared);
        let reader = thread::spawn(move || {
            let mut buf = vec![0u8; frame_bytes];
            // Keep draining stdout until Drop kills ffmpeg so ffmpeg never hits EPIPE.
            while stdout.read_exact(&mut buf).is_ok() {
                on_frame(&buf);
                if Instant::now() >= deadline {
                    continue;
                }
                let (mutex, condvar) = &*reader_shared;
                let mut state = lock(mutex);
                if state.rgb.len() != frame_bytes {
                    state.rgb.resize(frame_bytes, 0);
                }
                state.rgb.copy_from_slice(&buf);
                state.seq = state.seq.wrapping_add(1);
                drop(state);
                condvar.notify_all();
            }
            let (mutex, condvar) = &*reader_shared;
            lock(mutex).closed = true;
            condvar.notify_all();
        });

        Ok(Capture {
            child,
            deadline,
            shared,
            last_seq: 0,
            frame: vec![0u8; frame_bytes],
            reader: Some(reader),
            watchdog: Some((stop, watchdog)),
        })
    }
}

/// A running capture. Dropping it stops ffmpeg and joins the reader thread.
#[derive(Debug)]
pub struct Capture {
    child: Child,
    deadline: Instant,
    shared: Arc<(Mutex<LatestFrame>, Condvar)>,
    last_seq: u64,
    frame: Vec<u8>,
    reader: Option<JoinHandle<()>>,
    watchdog: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
}

impl Capture {
    /// Returns the newest frame captured since the previous call. Returns
    /// `None` after the capture duration or at the end of the stream.
    pub fn next_frame(&mut self) -> Option<&[u8]> {
        take_next_frame(
            &self.shared,
            self.deadline,
            &mut self.last_seq,
            &mut self.frame,
        )
    }
}

fn take_next_frame<'a>(
    shared: &(Mutex<LatestFrame>, Condvar),
    deadline: Instant,
    last_seq: &mut u64,
    frame: &'a mut [u8],
) -> Option<&'a [u8]> {
    let (mutex, condvar) = shared;
    let mut state = lock(mutex);
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if state.seq != *last_seq {
            *last_seq = state.seq;
            frame.copy_from_slice(&state.rgb);
            return Some(frame);
        }
        if state.closed {
            return None;
        }
        let (guard, _) = condvar
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(PoisonError::into_inner);
        state = guard;
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // Stop the watchdog first, so that it cannot signal a reused PID.
        if let Some((stop, watchdog)) = self.watchdog.take() {
            drop(stop);
            let _ = watchdog.join();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffmpeg_arguments() {
        let mut camera = Camera {
            device: "/dev/video0".to_owned(),
            input_format: None,
            width: 640,
            height: 360,
        };
        assert_eq!(
            camera.arguments().join(" "),
            "-nostdin -hide_banner -loglevel error -f v4l2 -i /dev/video0 -vf scale=640:360 -pix_fmt rgb24 -f rawvideo pipe:1"
        );
        camera.input_format = Some("mjpeg".to_owned());
        assert_eq!(
            camera.arguments().join(" "),
            "-nostdin -hide_banner -loglevel error -f v4l2 -input_format mjpeg -video_size 640x360 -i /dev/video0 -vf scale=640:360 -pix_fmt rgb24 -f rawvideo pipe:1"
        );
    }

    #[test]
    fn next_frame_stops_at_deadline_even_with_unread_frame() {
        let shared = (
            Mutex::new(LatestFrame {
                seq: 42,
                closed: false,
                rgb: vec![1, 2, 3],
            }),
            Condvar::new(),
        );
        let mut last_seq = 0;
        let mut frame = vec![0; 3];
        let past = Instant::now();
        assert!(take_next_frame(&shared, past, &mut last_seq, &mut frame).is_none());
        assert_eq!(last_seq, 0);
    }
}
