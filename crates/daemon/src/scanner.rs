//! Face scans and enrollment from camera frames.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pam_biometrics_face::{Engine, Face, Frame, distance};
use pam_biometrics_protocol::{FaceBox, PreviewEvent, PreviewStatus};

use crate::camera::Camera;
use crate::model::{Encoding, pick_evenly};
use crate::preview::PreviewSink;

/// Enrollment needs exactly one face in at least this many frames.
pub const MIN_ENROLL_SAMPLES: usize = 3;

/// Enrollment stores at most this many samples per run.
pub const MAX_ENROLL_SAMPLES: usize = 10;

/// Minimum interval between raw camera preview frames (~30 fps).
const PREVIEW_FRAME_INTERVAL: Duration = Duration::from_millis(33);

/// The result of a scan.
#[derive(Clone, Debug, PartialEq)]
pub struct Scan {
    /// The smallest distance between a face and the model.
    pub best: Option<f64>,
    /// The number of frames with at least one face.
    pub faces: u32,
}

/// Reads faces from a source of frames.
pub trait Scanner: Send + 'static {
    /// Compares the faces in the frames with `model`. Stops at the first
    /// frame with a distance at or below `stop_at`.
    fn scan(
        &mut self,
        model: &[Encoding],
        stop_at: f64,
        preview: &PreviewSink,
    ) -> Result<Scan, String>;

    /// Returns encodings from frames with exactly one face.
    fn enroll(&mut self, preview: &PreviewSink) -> Result<Vec<Encoding>, String>;
}

/// A [`Scanner`] that reads a V4L2 camera and encodes faces with dlib.
#[derive(Debug)]
pub struct CameraScanner {
    /// The camera.
    pub camera: Camera,
    /// The face engine.
    pub engine: Engine,
    /// The duration of a scan.
    pub scan_duration: Duration,
    /// The duration of an enrollment.
    pub enroll_duration: Duration,
    /// Frames with a lower mean brightness (0 to 255) have no usable face.
    pub dark_threshold: f64,
}

/// Most recent dlib detection metadata overlaid onto live camera frames.
#[derive(Clone, Debug, Default)]
struct OverlayState {
    status: PreviewStatus,
    faces: Vec<FaceBox>,
    progress_num: u16,
    progress_den: u16,
    progress_min: u16,
}

fn face_boxes(faces: &[Face]) -> Vec<FaceBox> {
    faces
        .iter()
        .map(|face| FaceBox {
            top: i32::try_from(face.location[0]).unwrap_or(0),
            right: i32::try_from(face.location[1]).unwrap_or(0),
            bottom: i32::try_from(face.location[2]).unwrap_or(0),
            left: i32::try_from(face.location[3]).unwrap_or(0),
        })
        .collect()
}

fn update_overlay(
    overlay: &Mutex<OverlayState>,
    status: PreviewStatus,
    faces: &[Face],
    progress_num: usize,
) {
    let mut state = overlay.lock().unwrap_or_else(PoisonError::into_inner);
    state.status = status;
    state.faces = face_boxes(faces);
    state.progress_num = u16::try_from(progress_num).unwrap_or(u16::MAX);
}

fn duration_ms_u16(duration: Duration) -> u16 {
    u16::try_from(duration.as_millis()).unwrap_or(u16::MAX)
}

impl CameraScanner {
    /// Calls `visit` with each fresh frame, its brightness, and either `None`
    /// (too dark) or the detected faces. While dlib analyzes a frame, the
    /// camera reader thread keeps streaming live ~30 fps frames to `preview`
    /// with the latest overlay metadata.
    fn each_frame(
        &mut self,
        duration: Duration,
        preview: &PreviewSink,
        initial_progress_den: usize,
        initial_progress_min: usize,
        mut visit: impl FnMut(&Mutex<OverlayState>, f64, Option<Vec<Face>>) -> bool,
    ) -> Result<usize, String> {
        let overlay = Arc::new(Mutex::new(OverlayState {
            status: PreviewStatus::Scanning,
            faces: Vec::new(),
            progress_num: 0,
            progress_den: u16::try_from(initial_progress_den).unwrap_or(u16::MAX),
            progress_min: u16::try_from(initial_progress_min).unwrap_or(u16::MAX),
        }));
        let hook_overlay = Arc::clone(&overlay);
        let hook_preview = preview.handle();
        let width_usize = self.camera.width;
        let height_usize = self.camera.height;
        let width_u32 = u32::try_from(width_usize).unwrap_or(0);
        let height_u32 = u32::try_from(height_usize).unwrap_or(0);
        let dark_threshold = self.dark_threshold;
        let total_ms = duration_ms_u16(duration);
        let deadline = Instant::now() + duration;
        let mut last_sent: Option<Instant> = None;

        let mut capture = self
            .camera
            .capture_with_hook(duration, move |rgb| {
                if !hook_preview.has_subscribers() || width_u32 == 0 || height_u32 == 0 {
                    return;
                }
                let now = Instant::now();
                if last_sent.is_some_and(|prev| now.duration_since(prev) < PREVIEW_FRAME_INTERVAL) {
                    return;
                }
                last_sent = Some(now);
                let remaining_ms = duration_ms_u16(deadline.saturating_duration_since(now));
                let brightness_f64 = Frame {
                    rgb,
                    width: width_usize,
                    height: height_usize,
                }
                .brightness();
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "brightness is in 0..=255 where f32 precision is ample"
                )]
                let brightness = brightness_f64 as f32;
                let state = hook_overlay
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let (status, faces) = if brightness_f64 < dark_threshold {
                    (PreviewStatus::Warn, Vec::new())
                } else {
                    (state.status, state.faces)
                };
                hook_preview.publish(PreviewEvent::Frame {
                    width: width_u32,
                    height: height_u32,
                    status,
                    brightness,
                    progress_num: state.progress_num,
                    progress_den: state.progress_den,
                    progress_min: state.progress_min,
                    remaining_ms,
                    total_ms,
                    faces,
                    rgb: rgb.to_vec(),
                });
            })
            .map_err(|error| format!("cannot start ffmpeg: {error}"))?;

        let mut dark = 0;
        while let Some(rgb) = capture.next_frame() {
            let frame = Frame {
                rgb,
                width: self.camera.width,
                height: self.camera.height,
            };
            let brightness = frame.brightness();
            if brightness < self.dark_threshold {
                dark += 1;
                if !visit(&overlay, brightness, None) {
                    break;
                }
                continue;
            }
            let faces = self
                .engine
                .faces(&frame)
                .map_err(|error| error.to_string())?;
            if !visit(&overlay, brightness, Some(faces)) {
                break;
            }
        }
        Ok(dark)
    }
}

impl Scanner for CameraScanner {
    fn scan(
        &mut self,
        model: &[Encoding],
        stop_at: f64,
        preview: &PreviewSink,
    ) -> Result<Scan, String> {
        let mut scan = Scan {
            best: None,
            faces: 0,
        };
        self.each_frame(self.scan_duration, preview, 0, 0, |overlay, _, detected| {
            let Some(faces) = detected else {
                update_overlay(overlay, PreviewStatus::Warn, &[], 0);
                return true;
            };
            let closest = faces
                .iter()
                .flat_map(|face| model.iter().map(|sample| distance(&face.encoding, sample)))
                .reduce(f64::min);
            let status = match closest {
                None => PreviewStatus::Scanning,
                Some(dist) if dist <= stop_at => PreviewStatus::Good,
                Some(dist) if dist <= stop_at * 1.4 => PreviewStatus::Warn,
                Some(_) => PreviewStatus::Bad,
            };
            update_overlay(overlay, status, &faces, 0);
            let Some(closest) = closest else {
                return true;
            };
            scan.faces += 1;
            scan.best = Some(scan.best.map_or(closest, |best| best.min(closest)));
            closest > stop_at
        })?;
        Ok(scan)
    }

    fn enroll(&mut self, preview: &PreviewSink) -> Result<Vec<Encoding>, String> {
        let mut samples = Vec::new();
        let (mut no_face, mut several) = (0, 0);
        let dark = self.each_frame(
            self.enroll_duration,
            preview,
            MAX_ENROLL_SAMPLES,
            MIN_ENROLL_SAMPLES,
            |overlay, _, detected| {
                let Some(mut faces) = detected else {
                    update_overlay(overlay, PreviewStatus::Warn, &[], samples.len());
                    return true;
                };
                match faces.len() {
                    0 => {
                        no_face += 1;
                        update_overlay(overlay, PreviewStatus::Scanning, &[], samples.len());
                    }
                    1 => {
                        update_overlay(overlay, PreviewStatus::Good, &faces, samples.len() + 1);
                        samples.push(faces.remove(0).encoding);
                    }
                    _ => {
                        several += 1;
                        update_overlay(overlay, PreviewStatus::Bad, &faces, samples.len());
                    }
                }
                true
            },
        )?;
        if samples.len() < MIN_ENROLL_SAMPLES {
            let frames = dark + no_face + several + samples.len();
            if frames == 0 {
                return Err(format!(
                    "the camera gave no frames in {:.0} s",
                    self.enroll_duration.as_secs_f64()
                ));
            }
            return Err(format!(
                "{} of {frames} frames had exactly one face, enrollment needs \
                 {MIN_ENROLL_SAMPLES}: {dark} too dark (mean brightness below {}), \
                 {no_face} without a face, {several} with more than one face",
                samples.len(),
                self.dark_threshold
            ));
        }
        Ok(pick_evenly(&samples, MAX_ENROLL_SAMPLES))
    }
}
