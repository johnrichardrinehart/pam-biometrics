//! Socket protocol between `pam-biometricsd` and its clients.
//!
//! A client connects to the Unix socket, writes one request as a line of
//! JSON, and reads one reply as a line of JSON. The daemon identifies the
//! client from the peer credentials of the socket.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The default socket path.
pub const DEFAULT_SOCKET: &str = "/run/pam-biometrics/socket";

/// The maximum length of a request line, newline included.
pub const MAX_REQUEST_BYTES: u64 = 4096;

/// Magic bytes at the start of every binary preview packet.
pub const PREVIEW_MAGIC: [u8; 4] = *b"PBPF";

/// Length in bytes of a binary preview packet header.
pub const PREVIEW_HEADER_BYTES: usize = 32;

/// Maximum face boxes allowed in one preview packet.
pub const MAX_PREVIEW_FACES: usize = 256;

/// Maximum frame dimension accepted in a preview packet.
pub const MAX_PREVIEW_DIM: u32 = 4096;

/// A request operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Start a background scan. The result stays until a `take` or the TTL.
    Scan,
    /// Return the stored result. Do not consume it.
    Status,
    /// Wait for a running scan, then return the stored result.
    Wait,
    /// Wait for a running scan, then return and consume the stored result.
    Take,
    /// Scan now and return the result. Do not store it.
    Verify,
    /// Record face samples for the user.
    Enroll,
    /// Remove the face samples of the user.
    Delete,
    /// Count the face samples of the user.
    List,
    /// Stream live preview frames while the camera runs for the user.
    Preview,
}

impl Op {
    /// Returns the name that the protocol uses.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Status => "status",
            Self::Wait => "wait",
            Self::Take => "take",
            Self::Verify => "verify",
            Self::Enroll => "enroll",
            Self::Delete => "delete",
            Self::List => "list",
            Self::Preview => "preview",
        }
    }
}

/// A request from a client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The operation.
    pub op: Op,
    /// The user that the operation applies to.
    pub user: String,
    /// For `enroll`: keep the samples that exist and add new ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub add: bool,
    /// For `wait` and `take`: the maximum time to wait for a running scan.
    /// The daemon also applies its own limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

impl Request {
    /// Creates a request without options.
    #[must_use]
    pub fn new(op: Op, user: &str) -> Self {
        Self {
            op,
            user: user.to_owned(),
            add: false,
            wait_ms: None,
        }
    }
}

/// The state of the last scan of a user.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ScanResult {
    /// A scan runs.
    Scanning,
    /// A scan ended.
    Finished {
        /// The smallest distance between a face and the enrolled samples.
        /// `None` if no frame had a face.
        best: Option<f64>,
        /// The number of frames with at least one face.
        faces: u32,
    },
    /// The user has no enrolled face.
    NoModel,
}

/// A reply from the daemon. Each operation sets a subset of the fields.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    /// The reason for a failure. The other fields are absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The camera device of the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// For `scan`: true if this request started a scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<bool>,
    /// For `status`, `wait`, `take`, and `verify`: the scan state. Absent if
    /// the daemon has no result for the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ScanResult>,
    /// For `enroll` and `list`: the number of enrolled samples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<usize>,
    /// For `delete`: true if a model existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
}

impl Reply {
    /// Creates an error reply.
    #[must_use]
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            error: Some(message.into()),
            ..Self::default()
        }
    }
}

/// Status of a live preview frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum PreviewStatus {
    /// Camera is scanning and searching for a face.
    #[default]
    Scanning = 0,
    /// Face matched or enrollment captured a valid single face.
    Good = 1,
    /// Frame is too dark or no matching face yet.
    Warn = 2,
    /// Face was rejected or multiple faces appeared during enrollment.
    Bad = 3,
}

impl PreviewStatus {
    /// Converts a wire status byte into a [`PreviewStatus`].
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::Good,
            2 => Self::Warn,
            3 => Self::Bad,
            _ => Self::Scanning,
        }
    }
}

/// Face bounding box in `(top, right, bottom, left)` image coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaceBox {
    /// Top row in pixels.
    pub top: i32,
    /// Right column in pixels.
    pub right: i32,
    /// Bottom row in pixels.
    pub bottom: i32,
    /// Left column in pixels.
    pub left: i32,
}

/// A live preview event streamed after a successful `Op::Preview` handshake.
#[derive(Clone, Debug, PartialEq)]
pub enum PreviewEvent {
    /// Capture stopped. Hide the preview.
    Idle,
    /// A camera frame with face boxes and status.
    Frame {
        /// Frame width in pixels.
        width: u32,
        /// Frame height in pixels.
        height: u32,
        /// Status cue for border and face box colors.
        status: PreviewStatus,
        /// Mean frame brightness from 0 to 255.
        brightness: f32,
        /// Samples collected so far (for example during enrollment).
        progress_num: u16,
        /// Target maximum samples (0 when not applicable).
        progress_den: u16,
        /// Minimum samples required for success (0 when not applicable).
        progress_min: u16,
        /// Remaining capture time in milliseconds.
        remaining_ms: u16,
        /// Total capture window duration in milliseconds (0 when not applicable).
        total_ms: u16,
        /// Detected face boxes in image coordinates.
        faces: Vec<FaceBox>,
        /// Raw 8-bit RGB24 pixels (`width * height * 3` bytes).
        rgb: Vec<u8>,
    },
}

fn rgb_len(width: u32, height: u32, kind: io::ErrorKind) -> io::Result<usize> {
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(3))
        .ok_or_else(|| io::Error::new(kind, "frame size overflow"))
}

fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le_i32(bytes: &[u8]) -> i32 {
    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Writes one binary preview packet to `writer`.
pub fn write_preview_event(writer: &mut impl Write, event: &PreviewEvent) -> io::Result<()> {
    let mut header = [0u8; PREVIEW_HEADER_BYTES];
    header[0..4].copy_from_slice(&PREVIEW_MAGIC);
    match event {
        PreviewEvent::Idle => {
            writer.write_all(&header)?;
            writer.flush()
        }
        PreviewEvent::Frame {
            width,
            height,
            status,
            brightness,
            progress_num,
            progress_den,
            progress_min,
            remaining_ms,
            total_ms,
            faces,
            rgb,
        } => {
            let face_count = u16::try_from(faces.len().min(MAX_PREVIEW_FACES))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many faces"))?;
            if rgb.len() != rgb_len(*width, *height, io::ErrorKind::InvalidInput)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rgb buffer length does not match dimensions",
                ));
            }
            header[4] = 1;
            header[5] = *status as u8;
            header[6..8].copy_from_slice(&face_count.to_le_bytes());
            header[8..12].copy_from_slice(&width.to_le_bytes());
            header[12..16].copy_from_slice(&height.to_le_bytes());
            header[16..20].copy_from_slice(&brightness.to_le_bytes());
            header[20..22].copy_from_slice(&progress_num.to_le_bytes());
            header[22..24].copy_from_slice(&progress_den.to_le_bytes());
            header[24..26].copy_from_slice(&progress_min.to_le_bytes());
            header[26..28].copy_from_slice(&remaining_ms.to_le_bytes());
            header[28..30].copy_from_slice(&total_ms.to_le_bytes());
            writer.write_all(&header)?;
            for face in faces.iter().take(usize::from(face_count)) {
                let mut box_bytes = [0u8; 16];
                box_bytes[0..4].copy_from_slice(&face.top.to_le_bytes());
                box_bytes[4..8].copy_from_slice(&face.right.to_le_bytes());
                box_bytes[8..12].copy_from_slice(&face.bottom.to_le_bytes());
                box_bytes[12..16].copy_from_slice(&face.left.to_le_bytes());
                writer.write_all(&box_bytes)?;
            }
            writer.write_all(rgb)?;
            writer.flush()
        }
    }
}

/// Reads one binary preview packet from `reader`.
pub fn read_preview_event(reader: &mut impl Read) -> io::Result<PreviewEvent> {
    let mut header = [0u8; PREVIEW_HEADER_BYTES];
    reader.read_exact(&mut header)?;
    if header[0..4] != PREVIEW_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid preview packet magic",
        ));
    }
    match header[4] {
        0 => Ok(PreviewEvent::Idle),
        1 => {
            let status = PreviewStatus::from_byte(header[5]);
            let face_count = usize::from(le_u16(&header[6..8]));
            if face_count > MAX_PREVIEW_FACES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many face boxes in preview packet",
                ));
            }
            let width = le_u32(&header[8..12]);
            let height = le_u32(&header[12..16]);
            if width == 0 || height == 0 || width > MAX_PREVIEW_DIM || height > MAX_PREVIEW_DIM {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid preview frame dimensions",
                ));
            }
            let brightness = f32::from_bits(le_u32(&header[16..20]));
            let progress_num = le_u16(&header[20..22]);
            let progress_den = le_u16(&header[22..24]);
            let progress_min = le_u16(&header[24..26]);
            let remaining_ms = le_u16(&header[26..28]);
            let total_ms = le_u16(&header[28..30]);
            let mut faces = Vec::with_capacity(face_count);
            for _ in 0..face_count {
                let mut box_bytes = [0u8; 16];
                reader.read_exact(&mut box_bytes)?;
                faces.push(FaceBox {
                    top: le_i32(&box_bytes[0..4]),
                    right: le_i32(&box_bytes[4..8]),
                    bottom: le_i32(&box_bytes[8..12]),
                    left: le_i32(&box_bytes[12..16]),
                });
            }
            let mut rgb = vec![0u8; rgb_len(width, height, io::ErrorKind::InvalidData)?];
            reader.read_exact(&mut rgb)?;
            Ok(PreviewEvent::Frame {
                width,
                height,
                status,
                brightness,
                progress_num,
                progress_den,
                progress_min,
                remaining_ms,
                total_ms,
                faces,
                rgb,
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown preview packet kind",
        )),
    }
}

fn send_request(
    socket: &Path,
    request: &Request,
    timeout: Duration,
) -> io::Result<(BufReader<UnixStream>, Reply)> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut reader = BufReader::new(stream);
    let mut reply_line = String::new();
    reader.read_line(&mut reply_line)?;
    if reply_line.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the daemon closed the connection",
        ));
    }
    let reply = serde_json::from_str(&reply_line)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok((reader, reply))
}

/// Connects to `socket`, requests a live preview stream for `user`, and
/// returns the open reader plus the daemon handshake reply.
pub fn open_preview(
    socket: &Path,
    user: &str,
    handshake_timeout: Duration,
) -> io::Result<(BufReader<UnixStream>, Reply)> {
    let (reader, reply) =
        send_request(socket, &Request::new(Op::Preview, user), handshake_timeout)?;
    reader.get_ref().set_read_timeout(None)?;
    reader.get_ref().set_write_timeout(None)?;
    Ok((reader, reply))
}

/// Sends `request` to the daemon at `socket` and reads the reply. `timeout`
/// limits each read and write.
pub fn call(socket: &Path, request: &Request, timeout: Duration) -> io::Result<Reply> {
    Ok(send_request(socket, request, timeout)?.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        let mut request = Request::new(Op::Enroll, "alice");
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"op":"enroll","user":"alice"}"#
        );
        request.add = true;
        request.wait_ms = Some(500);
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"op":"enroll","user":"alice","add":true,"wait_ms":500}"#
        );
        assert!(serde_json::from_str::<Request>(r#"{"op":"scan","user":"a","x":1}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"op":"verdict","user":"a"}"#).is_err());
    }

    #[test]
    fn reply_wire_format() {
        let reply = Reply {
            device: Some("/dev/video0".to_owned()),
            result: Some(ScanResult::Finished {
                best: Some(0.25),
                faces: 4,
            }),
            ..Reply::default()
        };
        let text = serde_json::to_string(&reply).unwrap();
        assert_eq!(
            text,
            r#"{"device":"/dev/video0","result":{"state":"finished","best":0.25,"faces":4}}"#
        );
        assert_eq!(serde_json::from_str::<Reply>(&text).unwrap(), reply);

        let no_face = ScanResult::Finished {
            best: None,
            faces: 0,
        };
        assert_eq!(
            serde_json::to_string(&no_face).unwrap(),
            r#"{"state":"finished","best":null,"faces":0}"#
        );
        assert_eq!(
            serde_json::to_string(&ScanResult::NoModel).unwrap(),
            r#"{"state":"no-model"}"#
        );
        assert_eq!(
            serde_json::to_string(&Reply::error("permission denied")).unwrap(),
            r#"{"error":"permission denied"}"#
        );
    }

    #[test]
    fn call_round_trip() {
        let directory =
            std::env::temp_dir().join(format!("pam-biometrics-protocol-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let socket = directory.join("socket");
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let request: Request = serde_json::from_str(&line).unwrap();
            let mut reply = serde_json::to_vec(&Reply {
                samples: Some(request.user.len()),
                ..Reply::default()
            })
            .unwrap();
            reply.push(b'\n');
            (&stream).write_all(&reply).unwrap();
        });
        let reply = call(
            &socket,
            &Request::new(Op::List, "alice"),
            Duration::from_secs(5),
        )
        .unwrap();
        server.join().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        assert_eq!(reply.samples, Some(5));
    }

    #[test]
    fn preview_event_round_trip() {
        let mut buf = Vec::new();
        let frame = PreviewEvent::Frame {
            width: 2,
            height: 2,
            status: PreviewStatus::Good,
            brightness: 123.5,
            progress_num: 4,
            progress_den: 10,
            progress_min: 3,
            remaining_ms: 3450,
            total_ms: 6000,
            faces: vec![FaceBox {
                top: 1,
                right: 10,
                bottom: 12,
                left: 2,
            }],
            rgb: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        };
        write_preview_event(&mut buf, &frame).unwrap();
        write_preview_event(&mut buf, &PreviewEvent::Idle).unwrap();

        let mut cursor = io::Cursor::new(buf);
        assert_eq!(read_preview_event(&mut cursor).unwrap(), frame);
        assert_eq!(read_preview_event(&mut cursor).unwrap(), PreviewEvent::Idle);
    }
}
