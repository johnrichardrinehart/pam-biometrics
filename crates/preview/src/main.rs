//! pam-biometrics-preview: draggable Wayland layer-shell live camera preview.
//!
//! Connects to `pam-biometricsd` using `Op::Preview` and stays invisible while
//! idle. While a capture runs for the current user, it maps an `Overlay`
//! layer-shell surface with `keyboard_interactivity = None` so password prompts
//! keep focus, and lets the user drag the preview anywhere on screen.

mod position;
mod render;

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use clap::Parser;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::sys::mman::{MapFlags, ProtFlags, mmap, munmap};
use nix::unistd::{Uid, User, ftruncate, pipe, read, write};
use pam_biometrics_protocol::{DEFAULT_SOCKET, PreviewEvent, open_preview, read_preview_event};
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_callback::{self, WlCallback};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_seat::{self, WlSeat};
use wayland_client::protocol::wl_shm::{Format, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, QueueHandle, WEnum, delegate_noop};
use wayland_protocols::wp::cursor_shape::v1::client::wp_cursor_shape_device_v1::{
    Shape, WpCursorShapeDeviceV1,
};
use wayland_protocols::wp::cursor_shape::v1::client::wp_cursor_shape_manager_v1::WpCursorShapeManagerV1;
use wayland_protocols::wp::relative_pointer::zv1::client::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1;
use wayland_protocols::wp::relative_pointer::zv1::client::zwp_relative_pointer_v1::{
    self, ZwpRelativePointerV1,
};
use wayland_protocols::xdg::xdg_output::zv1::client::zxdg_output_manager_v1::ZxdgOutputManagerV1;
use wayland_protocols::xdg::xdg_output::zv1::client::zxdg_output_v1::{self, ZxdgOutputV1};
use wayland_protocols_wlr::layer_shell::v1::client::zwlr_layer_shell_v1::{
    Layer, ZwlrLayerShellV1,
};
use wayland_protocols_wlr::layer_shell::v1::client::zwlr_layer_surface_v1::{
    self, Anchor, KeyboardInteractivity, ZwlrLayerSurfaceV1,
};

use crate::render::{RenderInput, render_argb8888};

const BTN_LEFT: u32 = 0x110;
const DEFAULT_WIDTH: u32 = 640;
const DEFAULT_HEIGHT: u32 = 360;
const DEFAULT_TOP_MARGIN: i32 = 48;
const FALLBACK_OUTPUT_WIDTH: i32 = 1920;
const FALLBACK_OUTPUT_HEIGHT: i32 = 1080;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const RECONNECT_INITIAL: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(5);

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Live draggable Wayland camera preview for pam-biometrics"
)]
struct Cli {
    /// Path to the pam-biometricsd Unix socket.
    #[arg(long, default_value = DEFAULT_SOCKET)]
    socket: PathBuf,

    /// Target user name. Defaults to the current effective user.
    #[arg(long)]
    user: Option<String>,

    /// Preview width in logical pixels.
    #[arg(long, default_value_t = DEFAULT_WIDTH)]
    width: u32,

    /// Preview height in logical pixels.
    #[arg(long, default_value_t = DEFAULT_HEIGHT)]
    height: u32,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn current_user() -> Result<String, String> {
    let uid = Uid::effective();
    User::from_uid(uid)
        .map_err(|error| format!("cannot look up uid {uid}: {error}"))?
        .map(|user| user.name)
        .ok_or_else(|| format!("unknown uid {uid}"))
}

fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(io::Error::from)?;
    let next = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
    fcntl(fd, FcntlArg::F_SETFL(next)).map_err(io::Error::from)?;
    Ok(())
}

struct Mailbox {
    latest: Mutex<Option<PreviewEvent>>,
    wake_tx: OwnedFd,
}

impl Mailbox {
    fn push(&self, event: PreviewEvent) {
        *lock(&self.latest) = Some(event);
        let _ = write(&self.wake_tx, &[1u8]);
    }

    fn take(&self) -> Option<PreviewEvent> {
        lock(&self.latest).take()
    }
}

fn spawn_daemon_reader(socket: PathBuf, user: String, mailbox: Arc<Mailbox>) {
    thread::spawn(move || {
        let mut backoff = RECONNECT_INITIAL;
        loop {
            if let Ok((mut reader, reply)) = open_preview(&socket, &user, HANDSHAKE_TIMEOUT) {
                if let Some(error) = reply.error {
                    eprintln!("pam-biometrics-preview: daemon refused preview: {error}");
                } else {
                    backoff = RECONNECT_INITIAL;
                    while let Ok(event) = read_preview_event(&mut reader) {
                        mailbox.push(event);
                    }
                    mailbox.push(PreviewEvent::Idle);
                    continue;
                }
            }
            thread::sleep(backoff);
            backoff = (backoff * 2).min(RECONNECT_MAX);
        }
    });
}

struct ShmSlot {
    buffer: WlBuffer,
    ptr: NonNull<u8>,
    len: usize,
    busy: bool,
}

impl Drop for ShmSlot {
    fn drop(&mut self) {
        self.buffer.destroy();
        // SAFETY: `ptr` and `len` came from a successful `mmap` of this slot.
        unsafe {
            let _ = munmap(self.ptr.cast(), self.len);
        }
    }
}

struct ShmBuffers {
    pool: WlShmPool,
    _fd: OwnedFd,
    slots: [ShmSlot; 2],
}

impl Drop for ShmBuffers {
    fn drop(&mut self) {
        self.pool.destroy();
    }
}

impl ShmBuffers {
    fn create(shm: &WlShm, width: u32, height: u32, qh: &QueueHandle<App>) -> io::Result<Self> {
        let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
        let w_i32 = i32::try_from(width).map_err(|_| invalid("width too large"))?;
        let h_i32 = i32::try_from(height).map_err(|_| invalid("height too large"))?;
        let stride = w_i32
            .checked_mul(4)
            .ok_or_else(|| invalid("stride overflow"))?;
        let slot_size = usize::try_from(stride)
            .ok()
            .and_then(|s| s.checked_mul(usize::try_from(height).ok()?))
            .ok_or_else(|| invalid("buffer size overflow"))?;
        let page = usize::try_from(
            nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
                .ok()
                .flatten()
                .unwrap_or(4096),
        )
        .unwrap_or(4096);
        let aligned = slot_size.div_ceil(page) * page;
        let total_size = aligned
            .checked_mul(2)
            .ok_or_else(|| invalid("pool size overflow"))?;
        let total_i32 = i32::try_from(total_size).map_err(|_| invalid("pool too large"))?;
        let aligned_i32 = i32::try_from(aligned).map_err(|_| invalid("offset too large"))?;
        let len_nz =
            std::num::NonZeroUsize::new(slot_size).ok_or_else(|| invalid("empty buffer"))?;

        let fd = memfd_create(c"pam-biometrics-preview", MFdFlags::MFD_CLOEXEC)
            .map_err(io::Error::from)?;
        ftruncate(&fd, i64::from(total_i32)).map_err(io::Error::from)?;

        let pool = shm.create_pool(fd.as_fd(), total_i32, qh, ());
        let make_slot = |index: usize, offset: i32| -> io::Result<ShmSlot> {
            let buffer =
                pool.create_buffer(offset, w_i32, h_i32, stride, Format::Argb8888, qh, index);
            // SAFETY: `offset` is page-aligned (`0` or `aligned`) and `offset + slot_size <= total_size`.
            let ptr = unsafe {
                mmap(
                    None,
                    len_nz,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    MapFlags::MAP_SHARED,
                    &fd,
                    i64::from(offset),
                )
            }
            .map_err(io::Error::from)?;
            Ok(ShmSlot {
                buffer,
                ptr: ptr.cast(),
                len: slot_size,
                busy: false,
            })
        };
        let slots = [make_slot(0, 0)?, make_slot(1, aligned_i32)?];
        Ok(Self {
            pool,
            _fd: fd,
            slots,
        })
    }

    fn acquire_free(&mut self) -> Option<(&WlBuffer, &mut [u8])> {
        let slot = self.slots.iter_mut().find(|slot| !slot.busy)?;
        slot.busy = true;
        // SAFETY: `slot.ptr` is mapped for `slot.len` bytes and released by the compositor.
        let slice = unsafe { std::slice::from_raw_parts_mut(slot.ptr.as_ptr(), slot.len) };
        Some((&slot.buffer, slice))
    }
}

struct OutputInfo {
    name: u32,
    wl_output: WlOutput,
    xdg_output: Option<ZxdgOutputV1>,
    logical_w: Option<i32>,
    logical_h: Option<i32>,
    mode_w: i32,
    mode_h: i32,
    scale: i32,
}

impl OutputInfo {
    fn logical_size(&self) -> (i32, i32) {
        if let (Some(w), Some(h)) = (self.logical_w, self.logical_h)
            && w > 0
            && h > 0
        {
            return (w, h);
        }
        let scale = self.scale.max(1);
        if self.mode_w > 0 && self.mode_h > 0 {
            return (self.mode_w / scale, self.mode_h / scale);
        }
        (FALLBACK_OUTPUT_WIDTH, FALLBACK_OUTPUT_HEIGHT)
    }
}

struct Overlay {
    surface: WlSurface,
    layer_surface: ZwlrLayerSurfaceV1,
    buffers: ShmBuffers,
    width: u32,
    height: u32,
    configured: bool,
    pos_x: i32,
    pos_y: i32,
    dragging: bool,
    drag_start_x: i32,
    drag_start_y: i32,
    drag_accum_x: f64,
    drag_accum_y: f64,
    grab_x: f64,
    grab_y: f64,
    move_in_flight: bool,
}

impl Drop for Overlay {
    fn drop(&mut self) {
        self.layer_surface.destroy();
        self.surface.destroy();
    }
}

#[derive(Default)]
struct App {
    compositor: Option<WlCompositor>,
    shm: Option<WlShm>,
    layer_shell: Option<ZwlrLayerShellV1>,
    xdg_output_mgr: Option<ZxdgOutputManagerV1>,
    cursor_shape_mgr: Option<WpCursorShapeManagerV1>,
    relative_pointer_mgr: Option<ZwpRelativePointerManagerV1>,
    seat: Option<WlSeat>,
    pointer: Option<WlPointer>,
    relative_pointer: Option<ZwpRelativePointerV1>,
    cursor_shape_dev: Option<WpCursorShapeDeviceV1>,
    outputs: Vec<OutputInfo>,

    target_width: u32,
    target_height: u32,
    pos_path: Option<PathBuf>,

    overlay: Option<Overlay>,
    pending_frame: Option<PreviewEvent>,
    pointer_on_overlay: bool,
    pointer_x: f64,
    pointer_y: f64,
    enter_serial: u32,
}

impl App {
    fn new(target_width: u32, target_height: u32) -> Self {
        Self {
            target_width,
            target_height,
            pos_path: position::default_path(),
            ..Self::default()
        }
    }

    fn output_size(&self) -> (i32, i32) {
        self.outputs.first().map_or(
            (FALLBACK_OUTPUT_WIDTH, FALLBACK_OUTPUT_HEIGHT),
            OutputInfo::logical_size,
        )
    }

    fn effective_window_size(&self) -> (u32, u32) {
        let (out_w, out_h) = self.output_size();
        let max_w = u32::try_from((out_w - 64).max(240)).unwrap_or(self.target_width);
        let max_h = u32::try_from((out_h - 64).max(135)).unwrap_or(self.target_height);
        let mut w = self.target_width.min(max_w);
        let mut h = self.target_height.min(max_h);
        if w < self.target_width || h < self.target_height {
            let scaled_h = u32::try_from(
                u64::from(w) * u64::from(self.target_height) / u64::from(self.target_width.max(1)),
            )
            .unwrap_or(h);
            if scaled_h <= max_h {
                h = scaled_h.max(1);
            } else {
                w = u32::try_from(
                    u64::from(h) * u64::from(self.target_width)
                        / u64::from(self.target_height.max(1)),
                )
                .unwrap_or(w)
                .max(1);
            }
        }
        (w, h)
    }

    fn set_cursor(&self, shape: Shape) {
        if let Some(dev) = &self.cursor_shape_dev {
            dev.set_shape(self.enter_serial, shape);
        }
    }

    fn save_current_position(&self) {
        if let (Some(path), Some(overlay)) = (&self.pos_path, &self.overlay) {
            position::save(path, overlay.pos_x, overlay.pos_y);
        }
    }

    fn hide_overlay(&mut self) {
        if self.overlay.as_ref().is_some_and(|o| o.dragging) {
            self.save_current_position();
        }
        self.overlay = None;
        self.pending_frame = None;
        self.pointer_on_overlay = false;
    }

    fn ensure_overlay(&mut self, qh: &QueueHandle<Self>) -> bool {
        if self.overlay.is_some() {
            return true;
        }
        let (Some(compositor), Some(shm), Some(layer_shell)) =
            (&self.compositor, &self.shm, &self.layer_shell)
        else {
            return false;
        };
        let (win_w, win_h) = self.effective_window_size();
        let Ok(buffers) = ShmBuffers::create(shm, win_w, win_h, qh) else {
            eprintln!("pam-biometrics-preview: failed to allocate shm buffers");
            return false;
        };
        let (out_w, out_h) = self.output_size();
        let win_w_i32 = i32::try_from(win_w).unwrap_or(i32::MAX);
        let win_h_i32 = i32::try_from(win_h).unwrap_or(i32::MAX);
        let (raw_x, raw_y) = self
            .pos_path
            .as_deref()
            .and_then(position::load)
            .unwrap_or(((out_w - win_w_i32) / 2, DEFAULT_TOP_MARGIN));
        let (pos_x, pos_y) = position::clamp(raw_x, raw_y, win_w_i32, win_h_i32, out_w, out_h);

        let surface = compositor.create_surface(qh, ());
        let layer_surface = layer_shell.get_layer_surface(
            &surface,
            None,
            Layer::Overlay,
            "pam-biometrics-preview".to_owned(),
            qh,
            (),
        );
        layer_surface.set_size(win_w, win_h);
        layer_surface.set_anchor(Anchor::Top | Anchor::Left);
        layer_surface.set_exclusive_zone(-1);
        layer_surface.set_keyboard_interactivity(KeyboardInteractivity::None);
        layer_surface.set_margin(pos_y, 0, 0, pos_x);
        surface.commit();

        self.overlay = Some(Overlay {
            surface,
            layer_surface,
            buffers,
            width: win_w,
            height: win_h,
            configured: false,
            pos_x,
            pos_y,
            dragging: false,
            drag_start_x: pos_x,
            drag_start_y: pos_y,
            drag_accum_x: 0.0,
            drag_accum_y: 0.0,
            grab_x: 0.0,
            grab_y: 0.0,
            move_in_flight: false,
        });
        true
    }

    fn handle_preview_event(&mut self, event: PreviewEvent, qh: &QueueHandle<Self>) {
        match event {
            PreviewEvent::Idle => self.hide_overlay(),
            frame @ PreviewEvent::Frame { .. } => {
                if self.ensure_overlay(qh) {
                    self.pending_frame = Some(frame);
                    self.draw_pending_frame();
                }
            }
        }
    }

    fn draw_pending_frame(&mut self) {
        let Some(overlay) = &mut self.overlay else {
            return;
        };
        if !overlay.configured {
            return;
        }
        let Some(PreviewEvent::Frame {
            width,
            height,
            status,
            progress_num,
            progress_den,
            progress_min,
            remaining_ms,
            total_ms,
            faces,
            rgb,
            ..
        }) = self.pending_frame.as_ref()
        else {
            return;
        };
        let Some((buffer, dst)) = overlay.buffers.acquire_free() else {
            return;
        };
        render_argb8888(
            dst,
            overlay.width as usize,
            overlay.height as usize,
            &RenderInput {
                src_w: *width as usize,
                src_h: *height as usize,
                rgb,
                faces,
                status: *status,
                progress_num: *progress_num,
                progress_den: *progress_den,
                progress_min: *progress_min,
                remaining_ms: *remaining_ms,
                total_ms: *total_ms,
            },
        );
        overlay.surface.attach(Some(buffer), 0, 0);
        overlay.surface.damage_buffer(
            0,
            0,
            i32::try_from(overlay.width).unwrap_or(i32::MAX),
            i32::try_from(overlay.height).unwrap_or(i32::MAX),
        );
        overlay.surface.commit();
        self.pending_frame = None;
    }

    fn move_overlay_to(&mut self, target_x: i32, target_y: i32) -> bool {
        let (out_w, out_h) = self.output_size();
        let Some(overlay) = &mut self.overlay else {
            return false;
        };
        let win_w = i32::try_from(overlay.width).unwrap_or(i32::MAX);
        let win_h = i32::try_from(overlay.height).unwrap_or(i32::MAX);
        let (new_x, new_y) = position::clamp(target_x, target_y, win_w, win_h, out_w, out_h);
        if new_x == overlay.pos_x && new_y == overlay.pos_y {
            return false;
        }
        overlay.pos_x = new_x;
        overlay.pos_y = new_y;
        overlay.layer_surface.set_margin(new_y, 0, 0, new_x);
        overlay.surface.commit();
        true
    }

    fn apply_relative_drag(&mut self, dx: f64, dy: f64) {
        let Some(overlay) = &mut self.overlay else {
            return;
        };
        if !overlay.dragging {
            return;
        }
        overlay.drag_accum_x += dx;
        overlay.drag_accum_y += dy;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "accumulated pointer drag deltas are small pixel values"
        )]
        let (target_x, target_y) = (
            overlay.drag_start_x + overlay.drag_accum_x.round() as i32,
            overlay.drag_start_y + overlay.drag_accum_y.round() as i32,
        );
        self.move_overlay_to(target_x, target_y);
    }

    fn try_drag_step(&mut self, conn: &Connection, qh: &QueueHandle<Self>) {
        let Some(overlay) = &self.overlay else {
            return;
        };
        if !overlay.dragging || overlay.move_in_flight {
            return;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pointer drag deltas are small pixel values"
        )]
        let (dx, dy) = (
            (self.pointer_x - overlay.grab_x).round() as i32,
            (self.pointer_y - overlay.grab_y).round() as i32,
        );
        if (dx != 0 || dy != 0) && self.move_overlay_to(overlay.pos_x + dx, overlay.pos_y + dy) {
            if let Some(overlay) = &mut self.overlay {
                overlay.move_in_flight = true;
            }
            let _ = conn.display().sync(qh, ());
        }
    }
}

delegate_noop!(App: ignore WlCompositor);
delegate_noop!(App: ignore WlShm);
delegate_noop!(App: ignore WlShmPool);
delegate_noop!(App: ignore WlSurface);
delegate_noop!(App: ignore ZwlrLayerShellV1);
delegate_noop!(App: ignore WpCursorShapeManagerV1);
delegate_noop!(App: ignore WpCursorShapeDeviceV1);
delegate_noop!(App: ignore ZwpRelativePointerManagerV1);
delegate_noop!(App: ignore ZxdgOutputManagerV1);

impl Dispatch<WlRegistry, ()> for App {
    fn event(
        state: &mut Self,
        registry: &WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        match event {
            wl_registry::Event::Global {
                name,
                interface,
                version,
            } => match interface.as_str() {
                "wl_compositor" => {
                    state.compositor = Some(registry.bind(name, version.min(6), qh, ()));
                }
                "wl_shm" => state.shm = Some(registry.bind(name, 1, qh, ())),
                "zwlr_layer_shell_v1" => {
                    state.layer_shell = Some(registry.bind(name, version.min(4), qh, ()));
                }
                "wl_seat" if state.seat.is_none() => {
                    state.seat = Some(registry.bind(name, version.min(7), qh, ()));
                }
                "wp_cursor_shape_manager_v1" => {
                    let mgr: WpCursorShapeManagerV1 = registry.bind(name, 1, qh, ());
                    if let Some(pointer) = &state.pointer {
                        state.cursor_shape_dev = Some(mgr.get_pointer(pointer, qh, ()));
                    }
                    state.cursor_shape_mgr = Some(mgr);
                }
                "zwp_relative_pointer_manager_v1" => {
                    let mgr: ZwpRelativePointerManagerV1 = registry.bind(name, 1, qh, ());
                    if let Some(pointer) = &state.pointer {
                        state.relative_pointer = Some(mgr.get_relative_pointer(pointer, qh, ()));
                    }
                    state.relative_pointer_mgr = Some(mgr);
                }
                "zxdg_output_manager_v1" => {
                    let mgr: ZxdgOutputManagerV1 = registry.bind(name, version.min(3), qh, ());
                    for output in &mut state.outputs {
                        if output.xdg_output.is_none() {
                            output.xdg_output =
                                Some(mgr.get_xdg_output(&output.wl_output, qh, output.name));
                        }
                    }
                    state.xdg_output_mgr = Some(mgr);
                }
                "wl_output" => {
                    let wl_output: WlOutput = registry.bind(name, version.min(4), qh, name);
                    let xdg_output = state
                        .xdg_output_mgr
                        .as_ref()
                        .map(|mgr| mgr.get_xdg_output(&wl_output, qh, name));
                    state.outputs.push(OutputInfo {
                        name,
                        wl_output,
                        xdg_output,
                        logical_w: None,
                        logical_h: None,
                        mode_w: 0,
                        mode_h: 0,
                        scale: 1,
                    });
                }
                _ => {}
            },
            wl_registry::Event::GlobalRemove { name } => {
                state.outputs.retain(|output| output.name != name);
            }
            _ => {}
        }
    }
}

impl Dispatch<WlBuffer, usize> for App {
    fn event(
        state: &mut Self,
        _: &WlBuffer,
        event: wayland_client::protocol::wl_buffer::Event,
        slot_index: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wayland_client::protocol::wl_buffer::Event::Release = event {
            if let Some(overlay) = &mut state.overlay
                && let Some(slot) = overlay.buffers.slots.get_mut(*slot_index)
            {
                slot.busy = false;
            }
            state.draw_pending_frame();
        }
    }
}

impl Dispatch<WlCallback, ()> for App {
    fn event(
        state: &mut Self,
        _: &WlCallback,
        event: wl_callback::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event
            && let Some(overlay) = &mut state.overlay
        {
            overlay.move_in_flight = false;
        }
    }
}

impl Dispatch<ZwlrLayerSurfaceV1, ()> for App {
    fn event(
        state: &mut Self,
        layer_surface: &ZwlrLayerSurfaceV1,
        event: zwlr_layer_surface_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_layer_surface_v1::Event::Configure { serial, .. } => {
                layer_surface.ack_configure(serial);
                let mut need_commit = false;
                if let Some(overlay) = &mut state.overlay {
                    let was_configured = overlay.configured;
                    overlay.configured = true;
                    if was_configured {
                        need_commit = true;
                    } else {
                        state.draw_pending_frame();
                    }
                }
                if need_commit && let Some(overlay) = &state.overlay {
                    overlay.surface.commit();
                }
            }
            zwlr_layer_surface_v1::Event::Closed => state.hide_overlay(),
            _ => {}
        }
    }
}

impl Dispatch<WlSeat, ()> for App {
    fn event(
        state: &mut Self,
        seat: &WlSeat,
        event: wl_seat::Event,
        (): &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(caps),
        } = event
        else {
            return;
        };
        if caps.contains(wl_seat::Capability::Pointer) && state.pointer.is_none() {
            let pointer = seat.get_pointer(qh, ());
            if let Some(mgr) = &state.cursor_shape_mgr {
                state.cursor_shape_dev = Some(mgr.get_pointer(&pointer, qh, ()));
            }
            if let Some(mgr) = &state.relative_pointer_mgr {
                state.relative_pointer = Some(mgr.get_relative_pointer(&pointer, qh, ()));
            }
            state.pointer = Some(pointer);
        } else if !caps.contains(wl_seat::Capability::Pointer) {
            if let Some(dev) = state.cursor_shape_dev.take() {
                dev.destroy();
            }
            if let Some(rel) = state.relative_pointer.take() {
                rel.destroy();
            }
            if let Some(pointer) = state.pointer.take() {
                pointer.release();
            }
        }
    }
}

impl Dispatch<WlPointer, ()> for App {
    fn event(
        state: &mut Self,
        _: &WlPointer,
        event: wl_pointer::Event,
        (): &(),
        conn: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        match event {
            wl_pointer::Event::Enter {
                serial,
                surface,
                surface_x,
                surface_y,
            } => {
                let on_overlay = state.overlay.as_ref().is_some_and(|o| o.surface == surface);
                state.pointer_on_overlay = on_overlay;
                if on_overlay {
                    state.enter_serial = serial;
                    state.pointer_x = surface_x;
                    state.pointer_y = surface_y;
                    let dragging = state.overlay.as_ref().is_some_and(|o| o.dragging);
                    state.set_cursor(if dragging {
                        Shape::Grabbing
                    } else {
                        Shape::Grab
                    });
                }
            }
            wl_pointer::Event::Leave { .. } => state.pointer_on_overlay = false,
            wl_pointer::Event::Motion {
                surface_x,
                surface_y,
                ..
            } => {
                state.pointer_x = surface_x;
                state.pointer_y = surface_y;
                if state.relative_pointer.is_none() {
                    state.try_drag_step(conn, qh);
                }
            }
            wl_pointer::Event::Button {
                button,
                state: WEnum::Value(btn_state),
                ..
            } if button == BTN_LEFT => match btn_state {
                wl_pointer::ButtonState::Pressed => {
                    if state.pointer_on_overlay
                        && let Some(overlay) = &mut state.overlay
                    {
                        overlay.dragging = true;
                        overlay.drag_start_x = overlay.pos_x;
                        overlay.drag_start_y = overlay.pos_y;
                        overlay.drag_accum_x = 0.0;
                        overlay.drag_accum_y = 0.0;
                        overlay.grab_x = state.pointer_x;
                        overlay.grab_y = state.pointer_y;
                        overlay.move_in_flight = false;
                        state.set_cursor(Shape::Grabbing);
                    }
                }
                wl_pointer::ButtonState::Released => {
                    let was_dragging = state.overlay.as_ref().is_some_and(|o| o.dragging);
                    if let Some(overlay) = &mut state.overlay {
                        overlay.dragging = false;
                        overlay.move_in_flight = false;
                    }
                    if was_dragging {
                        state.save_current_position();
                        if state.pointer_on_overlay {
                            state.set_cursor(Shape::Grab);
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

impl Dispatch<ZwpRelativePointerV1, ()> for App {
    fn event(
        state: &mut Self,
        _: &ZwpRelativePointerV1,
        event: zwp_relative_pointer_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwp_relative_pointer_v1::Event::RelativeMotion { dx, dy, .. } = event {
            state.apply_relative_drag(dx, dy);
        }
    }
}

impl Dispatch<ZxdgOutputV1, u32> for App {
    fn event(
        state: &mut Self,
        _: &ZxdgOutputV1,
        event: zxdg_output_v1::Event,
        output_name: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zxdg_output_v1::Event::LogicalSize { width, height } = event
            && let Some(output) = state.outputs.iter_mut().find(|o| o.name == *output_name)
        {
            output.logical_w = Some(width);
            output.logical_h = Some(height);
        }
    }
}

impl Dispatch<WlOutput, u32> for App {
    fn event(
        state: &mut Self,
        _: &WlOutput,
        event: wl_output::Event,
        output_name: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let Some(output) = state.outputs.iter_mut().find(|o| o.name == *output_name) else {
            return;
        };
        match event {
            wl_output::Event::Mode {
                flags: WEnum::Value(flags),
                width,
                height,
                ..
            } if flags.contains(wl_output::Mode::Current) => {
                output.mode_w = width;
                output.mode_h = height;
            }
            wl_output::Event::Scale { factor } => output.scale = factor.max(1),
            _ => {}
        }
    }
}

fn drain_pipe(fd: BorrowedFd<'_>) {
    let mut buf = [0u8; 64];
    while read(fd, &mut buf).unwrap_or(0) > 0 {}
}

fn run(cli: Cli) -> Result<(), String> {
    let user = match cli.user {
        Some(user) => user,
        None => current_user()?,
    };
    let conn = Connection::connect_to_env()
        .map_err(|error| format!("cannot connect to Wayland: {error}"))?;
    let mut queue = conn.new_event_queue::<App>();
    let qh = queue.handle();
    let _registry = conn.display().get_registry(&qh, ());

    let mut app = App::new(cli.width.max(160), cli.height.max(90));
    queue
        .roundtrip(&mut app)
        .map_err(|error| format!("Wayland roundtrip failed: {error}"))?;
    // Second roundtrip populates wl_output/xdg_output sizes and wl_seat pointer.
    queue
        .roundtrip(&mut app)
        .map_err(|error| format!("Wayland roundtrip failed: {error}"))?;

    if app.layer_shell.is_none() {
        return Err("Wayland compositor does not advertise zwlr_layer_shell_v1".to_owned());
    }

    let (wake_rx, wake_tx) = pipe().map_err(|error| format!("pipe failed: {error}"))?;
    set_nonblocking(wake_rx.as_fd()).map_err(|error| format!("fcntl failed: {error}"))?;
    set_nonblocking(wake_tx.as_fd()).map_err(|error| format!("fcntl failed: {error}"))?;

    let mailbox = Arc::new(Mailbox {
        latest: Mutex::new(None),
        wake_tx,
    });
    spawn_daemon_reader(cli.socket, user, Arc::clone(&mailbox));

    loop {
        queue
            .dispatch_pending(&mut app)
            .map_err(|error| format!("Wayland dispatch failed: {error}"))?;
        if let Some(event) = mailbox.take() {
            app.handle_preview_event(event, &qh);
        }
        conn.flush()
            .map_err(|error| format!("Wayland flush failed: {error}"))?;

        let Some(read_guard) = queue.prepare_read() else {
            continue;
        };
        let mut fds = [
            PollFd::new(conn.as_fd(), PollFlags::POLLIN),
            PollFd::new(wake_rx.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => return Err(format!("poll failed: {error}")),
        }

        if let Some(revents) = fds[0].revents() {
            if revents.intersects(PollFlags::POLLERR | PollFlags::POLLHUP) {
                return Err("Wayland compositor disconnected".to_owned());
            }
            if revents.contains(PollFlags::POLLIN) {
                let _ = read_guard.read();
            }
        }
        if let Some(revents) = fds[1].revents()
            && revents.contains(PollFlags::POLLIN)
        {
            drain_pipe(wake_rx.as_fd());
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pam-biometrics-preview: {error}");
            ExitCode::FAILURE
        }
    }
}
