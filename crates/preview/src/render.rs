//! Renders a mirrored RGB24 camera frame with face boxes, status border, drag
//! handle, enrollment sample bar, countdown bar, and rounded corners into a
//! premultiplied `ARGB8888` Wayland buffer.

use pam_biometrics_protocol::{FaceBox, PreviewStatus};

const CORNER_RADIUS: f32 = 14.0;
const BORDER_WIDTH: f32 = 4.0;
const BOX_THICKNESS: usize = 3;

const fn status_color(status: PreviewStatus) -> (u8, u8, u8) {
    match status {
        PreviewStatus::Scanning => (0x33, 0xCC, 0xFF),
        PreviewStatus::Good => (0x22, 0xDD, 0x77),
        PreviewStatus::Warn => (0xFF, 0xB0, 0x20),
        PreviewStatus::Bad => (0xFF, 0x44, 0x55),
    }
}

fn rounded_rect_sdf(px: f32, py: f32, half_w: f32, half_h: f32, radius: f32) -> f32 {
    let qx = px.abs() - (half_w - radius);
    let qy = py.abs() - (half_h - radius);
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - radius
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "alpha is clamped to 0..=1 so channel values stay in 0..=255"
)]
fn blend(base: u8, over: u8, alpha: f32) -> u8 {
    let a = alpha.clamp(0.0, 1.0);
    (f32::from(base) * (1.0 - a) + f32::from(over) * a).round() as u8
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "alpha is clamped to 0..=1"
)]
fn write_premul_argb(dst: &mut [u8], r: u8, g: u8, b: u8, alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    dst[0] = (f32::from(b) * a).round() as u8;
    dst[1] = (f32::from(g) * a).round() as u8;
    dst[2] = (f32::from(r) * a).round() as u8;
    dst[3] = (a * 255.0).round() as u8;
}

fn scale_coord(value: i32, src: usize, dst: usize) -> usize {
    let src_i = i64::try_from(src).unwrap_or(i64::MAX).max(1);
    let dst_i = i64::try_from(dst).unwrap_or(i64::MAX).max(1);
    let clamped = i64::from(value).clamp(0, src_i);
    usize::try_from((clamped * dst_i / src_i).clamp(0, dst_i - 1)).unwrap_or(0)
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        _ => [0; 7],
    }
}

fn text_width(text: &str, scale: usize) -> usize {
    if text.is_empty() {
        return 0;
    }
    text.chars().count() * (6 * scale) - scale
}

/// Parameters for one rendered preview frame.
#[derive(Debug)]
pub struct RenderInput<'a> {
    pub src_w: usize,
    pub src_h: usize,
    pub rgb: &'a [u8],
    pub faces: &'a [FaceBox],
    pub status: PreviewStatus,
    pub progress_num: u16,
    pub progress_den: u16,
    pub progress_min: u16,
    pub remaining_ms: u16,
    pub total_ms: u16,
}

#[derive(Clone, Copy)]
struct Rect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

struct Canvas<'a> {
    dst: &'a mut [u8],
    w: usize,
    h: usize,
}

impl Canvas<'_> {
    fn copy_mirrored_rgb(&mut self, rgb: &[u8], src_w: usize, src_h: usize) {
        for y in 0..self.h {
            let src_row = (y * src_h / self.h) * src_w * 3;
            let dst_row = y * self.w * 4;
            for x in 0..self.w {
                let sx = src_w - 1 - (x * src_w / self.w);
                let s = src_row + sx * 3;
                let d = dst_row + x * 4;
                self.dst[d] = rgb[s + 2];
                self.dst[d + 1] = rgb[s + 1];
                self.dst[d + 2] = rgb[s];
                self.dst[d + 3] = 255;
            }
        }
    }

    fn fill_rect(&mut self, rect: Rect, color: (u8, u8, u8), alpha: f32) {
        let (r, g, b) = color;
        let x1 = rect.x.saturating_add(rect.w).min(self.w);
        let y1 = rect.y.saturating_add(rect.h).min(self.h);
        for y in rect.y..y1 {
            let row = y * self.w * 4;
            for x in rect.x..x1 {
                let d = row + x * 4;
                self.dst[d] = blend(self.dst[d], b, alpha);
                self.dst[d + 1] = blend(self.dst[d + 1], g, alpha);
                self.dst[d + 2] = blend(self.dst[d + 2], r, alpha);
            }
        }
    }

    fn draw_outline(&mut self, rect: Rect, thickness: usize, color: (u8, u8, u8)) {
        let t = thickness.min(rect.w).min(rect.h);
        self.fill_rect(Rect { h: t, ..rect }, color, 1.0);
        self.fill_rect(
            Rect {
                y: rect.y + rect.h - t,
                h: t,
                ..rect
            },
            color,
            1.0,
        );
        self.fill_rect(Rect { w: t, ..rect }, color, 1.0);
        self.fill_rect(
            Rect {
                x: rect.x + rect.w - t,
                w: t,
                ..rect
            },
            color,
            1.0,
        );
    }

    fn draw_text(&mut self, x0: usize, y0: usize, text: &str, scale: usize, color: (u8, u8, u8)) {
        let mut cursor_x = x0;
        for ch in text.chars() {
            for (ry, bits) in glyph_5x7(ch).iter().enumerate() {
                for rx in 0..5 {
                    if (bits & (1 << (4 - rx))) != 0 {
                        self.fill_rect(
                            Rect {
                                x: cursor_x + rx * scale,
                                y: y0 + ry * scale,
                                w: scale,
                                h: scale,
                            },
                            color,
                            0.95,
                        );
                    }
                }
            }
            cursor_x += 6 * scale;
        }
    }

    fn draw_face_boxes(
        &mut self,
        src_w: usize,
        src_h: usize,
        faces: &[FaceBox],
        color: (u8, u8, u8),
    ) {
        let src_w_i32 = i32::try_from(src_w).unwrap_or(i32::MAX);
        for face in faces {
            let x0 = scale_coord(src_w_i32.saturating_sub(face.right), src_w, self.w);
            let x1 = scale_coord(src_w_i32.saturating_sub(face.left), src_w, self.w);
            let y0 = scale_coord(face.top, src_h, self.h);
            let y1 = scale_coord(face.bottom, src_h, self.h);
            if x1 > x0 && y1 > y0 {
                self.draw_outline(
                    Rect {
                        x: x0,
                        y: y0,
                        w: x1 - x0 + 1,
                        h: y1 - y0 + 1,
                    },
                    BOX_THICKNESS,
                    color,
                );
            }
        }
    }

    fn draw_drag_handle(&mut self) {
        let pill_w = 40.min(self.w / 4);
        if self.w > pill_w + 16 && self.h > 30 {
            self.fill_rect(
                Rect {
                    x: (self.w - pill_w) / 2,
                    y: 10,
                    w: pill_w,
                    h: 4,
                },
                (255, 255, 255),
                0.7,
            );
        }
    }

    fn draw_sample_bar(&mut self, rect: Rect, input: &RenderInput<'_>) {
        let den = usize::from(input.progress_den);
        let num = usize::from(input.progress_num);
        let min_req = usize::from(input.progress_min);
        let fill_color = status_color(if num >= min_req {
            PreviewStatus::Good
        } else {
            PreviewStatus::Warn
        });
        let seg_gap = if den <= 20 { 2 } else { 0 };
        for i in 0..den {
            let sx0 = rect.x + (rect.w * i) / den;
            let sx1 = rect.x + (rect.w * (i + 1)) / den;
            let sw = sx1.saturating_sub(sx0).saturating_sub(seg_gap).max(1);
            let (color, alpha) = if i < num {
                (fill_color, 0.95)
            } else {
                ((255, 255, 255), 0.18)
            };
            self.fill_rect(
                Rect {
                    x: sx0,
                    y: rect.y,
                    w: sw,
                    h: rect.h,
                },
                color,
                alpha,
            );
        }
        if min_req > 0 && min_req < den {
            let div_x = (rect.x + (rect.w * min_req) / den).saturating_sub(1);
            self.fill_rect(
                Rect {
                    x: div_x,
                    y: rect.y.saturating_sub(3),
                    w: 2,
                    h: rect.h + 6,
                },
                (255, 255, 255),
                0.95,
            );
        }
    }

    fn draw_timer_bar(&mut self, rect: Rect, remaining_ms: u16, total_ms: u16) {
        let filled = (rect.w * usize::from(remaining_ms.min(total_ms))) / usize::from(total_ms);
        self.fill_rect(rect, (255, 255, 255), 0.18);
        if filled > 0 {
            self.fill_rect(Rect { w: filled, ..rect }, (0x66, 0xD9, 0xFF), 0.92);
        }
    }

    fn draw_bottom_hud(&mut self, input: &RenderInput<'_>) {
        let show_samples = input.progress_den > 0;
        let show_timer = input.total_ms > 0;
        if (!show_samples && !show_timer) || self.w < 96 || self.h < 56 {
            return;
        }
        let pad_x = 14;
        let bar_w = self.w - pad_x * 2;
        let timer_h = if show_timer { 4 } else { 0 };
        let sample_h = if show_samples { 8 } else { 0 };
        let gap_bars = if show_samples && show_timer { 6 } else { 0 };
        let text_scale = if self.w >= 400 { 2 } else { 1 };
        let text_h = 7 * text_scale;
        let hud_h = 8 + text_h + 6 + sample_h + gap_bars + timer_h + 10;
        let hud_y0 = self.h.saturating_sub(hud_h);

        self.fill_rect(
            Rect {
                x: 4,
                y: hud_y0,
                w: self.w.saturating_sub(8),
                h: self.h.saturating_sub(hud_y0 + 4),
            },
            (0, 0, 0),
            0.52,
        );

        let text_y = hud_y0 + 6;
        if show_samples {
            let label = format!("{}/{}", input.progress_num, input.progress_den);
            let color = if input.progress_num >= input.progress_min {
                (0x44, 0xEE, 0x88)
            } else {
                (0xFF, 0xC8, 0x44)
            };
            self.draw_text(pad_x, text_y, &label, text_scale, color);
        }
        if show_timer {
            let tenths = (u32::from(input.remaining_ms) + 50) / 100;
            let label = format!("{}.{}s", tenths / 10, tenths % 10);
            let tx = self
                .w
                .saturating_sub(pad_x + text_width(&label, text_scale));
            self.draw_text(tx, text_y, &label, text_scale, (0xEE, 0xF6, 0xFF));
        }

        let mut cur_y = text_y + text_h + 6;
        if show_samples {
            self.draw_sample_bar(
                Rect {
                    x: pad_x,
                    y: cur_y,
                    w: bar_w,
                    h: sample_h,
                },
                input,
            );
            cur_y += sample_h + gap_bars;
        }
        if show_timer {
            self.draw_timer_bar(
                Rect {
                    x: pad_x,
                    y: cur_y,
                    w: bar_w,
                    h: timer_h,
                },
                input.remaining_ms,
                input.total_ms,
            );
        }
    }

    fn apply_rounded_border(&mut self, (br, bg, bb): (u8, u8, u8)) {
        #[expect(
            clippy::cast_precision_loss,
            reason = "window dimensions are small screen pixel counts"
        )]
        let (half_w, half_h) = (self.w as f32 * 0.5, self.h as f32 * 0.5);
        let radius = CORNER_RADIUS.min(half_w).min(half_h);
        for y in 0..self.h {
            #[expect(clippy::cast_precision_loss, reason = "pixel coordinate fits in f32")]
            let py = (y as f32 + 0.5) - half_h;
            let row = y * self.w * 4;
            for x in 0..self.w {
                #[expect(clippy::cast_precision_loss, reason = "pixel coordinate fits in f32")]
                let px = (x as f32 + 0.5) - half_w;
                let dist = rounded_rect_sdf(px, py, half_w, half_h, radius);
                if dist <= -BORDER_WIDTH - 1.0 {
                    continue;
                }
                let d = row + x * 4;
                if dist >= 0.5 {
                    self.dst[d..d + 4].fill(0);
                    continue;
                }
                let outer_alpha = (0.5 - dist).clamp(0.0, 1.0);
                let border_t = (dist + BORDER_WIDTH + 0.5).clamp(0.0, 1.0);
                let r = blend(self.dst[d + 2], br, border_t);
                let g = blend(self.dst[d + 1], bg, border_t);
                let b = blend(self.dst[d], bb, border_t);
                write_premul_argb(&mut self.dst[d..d + 4], r, g, b, outer_alpha);
            }
        }
    }
}

/// Renders `input` into a `dst_w × dst_h` `ARGB8888` buffer (4 bytes per pixel).
pub fn render_argb8888(dst: &mut [u8], dst_w: usize, dst_h: usize, input: &RenderInput<'_>) {
    if dst_w == 0
        || dst_h == 0
        || input.src_w == 0
        || input.src_h == 0
        || dst.len() < dst_w * dst_h * 4
        || input.rgb.len() < input.src_w * input.src_h * 3
    {
        return;
    }
    let accent = status_color(input.status);
    let mut canvas = Canvas {
        dst,
        w: dst_w,
        h: dst_h,
    };
    canvas.copy_mirrored_rgb(input.rgb, input.src_w, input.src_h);
    canvas.draw_face_boxes(input.src_w, input.src_h, input.faces, accent);
    canvas.draw_drag_handle();
    canvas.draw_bottom_hud(input);
    canvas.apply_rounded_border(accent);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_mirrored_frame_and_transparent_corners() {
        let (w, h) = (640, 360);
        let mut rgb = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 3;
                rgb[idx + usize::from(x >= w / 2) * 2] = 200;
            }
        }
        let mut out = vec![0u8; w * h * 4];
        render_argb8888(
            &mut out,
            w,
            h,
            &RenderInput {
                src_w: w,
                src_h: h,
                rgb: &rgb,
                faces: &[FaceBox {
                    top: 60,
                    right: 400,
                    bottom: 200,
                    left: 240,
                }],
                status: PreviewStatus::Good,
                progress_num: 4,
                progress_den: 10,
                progress_min: 3,
                remaining_ms: 3500,
                total_ms: 6000,
            },
        );
        assert_eq!(out[3], 0);
        let mid_left = ((h / 2) * w + 100) * 4;
        assert_eq!(
            (out[mid_left], out[mid_left + 2], out[mid_left + 3]),
            (200, 0, 255)
        );
        // Mirrored face box left edge sits at x = 640 - 400 = 240, top at y = 60.
        let box_edge = (60 * w + 240) * 4;
        assert_eq!(
            (out[box_edge + 2], out[box_edge + 1], out[box_edge]),
            (0x22, 0xDD, 0x77)
        );
    }
}
