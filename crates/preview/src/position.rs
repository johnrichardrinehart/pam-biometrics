//! Persistent logical screen position shared with hyprlock.

use std::fs;
use std::path::{Path, PathBuf};

/// Returns the default path for storing the preview window position.
#[must_use]
pub fn default_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(dir).join("pam-biometrics/preview-position"));
    }
    let home = std::env::var_os("HOME").filter(|value| !value.is_empty())?;
    Some(PathBuf::from(home).join(".local/state/pam-biometrics/preview-position"))
}

/// Parses `"<x> <y>"` logical coordinates from `path`.
#[must_use]
pub fn load(path: &Path) -> Option<(i32, i32)> {
    let text = fs::read_to_string(path).ok()?;
    let mut parts = text.split_whitespace();
    let x = parts.next()?.parse::<i32>().ok()?;
    let y = parts.next()?.parse::<i32>().ok()?;
    Some((x, y))
}

/// Saves logical coordinates `(x, y)` to `path` atomically.
pub fn save(path: &Path, x: i32, y: i32) {
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let content = format!("{x} {y}\n");
    if fs::write(&tmp, content).is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Clamps top-left window position `(x, y)` inside an output of `(out_w, out_h)`.
#[must_use]
pub fn clamp(x: i32, y: i32, win_w: i32, win_h: i32, out_w: i32, out_h: i32) -> (i32, i32) {
    let max_x = (out_w - win_w).max(0);
    let max_y = (out_h - win_h).max(0);
    (x.clamp(0, max_x), y.clamp(0, max_y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_round_trip() {
        let dir =
            std::env::temp_dir().join(format!("pam-biometrics-preview-pos-{}", std::process::id()));
        let path = dir.join("preview-position");
        save(&path, 320, 48);
        assert_eq!(load(&path), Some((320, 48)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clamp_keeps_window_on_screen() {
        assert_eq!(clamp(-50, 2000, 640, 360, 2256, 1504), (0, 1144));
        assert_eq!(clamp(100, 50, 640, 360, 2256, 1504), (100, 50));
    }
}
