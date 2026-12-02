//! Diagnostic logging for timeout and deadlock conditions.
//!
//! `pam_biometrics.so` redirects the helper's standard error to `/dev/null`
//! so PAM applications do not get stray terminal output. Logging timeouts and
//! suspected deadlocks to syslog ensures they still reach the system journal.

#[cfg(not(test))]
use std::ffi::CString;

/// Logs an error to stderr and, outside unit tests, to syslog (`LOG_AUTHPRIV | LOG_ERR`).
pub fn log_error(message: &str) {
    eprintln!("pam-biometrics: {message}");
    #[cfg(not(test))]
    {
        let sanitized = message.replace('\0', " ");
        if let Ok(text) = CString::new(sanitized) {
            let pid = std::process::id();
            // SAFETY: The format string expects one unsigned int and one NUL-terminated C string.
            unsafe {
                libc::syslog(
                    libc::LOG_AUTHPRIV | libc::LOG_ERR,
                    c"pam-biometrics[%u]: %s".as_ptr(),
                    pid,
                    text.as_ptr(),
                );
            }
        }
    }
}
