//! Terminal presentation primitives: TTY/NO_COLOR detection, semantic anstyle
//! coloring, jiff local/relative timestamp formatting (with UTC fallback), and
//! CLI-only BrokenPipe-safe output (never mutating global SIGPIPE).
use anstyle::{AnsiColor, Color, Effects, Style};
use jiff::{Timestamp, tz::TimeZone};
use std::io::{self, IsTerminal, Write};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ui {
    pub color: bool,
    pub now_unix: i64,
    pub tz_utc: bool,
}

impl Ui {
    pub(crate) fn detect() -> Self {
        let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        Self {
            color,
            now_unix,
            tz_utc: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn fixed(now_unix: i64) -> Self {
        Self {
            color: false,
            now_unix,
            tz_utc: true,
        }
    }

    pub(crate) fn with_now(self, now_unix: i64) -> Self {
        Self { now_unix, ..self }
    }

    fn paint(&self, style: Style, text: &str) -> String {
        if self.color {
            format!("{style}{text}{style:#}")
        } else {
            text.to_owned()
        }
    }

    pub(crate) fn bold(&self, text: &str) -> String {
        self.paint(Style::new().effects(Effects::BOLD), text)
    }

    pub(crate) fn dim(&self, text: &str) -> String {
        self.paint(Style::new().effects(Effects::DIMMED), text)
    }

    pub(crate) fn ok(&self, text: &str) -> String {
        self.paint(
            Style::new()
                .fg_color(Some(Color::Ansi(AnsiColor::Green)))
                .effects(Effects::BOLD),
            text,
        )
    }

    pub(crate) fn warn(&self, text: &str) -> String {
        self.paint(
            Style::new()
                .fg_color(Some(Color::Ansi(AnsiColor::Yellow)))
                .effects(Effects::BOLD),
            text,
        )
    }

    pub(crate) fn err(&self, text: &str) -> String {
        self.paint(
            Style::new()
                .fg_color(Some(Color::Ansi(AnsiColor::Red)))
                .effects(Effects::BOLD),
            text,
        )
    }

    pub(crate) fn accent(&self, text: &str) -> String {
        self.paint(
            Style::new()
                .fg_color(Some(Color::Ansi(AnsiColor::Cyan)))
                .effects(Effects::BOLD),
            text,
        )
    }

    pub(crate) fn status_badge(&self, status: &str) -> String {
        match status {
            "ok" | "clear" | "healthy" | "complete" | "completed" | "answered" | "final"
            | "verified" | "running" | "active" => self.ok(status),
            "working" | "preparing" | "generating" | "dispatching" | "queued"
            | "included_pending" | "included" | "confirmed" | "observing" => self.accent(status),
            "waiting"
            | "awaiting_admission"
            | "waiting_automatically"
            | "automatic_recovery"
            | "paused"
            | "read_only"
            | "idle"
            | "attention"
            | "warn" => self.warn(status),
            "degraded" | "blocked" | "stopped" | "operator_required" | "failed" | "rejected"
            | "unknown" | "undetermined" | "error" | "model_unknown" => self.err(status),
            _ => self.dim(status),
        }
    }

    pub(crate) fn format_duration(secs: u64) -> String {
        if secs < 60 {
            format!("{secs}s")
        } else if secs < 3600 {
            let m = secs / 60;
            let s = secs % 60;
            if s == 0 {
                format!("{m}m")
            } else {
                format!("{m}m {s}s")
            }
        } else if secs < 86_400 {
            let h = secs / 3600;
            let m = (secs % 3600) / 60;
            if m == 0 {
                format!("{h}h")
            } else {
                format!("{h}h {m}m")
            }
        } else {
            let d = secs / 86_400;
            let h = (secs % 86_400) / 3600;
            if h == 0 {
                format!("{d}d")
            } else {
                format!("{d}d {h}h")
            }
        }
    }

    pub(crate) fn format_relative(&self, ts: i64) -> String {
        let delta = ts.saturating_sub(self.now_unix);
        if delta == 0 {
            "now".to_owned()
        } else if delta > 0 {
            format!("in {}", Self::format_duration(delta as u64))
        } else {
            format!("{} ago", Self::format_duration(delta.unsigned_abs()))
        }
    }

    pub(crate) fn format_clock(&self, ts: i64) -> String {
        let Ok(stamp) = Timestamp::from_second(ts) else {
            return format!("{ts}");
        };
        let tz = if self.tz_utc {
            TimeZone::UTC
        } else {
            TimeZone::try_system().unwrap_or(TimeZone::UTC)
        };
        let zoned = stamp.to_zoned(tz);
        let offset_info = zoned.time_zone().to_offset_info(stamp);
        let abbr = offset_info.abbreviation();
        let time_str = zoned.strftime("%H:%M:%S");
        if abbr.is_empty() {
            format!("{time_str} {}", zoned.offset())
        } else {
            format!("{time_str} {abbr}")
        }
    }

    pub(crate) fn format_datetime(&self, ts: i64) -> String {
        let Ok(stamp) = Timestamp::from_second(ts) else {
            return format!("{ts}");
        };
        let tz = if self.tz_utc {
            TimeZone::UTC
        } else {
            TimeZone::try_system().unwrap_or(TimeZone::UTC)
        };
        let zoned = stamp.to_zoned(tz);
        let offset_info = zoned.time_zone().to_offset_info(stamp);
        let abbr = offset_info.abbreviation();
        let dt_str = zoned.strftime("%Y-%m-%d %H:%M:%S");
        if abbr.is_empty() {
            format!("{dt_str} {}", zoned.offset())
        } else {
            format!("{dt_str} {abbr}")
        }
    }

    pub(crate) fn format_ts(&self, ts: i64) -> String {
        format!("{} · {}", self.format_relative(ts), self.format_clock(ts))
    }
}

/// Write rendered CLI output to stdout while treating downstream `BrokenPipe`
/// (e.g. `agmi logs | head`) as a clean closed pipe without mutating global SIGPIPE.
/// Returns `Ok(false)` when stdout closed via `BrokenPipe`.
pub(crate) fn write_stdout_open(text: &str) -> io::Result<bool> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

/// Write rendered CLI output to stdout while treating downstream `BrokenPipe`
/// as a clean exit 0 without mutating global SIGPIPE.
pub(crate) fn write_stdout_safe(text: &str) -> io::Result<()> {
    write_stdout_open(text).map(|_| ())
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}
