use serde::Serialize;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EVENTS: usize = 120;
const CONSOLE_EVENTS: usize = 512;
const MAX_MESSAGE_BYTES: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct EngineEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub level: &'static str,
    pub tag: &'static str,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct EventRing {
    inner: Mutex<EventHistories>,
}

#[derive(Debug, Default)]
struct EventHistories {
    live: EventHistory,
    // Separate capacity and sequence numbers: even gaps or eviction totals must not
    // reveal how many unclassified events were recorded.
    client: EventHistory,
}

#[derive(Debug, Default)]
struct EventHistory {
    next_seq: u64,
    dropped: u64,
    events: VecDeque<EngineEvent>,
}

impl EventHistory {
    fn push(&mut self, mut event: EngineEvent, capacity: usize) {
        self.next_seq += 1;
        event.seq = self.next_seq;
        if self.events.len() == capacity {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.events.push_back(event);
    }

    fn tail(&self, count: usize) -> Vec<EngineEvent> {
        self.events
            .iter()
            .skip(self.events.len().saturating_sub(count))
            .cloned()
            .collect()
    }

    fn clear(&mut self) {
        self.events.clear();
        self.dropped = 0;
    }
}

impl EventRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record unclassified telemetry. It is never displayed or exported by Console.
    pub fn push(&self, level: &'static str, tag: &'static str, message: impl Into<String>) {
        let event = Self::event(level, tag, message.into());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.live.push(event, MAX_EVENTS);
    }

    /// Admit a reviewed client lifecycle or failure event to Console. Only pass
    /// fixed text or typed, non-sensitive metadata. Do not pass free-form errors,
    /// destinations, identifiers, or anything triggered by individual traffic.
    pub fn push_client(&self, level: &'static str, tag: &'static str, message: impl Into<String>) {
        let event = Self::event(level, tag, message.into());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.live.push(event.clone(), MAX_EVENTS);
        guard.client.push(event, CONSOLE_EVENTS);
    }

    fn event(level: &'static str, tag: &'static str, message: String) -> EngineEvent {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut safe_message = String::new();
        for c in message.chars() {
            let c = if c.is_control() { ' ' } else { c };
            if safe_message.len() + c.len_utf8() > MAX_MESSAGE_BYTES {
                break;
            }
            safe_message.push(c);
        }
        EngineEvent {
            seq: 0,
            ts_ms,
            level,
            tag,
            message: safe_message,
        }
    }

    pub fn snapshot(&self) -> Vec<EngineEvent> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.live.tail(MAX_EVENTS)
    }

    /// Same bounded event shape as the live snapshot, but safe for the Console UI.
    pub fn client_snapshot(&self) -> Vec<EngineEvent> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.client.tail(MAX_EVENTS)
    }

    /// Bounded export, separate from the small live telemetry response.
    pub fn console_text(&self) -> String {
        let (events, dropped) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (guard.client.tail(CONSOLE_EVENTS), guard.client.dropped)
        };
        Self::format_console(events, dropped)
    }

    pub fn console_tail_text(&self) -> String {
        let events = self.client_snapshot();
        Self::format_console(events, 0)
    }

    fn format_console(events: Vec<EngineEvent>, dropped: u64) -> String {
        if events.is_empty() {
            return String::new();
        }
        // The iOS archive accepts only this version of the privacy-reviewed format.
        let mut text = String::from("vdpi engine console v2 (UTC epoch milliseconds)\n");
        if dropped > 0 {
            let _ = writeln!(text, "{dropped} older events omitted");
        }
        for event in events {
            let _ = writeln!(
                text,
                "#{} {} [{}] [{}] {}",
                event.seq, event.ts_ms, event.level, event.tag, event.message
            );
        }
        text
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.live.clear();
        guard.client.clear();
    }
}

/// Report a failure category and OS code without copying arbitrary error text.
pub fn console_io_error(error: &anyhow::Error) -> String {
    match error.downcast_ref::<std::io::Error>() {
        Some(io) => format!(
            "tunnel exited (io kind={:?}, os code={:?})",
            io.kind(),
            io.raw_os_error()
        ),
        None => "tunnel exited (internal error)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_io_failure_never_copies_error_details() {
        let error = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "credentials at private.example",
        ))
        .context("could not open private path");
        let message = console_io_error(&error);
        assert!(message.contains("PermissionDenied"));
        assert!(!message.contains("private"));
        assert!(!message.contains("credentials"));
    }

    #[test]
    fn console_keeps_startup_events_outside_the_live_window() {
        let ring = EventRing::new();
        for i in 0..(MAX_EVENTS + 25) {
            ring.push_client("info", "tunnel", format!("event {i}"));
        }
        assert_eq!(ring.snapshot().len(), MAX_EVENTS);
        let text = ring.console_text();
        assert!(text.lines().any(|line| line.ends_with(" event 0")));
        assert!(text.lines().any(|line| line.ends_with(" event 144")));
        assert!(!ring
            .console_tail_text()
            .lines()
            .any(|line| line.ends_with(" event 0")));
    }

    #[test]
    fn console_reports_eviction_and_cannot_inject_lines() {
        let ring = EventRing::new();
        for _ in 0..(CONSOLE_EVENTS + 3) {
            ring.push_client("error", "tunnel", "restart\nforged\u{001b}[2J");
        }
        let text = ring.console_text();
        assert!(text.contains("3 older events omitted"));
        assert!(!text.contains("\nforged"));
        assert!(!text.contains('\u{001b}'));
        assert!(text.len() < 128 * 1024);
    }

    #[test]
    fn console_excludes_non_client_events_from_display_and_export() {
        let ring = EventRing::new();
        ring.push(
            "info",
            "tunnel",
            "connected to private.example at 192.0.2.1",
        );
        assert!(ring.snapshot()[0].message.contains("private.example"));
        assert!(ring.client_snapshot().is_empty());
        assert!(ring.console_text().is_empty());
        assert!(ring.console_tail_text().is_empty());
    }

    #[test]
    fn unclassified_events_do_not_displace_client_history() {
        let ring = EventRing::new();
        ring.push_client("info", "tunnel", "disconnect completed");
        for _ in 0..CONSOLE_EVENTS {
            ring.push("error", "tunnel", "private host 192.0.2.1");
        }
        assert!(ring
            .snapshot()
            .iter()
            .all(|event| event.tag == "tunnel" && event.level == "error"));
        ring.push_client("info", "tunnel", "engine started");
        let client = ring.client_snapshot();
        assert_eq!(
            client.iter().map(|event| event.seq).collect::<Vec<_>>(),
            [1, 2]
        );
        for text in [ring.console_text(), ring.console_tail_text()] {
            assert!(text.contains("disconnect completed"));
            assert!(!text.contains("192.0.2.1"));
            assert!(!text.contains("older events omitted"));
        }
    }

    #[test]
    fn ring_caps_entries_at_max_events() {
        let ring = EventRing::new();
        for i in 0..(MAX_EVENTS + 25) {
            ring.push("info", "tun", format!("event {i}"));
        }
        let snap = ring.snapshot();
        assert_eq!(snap.len(), MAX_EVENTS);
        assert_eq!(snap.first().unwrap().message, "event 25");
        assert_eq!(
            snap.last().unwrap().message,
            format!("event {}", MAX_EVENTS + 24)
        );
    }
}
