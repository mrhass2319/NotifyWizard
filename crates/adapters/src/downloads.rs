//! Generic state diffing for download clients (qBittorrent, slskd, JDownloader).
//!
//! The snapshot maps a stable item id to its last phase and, for stalled
//! items, the time the stall was first observed. Only items present in the
//! current listing are kept, and the map is bounded.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{json, Value};
use shared_types::{EventKind, NormalizedEvent, PollState};

use crate::event::{dedup_key, human_size, put, remember, EventCtx, Fields};

const SNAPSHOT_KEY: &str = "downloads";
const SNAPSHOT_MAX: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Active,
    Done,
    Failed,
    /// Stopped by the user; never reported.
    Cancelled,
}

impl Phase {
    fn token(self) -> &'static str {
        match self {
            Phase::Active => "active",
            Phase::Done => "done",
            Phase::Failed => "failed",
            Phase::Cancelled => "cancelled",
        }
    }
}

pub(crate) struct DownloadItem {
    /// Stable, non-secret id fragment (hash, uuid or short hash).
    pub id: String,
    pub phase: Phase,
    /// Currently stalled (no progress, waiting for peers).
    pub stalled: bool,
    pub title: String,
    pub fields: Fields,
    pub reason: Option<String>,
}

impl DownloadItem {
    pub fn new(id: String, phase: Phase, title: String) -> Self {
        let mut fields = Fields::new();
        put(&mut fields, "title", Some(title.clone()));
        Self { id, phase, stalled: false, title, fields, reason: None }
    }

    pub fn size(mut self, bytes: Option<i64>) -> Self {
        put(&mut self.fields, "size_bytes", bytes.filter(|b| *b > 0));
        self
    }
}

fn summary(kind: EventKind, item: &DownloadItem) -> String {
    let size = item.fields.get("size_bytes").and_then(Value::as_i64).map(human_size);
    let base = match kind {
        EventKind::DownloadAdded => "Download added",
        EventKind::DownloadCompleted => "Download completed",
        EventKind::DownloadFailed => "Download failed",
        EventKind::QueueStalled => "Download stalled",
        _ => "Download updated",
    };
    match (kind, &item.reason, size) {
        (EventKind::DownloadFailed, Some(r), _) => format!("{base} ({r})"),
        (_, _, Some(s)) => format!("{base} ({s})"),
        _ => base.to_owned(),
    }
}

/// Diff the current listing against the snapshot and emit events.
pub(crate) fn diff_downloads(
    ctx: &EventCtx<'_>,
    state: &mut PollState,
    primed: bool,
    items: Vec<DownloadItem>,
    stall_after_secs: i64,
    now: DateTime<Utc>,
) -> Vec<NormalizedEvent> {
    let previous = state.snapshot.get(SNAPSHOT_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    let mut current = serde_json::Map::new();
    let mut out = Vec::new();
    for item in items {
        if current.len() >= SNAPSHOT_MAX {
            break;
        }
        let prev = previous.get(&item.id);
        let prev_phase = prev.and_then(|p| p.get("p")).and_then(Value::as_str);
        let stalled_since = if item.stalled && item.phase == Phase::Active {
            Some(prev.and_then(|p| p.get("st")).and_then(Value::as_i64).unwrap_or_else(|| now.timestamp()))
        } else {
            None
        };
        current.insert(item.id.clone(), json!({"p": item.phase.token(), "st": stalled_since}));
        if !primed {
            continue;
        }
        let mut kinds = Vec::new();
        if prev.is_none() {
            kinds.push(EventKind::DownloadAdded);
        }
        match item.phase {
            Phase::Done if prev_phase != Some("done") => kinds.push(EventKind::DownloadCompleted),
            Phase::Failed if prev_phase != Some("failed") => kinds.push(EventKind::DownloadFailed),
            _ => {}
        }
        let stall_key = stalled_since.filter(|st| now.timestamp() - st >= stall_after_secs);
        if stall_key.is_some() {
            kinds.push(EventKind::QueueStalled);
        }
        for kind in kinds {
            let key = match kind {
                EventKind::DownloadAdded => format!("download_added:{}", item.id),
                EventKind::DownloadCompleted => format!("download_completed:{}", item.id),
                EventKind::DownloadFailed => format!("download_failed:{}", item.id),
                _ => format!("queue_stalled:{}:{}", item.id, stall_key.unwrap_or_default()),
            };
            if !remember(state, &dedup_key(ctx.source_id, ctx.app, &key)) {
                continue;
            }
            let mut fields = item.fields.clone();
            put(&mut fields, "reason", item.reason.clone().filter(|_| kind == EventKind::DownloadFailed));
            if let Some(st) = stall_key.filter(|_| kind == EventKind::QueueStalled) {
                put(&mut fields, "stalled_since", Utc.timestamp_opt(st, 0).single().map(|d| d.to_rfc3339()));
            }
            out.push(ctx.event(kind, &key, now, item.title.clone(), summary(kind, &item), fields));
        }
    }
    state.snapshot.insert(SNAPSHOT_KEY.into(), Value::Object(current));
    out
}

/// Last segment of a remote path (`a\\b\\c` or `a/b/c`), never the full path.
pub(crate) fn leaf(path: &str) -> &str {
    path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(path).trim()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_types::{AppKind, Origin};

    fn item(id: &str, phase: Phase, stalled: bool) -> DownloadItem {
        let mut i = DownloadItem::new(id.into(), phase, format!("T{id}")).size(Some(2048));
        i.stalled = stalled;
        i
    }

    #[test]
    fn transitions() {
        let ctx = EventCtx { app: AppKind::Qbittorrent, source_id: "q", origin: Origin::Poll };
        let mut st = PollState::default();
        let t0 = Utc::now();
        assert!(diff_downloads(&ctx, &mut st, false, vec![item("a", Phase::Active, false)], 60, t0).is_empty());
        let ev = diff_downloads(
            &ctx,
            &mut st,
            true,
            vec![item("a", Phase::Done, false), item("b", Phase::Active, true), item("c", Phase::Failed, false)],
            60,
            t0,
        );
        let kinds: Vec<_> = ev.iter().map(|e| (e.title.as_str(), e.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                ("Ta", EventKind::DownloadCompleted),
                ("Tb", EventKind::DownloadAdded),
                ("Tc", EventKind::DownloadAdded),
                ("Tc", EventKind::DownloadFailed)
            ]
        );
        // Stall reported once after the threshold.
        let later = t0 + chrono::Duration::seconds(61);
        let ev = diff_downloads(&ctx, &mut st, true, vec![item("b", Phase::Active, true)], 60, later);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::QueueStalled);
        assert!(diff_downloads(&ctx, &mut st, true, vec![item("b", Phase::Active, true)], 60, later).is_empty());
        assert_eq!(leaf("@@x\\Music\\Artist\\Album"), "Album");
        assert_eq!(leaf("a/b/c.flac"), "c.flac");
    }
}
