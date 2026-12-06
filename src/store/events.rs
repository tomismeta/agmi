//! Sanitized journal event cursor and streaming read surface.
use super::*;

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct JournalEvent {
    pub id: i64,
    pub at: i64,
    pub event: String,
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<i64>,
}

#[derive(Debug)]
pub(super) struct EventJournal {
    pub(super) database_id: String,
    pub(super) dispatch_sequence: i64,
    pub(super) file: fs::Metadata,
}

#[derive(Debug, Default)]
pub(crate) struct EventCursor {
    pub(super) journal: Option<EventJournal>,
    pub(super) after: i64,
    pub(super) observed_through: i64,
}

#[derive(Debug)]
pub(crate) struct EventPage {
    pub cursor: EventCursor,
    pub events: Vec<JournalEvent>,
    pub more: bool,
}

#[derive(Debug)]
pub(crate) enum EventCursorError {
    Replaced,
    Regressed,
    Gap,
}

impl std::fmt::Display for EventCursorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Replaced => "journal identity changed while following logs",
            Self::Regressed => "journal cursor regressed while following logs",
            Self::Gap => "retained journal history no longer covers the log cursor",
        })
    }
}

impl std::error::Error for EventCursorError {}

impl Store {
    /// Every page owns a short read snapshot, never a transaction across output
    /// or polling. An absent journal is itself a cursor: its first events must
    /// be read from ID 1 rather than taking another, potentially lossy tail.
    pub(crate) fn follow_events(
        config: &Config,
        cursor: Option<&EventCursor>,
        initial_limit: usize,
    ) -> Result<EventPage> {
        const PAGE_SIZE: i64 = 1000;
        let path = config.state_dir.join("state.sqlite3");
        let before = match fs::symlink_metadata(&path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(journal) = cursor.and_then(|cursor| cursor.journal.as_ref())
            && !before
                .as_ref()
                .is_some_and(|metadata| same_journal_file(&journal.file, metadata))
        {
            return Err(EventCursorError::Replaced.into());
        }
        let opened = Self::read_only(config).map_err(|error| {
            if cursor.and_then(|cursor| cursor.journal.as_ref()).is_some()
                && error.downcast_ref::<LaneControlError>().is_some()
            {
                error.context(EventCursorError::Replaced)
            } else {
                error
            }
        })?;
        let Some(store) = opened else {
            if before.is_some() {
                return Err(EventCursorError::Replaced.into());
            }
            return Ok(EventPage {
                cursor: EventCursor::default(),
                events: Vec::new(),
                more: false,
            });
        };
        let before = before.ok_or(EventCursorError::Replaced)?;
        let snapshot = store.db.unchecked_transaction()?;
        let (database_id, dispatch_sequence) = store.database_identity()?;
        if database_id.len() != 32
            || !database_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || dispatch_sequence < 0
        {
            bail!("invalid journal authority");
        }
        let high_water: i64 =
            snapshot.query_row("SELECT COALESCE(MAX(id),0) FROM events", [], |row| {
                row.get(0)
            })?;
        if high_water < 0 {
            return Err(EventCursorError::Regressed.into());
        }
        if let Some(cursor) = cursor {
            if let Some(journal) = &cursor.journal {
                if database_id != journal.database_id {
                    return Err(EventCursorError::Replaced.into());
                }
                if dispatch_sequence < journal.dispatch_sequence {
                    return Err(EventCursorError::Regressed.into());
                }
            }
            if high_water < cursor.observed_through {
                return Err(EventCursorError::Regressed.into());
            }
        }
        let after = match cursor {
            Some(cursor) => cursor.after,
            None if initial_limit == 0 => high_water,
            None => snapshot.query_row(
                "SELECT COALESCE(
                    (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1),
                    (SELECT MIN(id) FROM events),1)-1",
                [initial_limit.min(i64::MAX as usize) as i64 - 1],
                |row| row.get(0),
            )?,
        };
        let events = {
            let mut statement = snapshot.prepare(
                "SELECT id,at,code,kind,operation_id FROM events
                 WHERE id>?1 AND id<=?2 ORDER BY id LIMIT ?3",
            )?;
            statement
                .query_map(params![after, high_water, PAGE_SIZE], |row| {
                    Ok(JournalEvent {
                        id: row.get(0)?,
                        at: row.get(1)?,
                        event: row.get(2)?,
                        kind: row.get(3)?,
                        operation_id: row.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut after = after;
        for event in &events {
            if after.checked_add(1) != Some(event.id) {
                return Err(EventCursorError::Gap.into());
            }
            after = event.id;
        }
        if events.is_empty() && after < high_water {
            return Err(EventCursorError::Gap.into());
        }
        snapshot.commit()?;
        let current = fs::symlink_metadata(&path).map_err(|_| EventCursorError::Replaced)?;
        if !same_journal_file(&before, &current) {
            return Err(EventCursorError::Replaced.into());
        }
        Ok(EventPage {
            cursor: EventCursor {
                journal: Some(EventJournal {
                    database_id,
                    dispatch_sequence,
                    file: before,
                }),
                after,
                observed_through: high_water,
            },
            events,
            more: after < high_water,
        })
    }

    pub(crate) fn events(&self, limit: usize) -> Result<Value> {
        let mut stmt = self
            .db
            .prepare("SELECT at,code,kind,operation_id FROM events ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt
            .query_map([limit.min(1000) as i64], |r| {
                let mut obj = json!({
                    "at": r.get::<_, i64>(0)?,
                    "event": r.get::<_, String>(1)?,
                    "kind": r.get::<_, Option<String>>(2)?,
                });
                if let Some(op_id) = r.get::<_, Option<i64>>(3)? {
                    obj["operation_id"] = json!(op_id);
                }
                Ok(obj)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(json!(rows))
    }
}
