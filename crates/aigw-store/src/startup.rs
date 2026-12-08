// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Startup-Overrides (AIGW-145, Migration 0021): neustartpflichtige Startwerte aus der
//! Admin-UI, gültig ab dem nächsten Start (`aigw_core::startup`).
//!
//! Eine Zeile `startup_override` (id = 1) mit dem JSON-Objekt `{YAML-Pfad: Wert}` und einer
//! Revision für `If-Match`. Betriebszustand, keine Ressource: kein Snapshot, kein Reloader, kein
//! GitOps-Export (E34). Jede Änderung schreibt ein Audit-Ereignis (`startup-overrides/update`)
//! mit den geänderten Pfaden samt alten und neuen Werten (die änderbaren Werte enthalten keine
//! Geheimnisse).

use std::collections::BTreeMap;

use serde_json::Value;
use time::OffsetDateTime;

use crate::db::{Q, Val};
use crate::repo::audit::{AuditEvent, append_event};
use crate::repo::now;
use crate::{Store, StoreError};

/// Art im Audit-Log.
pub const AUDIT_KIND: &str = "startup-overrides";

/// Gespeicherte Startup-Overrides.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StartupOverrides {
    /// YAML-Pfad → Wert.
    pub values: BTreeMap<String, Value>,
    /// Revision (`0` = nie gespeichert).
    pub revision: i64,
    /// Letzte Änderung.
    pub updated_at: Option<OffsetDateTime>,
    /// Akteur der letzten Änderung.
    pub updated_by: Option<String>,
}

fn parse_doc(v: Option<Value>) -> Result<BTreeMap<String, Value>, StoreError> {
    match v {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(m)) => Ok(m.into_iter().collect()),
        Some(_) => Err(StoreError::Corrupt(
            "startup_override.doc ist kein Objekt".into(),
        )),
    }
}

impl Store {
    /// Liest die Startup-Overrides (leer mit Revision `0`, falls nie gespeichert).
    pub async fn startup_overrides(&self) -> Result<StartupOverrides, StoreError> {
        let row = Q::new(
            "SELECT doc, revision, updated_at, updated_by FROM startup_override WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(StartupOverrides::default());
        };
        Ok(StartupOverrides {
            values: parse_doc(row.opt_json_value("doc")?)?,
            revision: row.i64("revision")?,
            updated_at: Some(row.time("updated_at")?),
            updated_by: Some(row.text("updated_by")?),
        })
    }

    /// Ersetzt die Startup-Overrides vollständig. `expected`: erwartete Revision (`If-Match`;
    /// `None` = ohne Prüfung). Unverändert = kein Schreibvorgang und kein Audit-Eintrag.
    pub async fn put_startup_overrides(
        &self,
        actor: &str,
        values: &BTreeMap<String, Value>,
        expected: Option<i64>,
    ) -> Result<StartupOverrides, StoreError> {
        let version = self.config_version().await?;
        let mut tx = self.pool.begin().await?;
        let row = Q::new("SELECT doc, revision FROM startup_override WHERE id = 1")
            .fetch_optional(&mut tx)
            .await?;
        let (before, revision) = match &row {
            Some(r) => (parse_doc(r.opt_json_value("doc")?)?, r.i64("revision")?),
            None => (BTreeMap::new(), 0),
        };
        if expected.is_some_and(|e| e != revision) {
            return Err(StoreError::PreconditionFailed {
                kind: AUDIT_KIND.into(),
                name: "default".into(),
            });
        }
        if before == *values {
            tx.commit().await?;
            return self.startup_overrides().await;
        }
        let doc = Value::Object(values.clone().into_iter().collect());
        let at = now();
        Q::new(
            "INSERT INTO startup_override (id, doc, revision, updated_at, updated_by)
             VALUES (1, $1, $2, $3, $4)
             ON CONFLICT (id) DO UPDATE SET doc = excluded.doc, revision = excluded.revision,
                 updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        )
        .bind(Val::Json(Some(doc)))
        .bind(Val::int(revision + 1))
        .bind(Val::time(at))
        .bind(Val::text(actor))
        .execute(&mut tx)
        .await?;
        let mut changes = serde_json::Map::new();
        for path in before.keys().chain(values.keys()) {
            let (b, a) = (before.get(path), values.get(path));
            if b != a {
                changes.insert(path.clone(), serde_json::json!({"before": b, "after": a}));
            }
        }
        append_event(
            &mut tx,
            &AuditEvent {
                actor: actor.to_owned(),
                action: "update".into(),
                kind: AUDIT_KIND.into(),
                object_id: None,
                object_name: Some("default".into()),
                details: Some(serde_json::json!({
                    "revision": revision + 1,
                    "changes": changes,
                })),
            },
            version,
        )
        .await?;
        tx.commit().await?;
        Ok(StartupOverrides {
            values: values.clone(),
            revision: revision + 1,
            updated_at: Some(at),
            updated_by: Some(actor.to_owned()),
        })
    }
}
