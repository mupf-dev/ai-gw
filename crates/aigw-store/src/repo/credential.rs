// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Zugangsdaten der Anbieter: verschlüsselt speichern, nie im Klartext ausgeben.
//!
//! F54: Zu jedem Feld, dessen Wert aus einem `valueFrom`-Verweis kam (`env`/`file`), wird der
//! Verweis selbst unverschlüsselt mitgespeichert (Spalte `refs`, nur Namen, keine Werte). Der
//! GitOps-Export gibt diese Verweise originalgetreu aus; Felder ohne Verweis (Klartext über die
//! Admin-API) erscheinen dort weiter als Platzhalter `AIGW_SECRET_…`.

use std::collections::{BTreeMap, HashMap};

use aigw_core::resource::{
    CredentialData, EntraAuth, Id, ObjectMeta, ProviderCredential, ProviderCredentialInfo,
    ProviderCredentialSpec, ResourceKind, SecretString, ValueFrom, new_id, validate_name,
};
use aigw_core::types::ProviderKind;

use super::{Action, AdminTx, Expect, Row, Val};
use crate::crypto::{Keyring, Sealed};
use crate::db::{DbRow, Q};
use crate::{Store, StoreError};

const NO_REFS: &[super::RefCol] = &[];

/// `valueFrom`-Verweise je Feld (F54).
pub(crate) type CredentialRefs = BTreeMap<String, ValueFrom>;

/// Spalte `auth` (AIGW-84): nicht geheime Anmeldeangaben.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct AuthCol {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entra: Option<EntraAuth>,
}

fn info_from_row(row: &DbRow) -> Result<(ProviderCredential, Sealed), StoreError> {
    let r = Row(row);
    let p = r.text("provider")?;
    let sealed = Sealed::from_bytes(
        r.text("key_id")?,
        &row.bytes("nonce")?,
        &row.bytes("ciphertext")?,
    );
    let obj = ProviderCredential {
        id: r.id()?,
        metadata: r.meta()?,
        spec: ProviderCredentialInfo {
            provider: ProviderKind::parse(&p)
                .ok_or_else(|| StoreError::Corrupt(format!("unbekannter Anbieter {p:?}")))?,
            entra: r.json::<AuthCol>("auth")?.entra,
            fields: r.json("fields")?,
            key_id: sealed.key_id.clone(),
        },
    };
    Ok((obj, sealed))
}

/// Metadaten und entschlüsselte Werte einer Zeile (Snapshot, AIGW-75).
pub(crate) fn decrypt_row(
    keyring: &Keyring,
    row: &DbRow,
) -> Result<(ProviderCredential, CredentialData), StoreError> {
    let (info, sealed) = info_from_row(row)?;
    let plain = keyring.open(info.id.as_bytes(), &sealed)?;
    let map: BTreeMap<String, String> = serde_json::from_slice(&plain)?;
    let data = CredentialData(
        map.into_iter()
            .map(|(k, v)| (k, SecretString::new(v)))
            .collect(),
    );
    Ok((info, data))
}

/// Gelesene Sicht (ohne Werte) aus einer Zeile.
pub(crate) fn credential_from_row(row: &DbRow) -> Result<ProviderCredential, StoreError> {
    Ok(info_from_row(row)?.0)
}

/// `valueFrom`-Verweise einer Eingabe (Felder mit Klartext fehlen).
pub(crate) fn refs_of(spec: &ProviderCredentialSpec) -> CredentialRefs {
    spec.data
        .iter()
        .filter_map(|(f, r)| r.value_from.clone().map(|v| (f.clone(), v)))
        .collect()
}

/// Löst die Werte auf (Klartext oder `valueFrom`) und verschlüsselt sie, gebunden an `id`.
pub(crate) fn seal_spec(
    keyring: &Keyring,
    id: Id,
    spec: &ProviderCredentialSpec,
) -> Result<(Vec<String>, Sealed), StoreError> {
    seal_data(keyring, id, &spec.data)
}

/// Wie [`seal_spec`] für beliebige Felder (auch `Secret`, F149).
pub(crate) fn seal_data(
    keyring: &Keyring,
    id: Id,
    data: &BTreeMap<String, aigw_core::resource::SecretRef>,
) -> Result<(Vec<String>, Sealed), StoreError> {
    let mut plain = BTreeMap::new();
    for (field, r) in data {
        let v = r
            .resolve()
            .map_err(|e| StoreError::Invalid(format!("Feld {field:?}: {e}")))?;
        plain.insert(field.clone(), v.expose().to_owned());
    }
    let json = serde_json::to_vec(&plain)?;
    let sealed = keyring.seal(id.as_bytes(), &json)?;
    Ok((plain.into_keys().collect(), sealed))
}

pub(crate) fn sealed_cols(
    provider: ProviderKind,
    entra: Option<&EntraAuth>,
    fields: &[String],
    refs: &CredentialRefs,
    sealed: Sealed,
) -> Result<Vec<(&'static str, Val)>, StoreError> {
    let (nonce, ciphertext) = sealed.to_bytes()?;
    // Nur Verweise auf vorhandene Felder.
    let refs: CredentialRefs = refs
        .iter()
        .filter(|(f, _)| fields.contains(f))
        .map(|(f, v)| (f.clone(), v.clone()))
        .collect();
    Ok(vec![
        ("provider", Val::text(provider.as_str())),
        (
            "auth",
            Val::json(&AuthCol {
                entra: entra.cloned(),
            })?,
        ),
        ("fields", Val::json(&fields)?),
        ("refs", Val::json(&refs)?),
        ("key_id", Val::text(sealed.key_id)),
        ("nonce", Val::Bytes(Some(nonce))),
        ("ciphertext", Val::Bytes(Some(ciphertext))),
    ])
}

impl Store {
    /// Legt Zugangsdaten an (Werte werden mit dem aktuellen Master-Key verschlüsselt).
    pub async fn create_credential(
        &self,
        actor: &str,
        keyring: &Keyring,
        meta: ObjectMeta,
        spec: ProviderCredentialSpec,
    ) -> Result<ProviderCredential, StoreError> {
        validate_name(&meta.name).map_err(StoreError::Invalid)?;
        let id = new_id();
        let (fields, sealed) = seal_spec(keyring, id, &spec)?;
        let mut tx = AdminTx::begin(self, actor).await?;
        tx.insert_row(
            ResourceKind::ProviderCredential,
            id,
            &meta,
            sealed_cols(
                spec.provider,
                spec.entra.as_ref(),
                &fields,
                &refs_of(&spec),
                sealed,
            )?,
        )
        .await?;
        let after = ProviderCredential {
            id,
            metadata: meta,
            spec: ProviderCredentialInfo {
                provider: spec.provider,
                entra: spec.entra,
                fields,
                key_id: keyring.primary_id().to_owned(),
            },
        };
        tx.audit(
            Action::Create,
            ResourceKind::ProviderCredential,
            Some(id),
            &after.metadata.name,
            None::<&()>,
            Some(&after),
        )
        .await?;
        tx.commit().await?;
        self.get_credential(&after.metadata.name).await
    }

    /// Ersetzt die Werte von Zugangsdaten vollständig.
    pub async fn update_credential(
        &self,
        actor: &str,
        keyring: &Keyring,
        meta: ObjectMeta,
        spec: ProviderCredentialSpec,
        expect: Expect,
    ) -> Result<ProviderCredential, StoreError> {
        let before = self.get_credential(&meta.name).await?;
        let (fields, sealed) = seal_spec(keyring, before.id, &spec)?;
        let mut tx = AdminTx::begin(self, actor).await?;
        tx.update_row_expect(
            ResourceKind::ProviderCredential,
            before.id,
            &meta,
            sealed_cols(
                spec.provider,
                spec.entra.as_ref(),
                &fields,
                &refs_of(&spec),
                sealed,
            )?,
            expect,
        )
        .await?;
        let after = ProviderCredential {
            id: before.id,
            metadata: meta,
            spec: ProviderCredentialInfo {
                provider: spec.provider,
                entra: spec.entra,
                fields,
                key_id: keyring.primary_id().to_owned(),
            },
        };
        tx.audit(
            Action::Update,
            ResourceKind::ProviderCredential,
            Some(before.id),
            &after.metadata.name,
            Some(&before),
            Some(&after),
        )
        .await?;
        tx.commit().await?;
        self.get_credential(&after.metadata.name).await
    }

    /// Ändert Zugangsdaten teilweise (Admin-API `PATCH`): `changes` setzt (`Some`) bzw.
    /// entfernt (`None`) einzelne Felder, nicht genannte Felder behalten ihren Wert. Labels,
    /// Anbieter und Entra-ID-Anmeldung (`Some(None)` entfernt sie) werden nur ersetzt, wenn
    /// angegeben. Die Werte werden entschlüsselt,
    /// zusammengeführt und mit dem aktuellen Master-Key neu verschlüsselt.
    #[allow(clippy::too_many_arguments)] // Merge-Patch-Teile + erwarteter Stand (F38)
    pub async fn patch_credential(
        &self,
        actor: &str,
        keyring: &Keyring,
        name: &str,
        labels: Option<BTreeMap<String, String>>,
        provider: Option<ProviderKind>,
        entra: Option<Option<EntraAuth>>,
        changes: BTreeMap<String, Option<SecretString>>,
        expect: Expect,
    ) -> Result<ProviderCredential, StoreError> {
        let row = self
            .fetch_one_row(ResourceKind::ProviderCredential, NO_REFS, name)
            .await?;
        let (before, sealed) = info_from_row(&row)?;
        // Verweise unveränderter Felder bleiben; geänderte Felder sind jetzt Klartext.
        let mut refs: CredentialRefs = row.json("refs")?;
        let plain = keyring.open(before.id.as_bytes(), &sealed)?;
        let mut values: BTreeMap<String, String> = serde_json::from_slice(&plain)?;
        for (field, v) in changes {
            refs.remove(&field);
            match v {
                Some(v) => values.insert(field, v.expose().to_owned()),
                None => values.remove(&field),
            };
        }
        let entra = entra.unwrap_or_else(|| before.spec.entra.clone());
        if values.is_empty() && entra.is_none() {
            return Err(StoreError::Invalid(
                "Zugangsdaten brauchen mindestens ein Feld".into(),
            ));
        }
        let provider = provider.unwrap_or(before.spec.provider);
        let mut meta = before.metadata.clone();
        if let Some(l) = labels {
            meta.labels = l;
        }
        let json = serde_json::to_vec(&values)?;
        let sealed = keyring.seal(before.id.as_bytes(), &json)?;
        let fields: Vec<String> = values.into_keys().collect();
        let mut tx = AdminTx::begin(self, actor).await?;
        tx.update_row_expect(
            ResourceKind::ProviderCredential,
            before.id,
            &meta,
            sealed_cols(provider, entra.as_ref(), &fields, &refs, sealed)?,
            expect,
        )
        .await?;
        let after = ProviderCredential {
            id: before.id,
            metadata: meta,
            spec: ProviderCredentialInfo {
                provider,
                entra,
                fields,
                key_id: keyring.primary_id().to_owned(),
            },
        };
        tx.audit(
            Action::Update,
            ResourceKind::ProviderCredential,
            Some(before.id),
            &after.metadata.name,
            Some(&before),
            Some(&after),
        )
        .await?;
        tx.commit().await?;
        self.get_credential(&after.metadata.name).await
    }

    /// Liest Zugangsdaten (nur Metadaten und Feldnamen).
    pub async fn get_credential(&self, name: &str) -> Result<ProviderCredential, StoreError> {
        let row = self
            .fetch_one_row(ResourceKind::ProviderCredential, NO_REFS, name)
            .await?;
        Ok(info_from_row(&row)?.0)
    }

    /// Listet Zugangsdaten (nur Metadaten und Feldnamen).
    pub async fn list_credentials(&self) -> Result<Vec<ProviderCredential>, StoreError> {
        self.fetch_rows(
            ResourceKind::ProviderCredential,
            NO_REFS,
            "ORDER BY t.name",
            None,
        )
        .await?
        .iter()
        .map(|r| info_from_row(r).map(|(c, _)| c))
        .collect()
    }

    /// Gespeicherte `valueFrom`-Verweise aller Zugangsdaten (F54), Schlüssel: Name.
    pub async fn credential_refs(&self) -> Result<HashMap<String, CredentialRefs>, StoreError> {
        let rows = Q::new("SELECT name, refs FROM provider_credential")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| Ok((r.text("name")?, r.json("refs")?)))
            .collect()
    }

    /// Entschlüsselt alle Zugangsdaten (für den Snapshot), Schlüssel: Name.
    pub async fn decrypt_credentials(
        &self,
        keyring: &Keyring,
    ) -> Result<HashMap<String, (ProviderCredential, CredentialData)>, StoreError> {
        let rows = self
            .fetch_rows(ResourceKind::ProviderCredential, NO_REFS, "", None)
            .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in &rows {
            let (info, data) = decrypt_row(keyring, row)?;
            out.insert(info.metadata.name.clone(), (info, data));
        }
        Ok(out)
    }

    /// Verschlüsselt alle Zugangsdaten und Geheimnisse (F149), die nicht mit dem aktuellen
    /// Key verschlüsselt sind, neu (Rotation). Gibt die Anzahl umgeschlüsselter Datensätze
    /// zurück.
    pub async fn rotate_credentials(
        &self,
        actor: &str,
        keyring: &Keyring,
    ) -> Result<usize, StoreError> {
        let n = self.rotate_provider_credentials(actor, keyring).await?;
        let n = n + self.rotate_secrets(actor, keyring).await?;
        // AIGW-155: Nutzer-Tokens der MCP-Upstream-Anmeldung und registrierte OAuth-Clients.
        let tokens = usize::try_from(self.rotate_mcp_tokens(keyring).await?).unwrap_or(usize::MAX);
        Ok(n.saturating_add(tokens))
    }

    async fn rotate_provider_credentials(
        &self,
        actor: &str,
        keyring: &Keyring,
    ) -> Result<usize, StoreError> {
        let rows = self
            .fetch_rows(
                ResourceKind::ProviderCredential,
                NO_REFS,
                "WHERE t.key_id <> $1",
                Some(Val::text(keyring.primary_id())),
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut tx = AdminTx::begin(self, actor).await?;
        for row in &rows {
            let (info, sealed) = info_from_row(row)?;
            let plain = keyring.open(info.id.as_bytes(), &sealed)?;
            let resealed = keyring.seal(info.id.as_bytes(), &plain)?;
            let (nonce, ciphertext) = resealed.to_bytes()?;
            Q::new(
                "UPDATE provider_credential SET key_id = $1, nonce = $2, ciphertext = $3 WHERE id = $4",
            )
            .bind(Val::text(resealed.key_id.clone()))
            .bind(Val::Bytes(Some(nonce)))
            .bind(Val::Bytes(Some(ciphertext)))
            .bind(Val::uuid(info.id))
            .execute(&mut tx.tx)
            .await?;
            let mut after = info.clone();
            after.spec.key_id = resealed.key_id;
            tx.audit(
                Action::Rotate,
                ResourceKind::ProviderCredential,
                Some(info.id),
                &info.metadata.name,
                Some(&info),
                Some(&after),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(rows.len())
    }
}
