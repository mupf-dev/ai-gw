// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Prüfung der Upstream-Anmeldung von MCP-Servern (AIGW-154, Konzept 20 §5, §8, §12):
//! Anmeldeprofile (`spec.auth`, `spec.authProfiles`), Bindungen (`McpCredentialBinding`) und
//! die Positivliste der Token-Ziele (`mcp.auth.token_targets`, E47).
//!
//! Die Prüfungen gelten gleich für Admin-API und GitOps. Ob ein `Secret` mit dem Feld
//! existiert, prüft der Aufrufer mit [`check_secret_fields`] (der Kern kennt den Speicher
//! nicht).

use crate::config::McpTokenTarget;
use crate::resource::{
    DEFAULT_PROFILE, McpAuth, McpClientAuthMethod, McpClientRegistration, McpCredentialBindingSpec,
    McpDiscovery, McpEntraCredential, McpSecretRef, McpServerSpec, McpTransport, Scope, ScopeLevel,
    validate_name,
};
use crate::upstream::UpstreamPolicy;

/// Höchstzahl benannter Profile je Server.
pub const MAX_PROFILES: usize = 16;
/// Höchstzahl Einträge in `assignableTo`.
const MAX_ASSIGNABLE: usize = 64;
/// Höchstzahl Scopes.
const MAX_SCOPES: usize = 32;

/// Gültige Kennung (Tenant-/Client-ID: GUID oder Domänenname) – wie bei den Anbietern.
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        && s != "."
        && s != ".."
}

fn valid_scope(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.chars().any(|c| c.is_control() || c == ' ')
}

fn check_secret_ref(path: &str, r: &McpSecretRef) -> Result<(), String> {
    validate_name(&r.name).map_err(|m| format!("{path}.name: {m}"))?;
    if let Some(f) = &r.field
        && (f.is_empty()
            || f.len() > 64
            || !f
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        return Err(format!("{path}.field: Feldname eines Secret erwartet"));
    }
    Ok(())
}

/// HTTPS-Endpunkt eines Authorization Servers (bzw. Entra-Authority) prüfen: SSRF-Regeln wie
/// für Upstreams (`admin.allow_*_upstreams`), keine Zugangsdaten, kein Fragment.
fn check_endpoint(upstreams: &UpstreamPolicy, path: &str, url: &str) -> Result<(), String> {
    upstreams
        .check_endpoint(url)
        .map_err(|m| format!("{path}: {m}"))
}

fn check_header(path: &str, header: Option<&str>) -> Result<(), String> {
    let Some(h) = header else {
        return Ok(());
    };
    if h.eq_ignore_ascii_case("authorization") {
        return Ok(());
    }
    crate::mcp::header_name(h).map_err(|m| format!("{path}.header: {m}"))
}

fn check_assignable(path: &str, list: &[Scope]) -> Result<(), String> {
    if list.len() > MAX_ASSIGNABLE {
        return Err(format!(
            "{path}.assignableTo: höchstens {MAX_ASSIGNABLE} Einträge"
        ));
    }
    for s in list {
        check_subject(&format!("{path}.assignableTo"), s)?;
    }
    Ok(())
}

/// Ebene einer Bindung bzw. von `assignableTo`: `organization`, `team` oder `api-key` mit Ziel.
fn check_subject(path: &str, s: &Scope) -> Result<(), String> {
    match s.level {
        ScopeLevel::Organization | ScopeLevel::Team | ScopeLevel::ApiKey => {
            match s.target.as_deref() {
                Some(t) if !t.is_empty() => Ok(()),
                _ => Err(format!(
                    "{path}: Name des Ziels fehlt (Ebene `{}`)",
                    s.level.as_str()
                )),
            }
        }
        _ => Err(format!(
            "{path}: nur `organization`, `team` oder `api-key` (die Ebene `agent` folgt mit \
             Stufe 5)"
        )),
    }
}

/// Prüft ein Anmeldeprofil (`path` z. B. `spec.auth` oder `spec.authProfiles.ci`) für einen
/// Server mit `url`/`transport`.
pub fn validate_auth(
    upstreams: &UpstreamPolicy,
    path: &str,
    transport: McpTransport,
    auth: &McpAuth,
) -> Result<(), String> {
    if !matches!(transport, McpTransport::StreamableHttp | McpTransport::Sse) {
        return Err(format!(
            "{path}: Anmeldeprofile gibt es nur für HTTP-Transporte (stdio: Altweg \
             credential/secret mit settings.credentialEnv)"
        ));
    }
    match auth {
        McpAuth::Static(a) => {
            check_secret_ref(&format!("{path}.secret"), &a.secret)?;
            check_header(path, a.header.as_deref())?;
            check_assignable(path, &a.assignable_to)?;
        }
        McpAuth::OAuth2ClientCredentials(a) => {
            check_header(path, a.header.as_deref())?;
            check_assignable(path, &a.assignable_to)?;
            if a.scopes.len() > MAX_SCOPES || a.scopes.iter().any(|s| !valid_scope(s)) {
                return Err(format!(
                    "{path}.scopes: höchstens {MAX_SCOPES} Scopes ohne Leer- und Steuerzeichen"
                ));
            }
            match (&a.entra, &a.authorization_server, &a.client) {
                (Some(e), None, None) => {
                    if a.resource.is_some() {
                        return Err(format!(
                            "{path}.resource: bei Entra nicht verwendet (Ressource steckt im \
                             Scope `…/.default`)"
                        ));
                    }
                    if a.scopes.len() != 1 {
                        return Err(format!(
                            "{path}.scopes: bei Entra genau ein Scope (z. B. api://<app>/.default)"
                        ));
                    }
                    validate_entra(upstreams, &format!("{path}.entra"), e)?;
                }
                (None, Some(asv), Some(client)) => {
                    let ap = format!("{path}.authorizationServer");
                    match asv.discovery {
                        McpDiscovery::None => {
                            let t = asv.token_endpoint.as_deref().ok_or_else(|| {
                                format!("{ap}.tokenEndpoint: Pflicht bei discovery: none")
                            })?;
                            check_endpoint(upstreams, &format!("{ap}.tokenEndpoint"), t)?;
                        }
                        McpDiscovery::Issuer => {
                            let i = asv.issuer.as_deref().ok_or_else(|| {
                                format!("{ap}.issuer: Pflicht bei discovery: issuer")
                            })?;
                            check_endpoint(upstreams, &format!("{ap}.issuer"), i)?;
                        }
                        McpDiscovery::Mcp => {
                            if let Some(i) = &asv.issuer {
                                check_endpoint(upstreams, &format!("{ap}.issuer"), i)?;
                            }
                        }
                    }
                    if asv.discovery != McpDiscovery::None && asv.token_endpoint.is_some() {
                        return Err(format!(
                            "{ap}.tokenEndpoint: nur bei discovery: none (sonst aus der Discovery)"
                        ));
                    }
                    for (field, v) in [
                        ("authorizationEndpoint", &asv.authorization_endpoint),
                        ("revocationEndpoint", &asv.revocation_endpoint),
                    ] {
                        if let Some(v) = v {
                            check_endpoint(upstreams, &format!("{ap}.{field}"), v)?;
                        }
                    }
                    let cp = format!("{path}.client");
                    if client.registration != McpClientRegistration::Static {
                        return Err(format!(
                            "{cp}.registration: nur `static` (CIMD/DCR folgen mit Stufe 4)"
                        ));
                    }
                    if client.client_id.is_empty()
                        || client.client_id.len() > 512
                        || client.client_id.chars().any(char::is_control)
                    {
                        return Err(format!("{cp}.clientId: Pflicht, höchstens 512 Zeichen"));
                    }
                    if client.managed_identity_client_id.is_some() {
                        return Err(format!(
                            "{cp}.managedIdentityClientId: nur mit entra.credential: \
                             federatedManagedIdentity"
                        ));
                    }
                    match client.auth {
                        McpClientAuthMethod::None => {
                            if client.secret.is_some() || client.key.is_some() {
                                return Err(format!("{cp}: auth: none ohne secret/key"));
                            }
                        }
                        McpClientAuthMethod::ClientSecret => {
                            let s = client.secret.as_ref().ok_or_else(|| {
                                format!("{cp}.secret: Pflicht bei auth: client-secret")
                            })?;
                            check_secret_ref(&format!("{cp}.secret"), s)?;
                            if client.key.is_some() || client.kid.is_some() {
                                return Err(format!("{cp}.key/kid: nur bei auth: private-key-jwt"));
                            }
                        }
                        McpClientAuthMethod::PrivateKeyJwt => {
                            let k = client.key.as_ref().ok_or_else(|| {
                                format!("{cp}.key: Pflicht bei auth: private-key-jwt")
                            })?;
                            check_secret_ref(&format!("{cp}.key"), k)?;
                            if client.secret.is_some() {
                                return Err(format!("{cp}.secret: nur bei auth: client-secret"));
                            }
                            if client.kid.as_ref().is_some_and(|k| {
                                k.is_empty() || k.len() > 128 || k.chars().any(char::is_control)
                            }) {
                                return Err(format!("{cp}.kid: 1–128 Zeichen"));
                            }
                        }
                        McpClientAuthMethod::EntraFederated => {
                            return Err(format!(
                                "{cp}.auth: entra-federated nur über entra.credential: \
                                 federatedManagedIdentity (das Token der Managed Identity geht \
                                 nur an Entra)"
                            ));
                        }
                    }
                    if let Some(r) = &a.resource {
                        let ok = r.len() <= 2048
                            && r.parse::<http::Uri>()
                                .is_ok_and(|u| u.scheme().is_some() && u.host().is_some())
                            && !r.contains('#');
                        if !ok {
                            return Err(format!(
                                "{path}.resource: absolute URL ohne Fragment erwartet"
                            ));
                        }
                    }
                }
                (Some(_), _, _) => {
                    return Err(format!(
                        "{path}: entweder entra oder authorizationServer + client"
                    ));
                }
                _ => {
                    return Err(format!(
                        "{path}: authorizationServer und client (generisch) oder entra angeben"
                    ));
                }
            }
        }
        McpAuth::EntraObo(a) => {
            check_header(path, a.header.as_deref())?;
            check_assignable(path, &a.assignable_to)?;
            if a.scopes.is_empty()
                || a.scopes.len() > MAX_SCOPES
                || a.scopes.iter().any(|s| !valid_scope(s))
            {
                return Err(format!(
                    "{path}.scopes: 1–{MAX_SCOPES} delegierte Scopes ohne Leer- und Steuerzeichen \
                     (z. B. https://graph.microsoft.com/Mail.Read)"
                ));
            }
            if a.scopes.iter().any(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "offline_access" | "openid" | "profile" | "email"
                )
            }) {
                return Err(format!(
                    "{path}.scopes: nur Scopes der Ressource (kein offline_access/openid – \
                     OBO-Tokens werden nicht erneuert, nur im RAM gehalten)"
                ));
            }
            validate_name(&a.issuer).map_err(|m| {
                format!("{path}.issuer: Name eines Ausstellers aus auth.jwt.issuers: {m}")
            })?;
            if a.audiences.len() > MAX_SCOPES
                || a.audiences
                    .iter()
                    .any(|x| x.is_empty() || x.len() > 512 || x.chars().any(char::is_control))
            {
                return Err(format!(
                    "{path}.audiences: höchstens {MAX_SCOPES} Werte (aud des Eingangstokens)"
                ));
            }
            match a.fallback.as_deref() {
                None | Some(crate::resource::OBO_FALLBACK_NONE) => {}
                Some(f) if f.starts_with("oauth2-user:") => {
                    return Err(format!(
                        "{path}.fallback: oauth2-user folgt mit Stufe 4 (bis dahin nur `none`)"
                    ));
                }
                Some(_) => {
                    return Err(format!(
                        "{path}.fallback: `none` (Stufe 4: `oauth2-user:<profil>`)"
                    ));
                }
            }
            let e = &a.entra;
            if e.client_id.is_none() {
                return Err(format!(
                    "{path}.entra.clientId: Pflicht (App-Registrierung des Gateways, an die das \
                     Eingangstoken ausgestellt ist)"
                ));
            }
            validate_entra(upstreams, &format!("{path}.entra"), e)?;
        }
        McpAuth::EntraManagedIdentity(a) => {
            check_header(path, a.header.as_deref())?;
            check_assignable(path, &a.assignable_to)?;
            if !valid_scope(&a.scope) {
                return Err(format!("{path}.scope: ungültig"));
            }
            if a.client_id.as_deref().is_some_and(|c| !valid_id(c)) {
                return Err(format!(
                    "{path}.clientId: GUID der benutzerzugewiesenen Identität erwartet"
                ));
            }
        }
    }
    Ok(())
}

fn validate_entra(
    upstreams: &UpstreamPolicy,
    path: &str,
    e: &crate::resource::McpEntraClient,
) -> Result<(), String> {
    let ambient = e.credential.is_ambient();
    for (field, v) in [("tenantId", &e.tenant_id), ("clientId", &e.client_id)] {
        match v {
            Some(v) if !valid_id(v) => {
                return Err(format!("{path}.{field}: GUID oder Domänenname erwartet"));
            }
            None if e.credential != McpEntraCredential::WorkloadIdentity => {
                return Err(format!(
                    "{path}.{field}: Pflicht bei credential: {}",
                    e.credential.as_str()
                ));
            }
            _ => {}
        }
    }
    if let Some(a) = &e.authority {
        if ambient {
            return Err(format!(
                "{path}.authority: bei {} nicht erlaubt (Authority aus AZURE_AUTHORITY_HOST bzw. \
                 Standard)",
                e.credential.as_str()
            ));
        }
        check_endpoint(upstreams, &format!("{path}.authority"), a)?;
        let bare = a.trim_end_matches('/');
        let host_only = bare
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.contains('/') && !rest.contains('?'));
        if !bare.starts_with("https://") || !host_only {
            return Err(format!(
                "{path}.authority: nur https://host (z. B. https://login.microsoftonline.us)"
            ));
        }
    }
    match e.credential {
        McpEntraCredential::ClientSecret | McpEntraCredential::ClientCertificate => {
            let s = e.secret.as_ref().ok_or_else(|| {
                format!(
                    "{path}.secret: Pflicht bei credential: {}",
                    e.credential.as_str()
                )
            })?;
            check_secret_ref(&format!("{path}.secret"), s)?;
        }
        McpEntraCredential::WorkloadIdentity | McpEntraCredential::FederatedManagedIdentity => {
            if e.secret.is_some() {
                return Err(format!(
                    "{path}.secret: bei {} nicht verwendet",
                    e.credential.as_str()
                ));
            }
        }
    }
    if e.credential != McpEntraCredential::ClientCertificate
        && (e.password.is_some() || e.send_x5c.is_some())
    {
        return Err(format!(
            "{path}.password/sendX5c: nur bei credential: clientCertificate"
        ));
    }
    if let Some(p) = &e.password {
        check_secret_ref(&format!("{path}.password"), p)?;
    }
    match (&e.managed_identity_client_id, e.credential) {
        (Some(id), McpEntraCredential::FederatedManagedIdentity) if valid_id(id) => {}
        (None, McpEntraCredential::FederatedManagedIdentity)
        | (Some(_), McpEntraCredential::FederatedManagedIdentity) => {
            return Err(format!(
                "{path}.managedIdentityClientId: Client-ID der benutzerzugewiesenen Managed \
                 Identity (Pflicht bei federatedManagedIdentity)"
            ));
        }
        (Some(_), _) => {
            return Err(format!(
                "{path}.managedIdentityClientId: nur bei credential: federatedManagedIdentity"
            ));
        }
        (None, _) => {}
    }
    Ok(())
}

/// Prüft `spec.auth`/`spec.authProfiles` eines Servers (aus [`crate::mcp::validate_server`]).
pub fn validate_server_auth(
    upstreams: &UpstreamPolicy,
    spec: &McpServerSpec,
) -> Result<(), String> {
    if spec.auth.is_some() && (spec.credential.is_some() || spec.secret.is_some()) {
        return Err(
            "spec.auth und spec.credential/spec.secret schließen sich aus (Altweg = static)".into(),
        );
    }
    if spec.auth_profiles.len() > MAX_PROFILES {
        return Err(format!(
            "spec.authProfiles: höchstens {MAX_PROFILES} Profile"
        ));
    }
    if let Some(a) = &spec.auth {
        validate_auth(upstreams, "spec.auth", spec.transport, a)?;
    }
    for (name, a) in &spec.auth_profiles {
        if name == DEFAULT_PROFILE {
            return Err(format!(
                "spec.authProfiles: {DEFAULT_PROFILE:?} ist spec.auth (Standardprofil)"
            ));
        }
        validate_name(name).map_err(|m| format!("spec.authProfiles.{name}: {m}"))?;
        validate_auth(
            upstreams,
            &format!("spec.authProfiles.{name}"),
            spec.transport,
            a,
        )?;
    }
    Ok(())
}

/// Prüft eine Bindung ohne Kenntnis des Servers: Ebene, genau eines von `profile`/`auth`.
pub fn validate_binding(spec: &McpCredentialBindingSpec) -> Result<(), String> {
    check_subject("subject", &spec.subject)?;
    match (&spec.profile, &spec.auth) {
        (Some(p), None) => {
            if p != DEFAULT_PROFILE {
                validate_name(p).map_err(|m| format!("profile: {m}"))?;
            }
            Ok(())
        }
        (None, Some(_)) => Ok(()),
        _ => Err(
            "genau eines von profile (Profil des Servers) und auth (eigene Anmeldung) angeben"
                .into(),
        ),
    }
}

/// Prüft eine Bindung gegen ihren Server: Profil existiert bzw. eigene Anmeldung ist gültig.
pub fn validate_binding_for_server(
    upstreams: &UpstreamPolicy,
    spec: &McpCredentialBindingSpec,
    server: &McpServerSpec,
) -> Result<(), String> {
    validate_binding(spec)?;
    if let Some(p) = &spec.profile
        && server.profile(p).is_none()
    {
        return Err(format!(
            "profile: Server {:?} hat kein Profil {p:?} (vorhanden: {})",
            spec.server,
            {
                let names: Vec<&str> = server.profile_names().collect();
                if names.is_empty() {
                    "keine".to_owned()
                } else {
                    names.join(", ")
                }
            }
        ));
    }
    if let Some(a) = &spec.auth {
        validate_auth(upstreams, "auth", server.transport, a)?;
    }
    Ok(())
}

/// Scope, der die Identität des Gateway-Prozesses nutzt und deshalb in
/// `mcp.auth.token_targets` stehen muss (E47): `entra-managed-identity` und Entra-Client-
/// Credentials mit Workload Identity bzw. föderierter Managed Identity.
pub fn ambient_scope(auth: &McpAuth) -> Option<&str> {
    match auth {
        McpAuth::EntraManagedIdentity(a) => Some(a.scope.as_str()),
        McpAuth::OAuth2ClientCredentials(a)
            if a.entra.as_ref().is_some_and(|e| e.credential.is_ambient()) =>
        {
            a.scopes.first().map(String::as_str)
        }
        _ => None,
    }
}

/// Alle Scopes eines Profils, die in `mcp.auth.token_targets` stehen müssen (E47): der Scope
/// der Gateway-Identität ([`ambient_scope`]) bzw. alle Scopes von `entra-obo` (ein Token des
/// **Nutzers** an einem fremden Host wäre ein Datenabfluss).
pub fn target_scopes(auth: &McpAuth) -> Vec<&str> {
    match auth {
        McpAuth::EntraObo(a) => a.scopes.iter().map(String::as_str).collect(),
        other => ambient_scope(other).into_iter().collect(),
    }
}

/// Darf ein Token mit `scope` an den Host `host` gehen (`mcp.auth.token_targets`)?
pub fn scope_allowed(targets: &[McpTokenTarget], scope: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    targets.iter().any(|t| {
        scope.starts_with(&t.scope_prefix)
            && t.hosts.iter().any(|h| {
                let h = h.to_ascii_lowercase();
                match h.strip_prefix("*.") {
                    Some(domain) => host
                        .strip_suffix(domain)
                        .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
                    None => host == h,
                }
            })
    })
}

/// Prüft ein Profil gegen `mcp.auth.token_targets` (Admin-API, GitOps, Laufzeit): Verfahren mit
/// der Identität des Gateway-Prozesses brauchen einen passenden Eintrag für den Host des
/// Servers.
pub fn check_token_target(
    targets: &[McpTokenTarget],
    path: &str,
    server_url: &str,
    auth: &McpAuth,
) -> Result<(), String> {
    let host = server_url
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_owned))
        .unwrap_or_default();
    for scope in target_scopes(auth) {
        if !scope_allowed(targets, scope, &host) {
            return Err(format!(
                "{path}: Scope {scope:?} ist für den Host {host:?} nicht in \
                 mcp.auth.token_targets freigegeben (Startkonfiguration, E47)"
            ));
        }
    }
    Ok(())
}

/// Alle Profile eines Servers gegen `mcp.auth.token_targets` prüfen.
pub fn check_server_token_targets(
    targets: &[McpTokenTarget],
    spec: &McpServerSpec,
) -> Result<(), String> {
    if let Some(a) = &spec.auth {
        check_token_target(targets, "spec.auth", &spec.url, a)?;
    }
    for (name, a) in &spec.auth_profiles {
        check_token_target(targets, &format!("spec.authProfiles.{name}"), &spec.url, a)?;
    }
    Ok(())
}

/// Prüft, ob alle Secret-Verweise eines Profils auflösbar sind: `fields(name)` liefert die
/// Felder eines `Secret` (`None` = existiert nicht).
pub fn check_secret_fields(
    path: &str,
    auth: &McpAuth,
    fields: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<(), String> {
    for (p, r) in auth.secret_refs() {
        let Some(have) = fields(&r.name) else {
            return Err(format!("{path}.{p}: Secret {:?} existiert nicht", r.name));
        };
        if !have.iter().any(|f| f == r.field()) {
            return Err(format!(
                "{path}.{p}: Secret {:?} enthält kein Feld {:?} (vorhanden: {})",
                r.name,
                r.field(),
                if have.is_empty() {
                    "keine".to_owned()
                } else {
                    have.join(", ")
                }
            ));
        }
    }
    Ok(())
}

/// Alle Profile eines Servers mit [`check_secret_fields`] prüfen.
pub fn check_server_secret_fields(
    spec: &McpServerSpec,
    fields: &dyn Fn(&str) -> Option<Vec<String>>,
) -> Result<(), String> {
    if let Some(a) = &spec.auth {
        check_secret_fields("spec.auth", a, fields)?;
    }
    for (name, a) in &spec.auth_profiles {
        check_secret_fields(&format!("spec.authProfiles.{name}"), a, fields)?;
    }
    Ok(())
}

/// Darf eine eingeschränkte Rolle das Profil `auth` dem Ziel `subject` zuordnen
/// (`assignableTo`; leer = jedes Ziel im eigenen Bereich)?
pub fn assignable(auth: &McpAuth, subject: &Scope) -> bool {
    let list = auth.assignable_to();
    list.is_empty() || list.iter().any(|s| s == subject)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy() -> UpstreamPolicy {
        UpstreamPolicy::strict()
    }

    fn auth(v: serde_json::Value) -> McpAuth {
        serde_json::from_value(v).unwrap()
    }

    fn server(v: serde_json::Value) -> McpServerSpec {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn profiles_and_legacy_are_exclusive() {
        let s = server(json!({"url": "https://mcp.example.org/mcp", "secret": "x",
            "auth": {"method": "static", "secret": {"name": "pat"}}}));
        assert!(validate_server_auth(&policy(), &s).is_err());
        let s = server(json!({"url": "https://mcp.example.org/mcp",
            "authProfiles": {"default": {"method": "static", "secret": {"name": "pat"}}}}));
        assert!(
            validate_server_auth(&policy(), &s)
                .unwrap_err()
                .contains("default")
        );
        let s = server(json!({"url": "https://mcp.example.org/mcp",
            "auth": {"method": "static", "secret": {"name": "pat"}},
            "authProfiles": {"ci": {"method": "static", "secret": {"name": "ci", "field": "token"},
                "assignableTo": [{"level": "team", "target": "platform"}]}}}));
        validate_server_auth(&policy(), &s).unwrap();
        assert_eq!(s.profile_names().collect::<Vec<_>>(), ["default", "ci"]);
        let stdio = server(json!({"url": "/usr/bin/x", "transport": "stdio",
            "auth": {"method": "static", "secret": {"name": "pat"}}}));
        assert!(validate_server_auth(&policy(), &stdio).is_err());
    }

    #[test]
    fn client_credentials_rules() {
        let ok = auth(json!({"method": "oauth2-client-credentials",
            "authorizationServer": {"discovery": "none", "tokenEndpoint": "https://as.example.org/token"},
            "client": {"clientId": "gw", "secret": {"name": "as", "field": "clientSecret"}},
            "scopes": ["mcp:tools"]}));
        validate_auth(&policy(), "spec.auth", McpTransport::StreamableHttp, &ok).unwrap();
        // SSRF: Token-Endpunkt auf private Adresse.
        let ssrf = auth(json!({"method": "oauth2-client-credentials",
            "authorizationServer": {"discovery": "none", "tokenEndpoint": "https://127.0.0.1/token"},
            "client": {"clientId": "gw", "secret": {"name": "as"}}}));
        assert!(validate_auth(&policy(), "a", McpTransport::StreamableHttp, &ssrf).is_err());
        let dcr = auth(json!({"method": "oauth2-client-credentials",
            "authorizationServer": {"discovery": "issuer", "issuer": "https://as.example.org"},
            "client": {"clientId": "gw", "registration": "dcr", "auth": "none"}}));
        assert!(
            validate_auth(&policy(), "a", McpTransport::StreamableHttp, &dcr)
                .unwrap_err()
                .contains("Stufe 4")
        );
        let both = auth(json!({"method": "oauth2-client-credentials",
            "entra": {"credential": "clientSecret", "tenantId": "t", "clientId": "c",
                "secret": {"name": "s"}},
            "client": {"clientId": "gw", "auth": "none"}}));
        assert!(validate_auth(&policy(), "a", McpTransport::StreamableHttp, &both).is_err());
        let entra = auth(json!({"method": "oauth2-client-credentials",
            "entra": {"credential": "federatedManagedIdentity", "tenantId": "t", "clientId": "c",
                "managedIdentityClientId": "mi"},
            "scopes": ["api://app/.default"]}));
        validate_auth(&policy(), "a", McpTransport::StreamableHttp, &entra).unwrap();
        assert_eq!(ambient_scope(&entra), Some("api://app/.default"));
        let no_mi = auth(json!({"method": "oauth2-client-credentials",
            "entra": {"credential": "federatedManagedIdentity", "tenantId": "t", "clientId": "c"},
            "scopes": ["api://app/.default"]}));
        assert!(validate_auth(&policy(), "a", McpTransport::StreamableHttp, &no_mi).is_err());
    }

    #[test]
    fn token_targets() {
        let targets = vec![McpTokenTarget {
            scope_prefix: "api://11111111-2222/".into(),
            hosts: vec![
                "mcp.intern.example.org".into(),
                "*.graph.example.org".into(),
            ],
        }];
        let mi = auth(json!({"method": "entra-managed-identity",
            "scope": "api://11111111-2222/.default"}));
        check_token_target(
            &targets,
            "spec.auth",
            "https://mcp.intern.example.org/mcp",
            &mi,
        )
        .unwrap();
        assert!(
            check_token_target(&targets, "spec.auth", "https://evil.example.org/mcp", &mi).is_err()
        );
        assert!(scope_allowed(
            &targets,
            "api://11111111-2222/x",
            "a.graph.example.org"
        ));
        assert!(!scope_allowed(
            &targets,
            "api://11111111-2222/x",
            "graph.example.org"
        ));
        let arm = auth(json!({"method": "entra-managed-identity",
            "scope": "https://management.azure.com/.default"}));
        assert!(
            check_token_target(&targets, "x", "https://mcp.intern.example.org/", &arm).is_err()
        );
        assert!(check_token_target(&[], "x", "https://mcp.intern.example.org/", &mi).is_err());
        let st = auth(json!({"method": "static", "secret": {"name": "s"}}));
        check_token_target(&[], "x", "https://a.example.org/", &st).unwrap();
    }

    #[test]
    fn entra_obo_rules_and_token_targets() {
        let ok = json!({"method": "entra-obo", "issuer": "entra-prod",
            "entra": {"credential": "clientSecret", "tenantId": "t", "clientId": "gw",
                "secret": {"name": "gw", "field": "clientSecret"}},
            "scopes": ["https://graph.microsoft.com/Mail.Read", "https://graph.microsoft.com/User.Read"]});
        let a = auth(ok.clone());
        validate_auth(&policy(), "spec.auth", McpTransport::StreamableHttp, &a).unwrap();
        assert_eq!(target_scopes(&a).len(), 2);
        let targets = vec![McpTokenTarget {
            scope_prefix: "https://graph.microsoft.com/".into(),
            hosts: vec!["graph.microsoft.com".into()],
        }];
        check_token_target(&targets, "spec.auth", "https://graph.microsoft.com/mcp", &a).unwrap();
        // Graph-Token des Nutzers an einen fremden Host: abgelehnt.
        assert!(
            check_token_target(&targets, "spec.auth", "https://evil.example.org/mcp", &a)
                .unwrap_err()
                .contains("token_targets")
        );
        assert!(check_token_target(&[], "x", "https://graph.microsoft.com/mcp", &a).is_err());
        let bad = |patch: serde_json::Value| {
            let mut v = ok.clone();
            for (k, val) in patch.as_object().unwrap() {
                v[k] = val.clone();
            }
            validate_auth(
                &policy(),
                "spec.auth",
                McpTransport::StreamableHttp,
                &auth(v),
            )
            .unwrap_err()
        };
        assert!(bad(json!({"scopes": []})).contains("scopes"));
        assert!(bad(json!({"scopes": ["offline_access"]})).contains("offline_access"));
        assert!(bad(json!({"fallback": "oauth2-user:graph"})).contains("Stufe 4"));
        assert!(bad(json!({"fallback": "irgendwas"})).contains("fallback"));
        assert!(bad(json!({"issuer": "Böse Name"})).contains("issuer"));
        assert!(
            bad(
                json!({"entra": {"credential": "clientSecret", "tenantId": "t",
                "secret": {"name": "gw"}}})
            )
            .contains("clientId")
        );
        let none = auth(
            json!({"method": "entra-obo", "issuer": "e", "fallback": "none",
            "entra": {"credential": "federatedManagedIdentity", "tenantId": "t", "clientId": "gw",
                "managedIdentityClientId": "mi"},
            "scopes": ["api://m365/.default"]}),
        );
        validate_auth(&policy(), "a", McpTransport::StreamableHttp, &none).unwrap();
        assert!(none.uses_ambient_identity());
        assert!(
            validate_auth(&policy(), "a", McpTransport::Stdio, &none).is_err(),
            "nur HTTP"
        );
    }

    #[test]
    fn bindings_and_secret_fields() {
        let b: McpCredentialBindingSpec = serde_json::from_value(json!({
            "server": "gh", "subject": {"level": "team", "target": "platform"}, "profile": "ci"
        }))
        .unwrap();
        validate_binding(&b).unwrap();
        let s = server(json!({"url": "https://mcp.example.org/mcp",
            "authProfiles": {"ci": {"method": "static", "secret": {"name": "ci"}}}}));
        validate_binding_for_server(&policy(), &b, &s).unwrap();
        let mut other = b.clone();
        other.profile = Some("nope".into());
        assert!(validate_binding_for_server(&policy(), &other, &s).is_err());
        let mut global = b.clone();
        global.subject = Scope::global();
        assert!(validate_binding(&global).is_err());
        let mut none = b.clone();
        none.profile = None;
        assert!(validate_binding(&none).is_err());
        let fields = |n: &str| (n == "ci").then(|| vec!["value".to_owned()]);
        check_server_secret_fields(&s, &fields).unwrap();
        let s2 = server(json!({"url": "https://mcp.example.org/mcp",
            "auth": {"method": "static", "secret": {"name": "ci", "field": "token"}}}));
        assert!(check_server_secret_fields(&s2, &fields).is_err());
        let ci = s.profile("ci").unwrap();
        assert!(assignable(ci, &b.subject));
    }
}
