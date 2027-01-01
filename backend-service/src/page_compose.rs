//! apiary-dashboard#578 (PR 9): pages whose server function used to make
//! several backend requests and count over their answers in the dashboard.
//! Each endpoint here is one page's whole read: it runs the reads the page
//! needs side by side, through the same handlers that serve them one by one
//! (so visibility, scrubbing and shapes are theirs), and does the counting
//! the dashboard did. The dashboard calls one endpoint and maps the answer.
//!
//! A part that fails fails the page with that part's status, as one failed
//! read failed the dashboard's page: a panel of defaults (a settings
//! document at revision 0, an empty list) would read as real data. A part
//! that answers 404 (nothing there) is `null`.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::trust::{ActorBinding, Role, VerifiedActor};
use crate::AppState;

type Answer = Result<Json<Value>, (StatusCode, String)>;

/// The largest body a composed part may have. The parts are pages and
/// documents the dashboard already reads whole; this only bounds a bug.
const PART_LIMIT: usize = 64 * 1024 * 1024;

type Part = Result<Value, (StatusCode, String)>;

/// One part's JSON body: `null` for a 404 (nothing there), the part's own
/// status and text for any other failure.
async fn part(name: &str, response: impl IntoResponse) -> Part {
    let response = response.into_response();
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(Value::Null);
    }
    let bytes = axum::body::to_bytes(response.into_body(), PART_LIMIT)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("{name}: {error}")))?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(500)]).into_owned();
        return Err((status, format!("{name}: {text}")));
    }
    Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Whether the request carries a verified administrator: the same test the
/// admin-only reads pass (`trust::admin_read_refusal`). An admin-only part
/// is left out (`null`) for anyone else.
fn is_admin(actor: &Option<Extension<VerifiedActor>>) -> bool {
    actor
        .as_ref()
        .is_some_and(|Extension(actor)| actor.role == Role::Admin)
}

/// A query struct built from fixed values, for calling a handler directly.
fn query<T: serde::de::DeserializeOwned>(value: Value) -> Query<T> {
    Query(serde_json::from_value(value).expect("a fixed handler query deserializes"))
}

/// `[{key, count}]` from a terms aggregation.
fn buckets(aggregations: &Value, name: &str) -> Value {
    Value::Array(
        aggregations[name]["buckets"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|bucket| {
                let key = match &bucket["key"] {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                json!({"key": key, "count": bucket["doc_count"].as_u64().unwrap_or(0)})
            })
            .collect(),
    )
}

/// The last 24 hours of one store index: the exact total and the top values
/// of each `(name, field, size, missing)` as `[{key, count}]`, counted by
/// Elasticsearch over the whole window (the dashboard counted the first 500
/// rows). `missing` counts documents without the field under that key.
async fn day_counts(
    state: &AppState,
    index: &str,
    terms: &[(&str, &str, u64, Option<&str>)],
) -> Part {
    let mut aggs = serde_json::Map::new();
    for (name, field, size, missing) in terms {
        let mut agg = json!({"field": field, "size": size});
        if let Some(missing) = missing {
            agg["missing"] = json!(missing);
        }
        aggs.insert((*name).to_string(), json!({"terms": agg}));
    }
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}},
        "aggs": aggs,
    });
    match state.es.search_index(&[index], body).await {
        Ok(result) => {
            let mut out = json!({"total": result["hits"]["total"]["value"].as_u64().unwrap_or(0)});
            for (name, ..) in terms {
                out[*name] = buckets(&result["aggregations"], name);
            }
            Ok(out)
        }
        Err(error) => Err((
            StatusCode::BAD_GATEWAY,
            format!("{index} 24-hour counts: {error}"),
        )),
    }
}

// ---- Settings --------------------------------------------------------------

#[derive(Deserialize)]
pub struct SettingsPageQuery {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub parts: String,
}

/// The parts of the settings page, by their name in the answer.
const SETTINGS_PARTS: [&str; 9] = ["config", "users", "history", "audit", "services", "reporter", "storage", "templates", "preferences"];

/// Which parts `?parts=` asks for; none named is all of them, as callers from
/// before the selector get it.
fn settings_parts(asked: &str) -> Result<Vec<&str>, (StatusCode, String)> {
    let names: Vec<&str> = asked.split(',').map(str::trim).filter(|name| !name.is_empty()).collect();
    if names.is_empty() {
        return Ok(SETTINGS_PARTS.to_vec());
    }
    if names.iter().any(|name| !SETTINGS_PARTS.contains(name)) {
        return Err((StatusCode::BAD_REQUEST, format!("parts: {}", SETTINGS_PARTS.join(", "))));
    }
    Ok(names)
}

#[utoipa::path(
    get,
    path = "/api/v1/settings/page",
    summary = "The settings dialog in one read (apiary-dashboard#578).",
    params(
        ("subject" = inline(Option<String>), Query, description = "OIDC subject of the signed-in operator, for their stored preferences. Empty: no preferences part."),
        ("username" = inline(Option<String>), Query, description = "Operator name, as GET /api/v1/preferences takes it."),
        ("role" = inline(Option<String>), Query, description = "Operator role, as GET /api/v1/preferences takes it."),
        ("parts" = inline(Option<String>), Query, description = "Comma-separated names of the parts to read (APIARY#4683). A part that is not asked for is not read and not in the answer, so it cannot fail it. Empty: all nine."),
    ),
    responses(
        (status = 200, description = "{config, users, history (administrators only, else null), audit (newest 100), services, reporter, storage, templates, preferences ({preferences, revision}, or null without a subject)}: the bodies of GET /api/v1/config, /users, /config/history, /audit, /services, /reporter-stats, /settings/storage, /reports/templates and /preferences.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "The subject names an actor the request's assertion does not.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn settings_page(
    State(state): State<AppState>,
    actor: Option<Extension<VerifiedActor>>,
    binding: ActorBinding,
    Query(q): Query<SettingsPageQuery>,
) -> Answer {
    let parts = settings_parts(&q.parts)?;
    let admin = is_admin(&actor);
    let preferences = async {
        if q.subject.trim().is_empty() {
            return Ok(Value::Null);
        }
        let query = query(json!({"subject": q.subject, "username": q.username, "role": q.role}));
        part(
            "preferences",
            crate::preferences::get(State(state.clone()), binding.clone(), query).await,
        )
        .await
    };
    let read = |name: &'static str| {
        let (state, actor) = (state.clone(), actor.clone());
        async move {
            let s = State(state);
            match name {
                "config" => part(name, crate::config::get_config(s, actor).await).await,
                "users" => part(name, crate::config::users(s).await).await,
                "history" if admin => part("config history", crate::config::history(s).await).await,
                "audit" => part(name, crate::audit::list(s, query(json!({"limit": 100}))).await).await,
                "services" => part(name, crate::services_control::list(s).await).await,
                "reporter" => part(name, crate::reporter_stats::stats(s).await).await,
                "storage" => part(name, crate::health::storage(s).await).await,
                "templates" => part(name, crate::reports_api::templates().await).await,
                _ => Ok(Value::Null),
            }
        }
    };
    let wanted = |name: &str| parts.contains(&name);
    let (others, preferences) = tokio::join!(
        futures::future::join_all(SETTINGS_PARTS.into_iter().filter(|name| *name != "preferences" && wanted(name)).map(|name| async move { (name, read(name).await) })),
        async {
            if wanted("preferences") {
                Some(preferences.await)
            } else {
                None
            }
        },
    );
    let mut answer = serde_json::Map::new();
    for (name, value) in others {
        answer.insert(name.to_string(), value?);
    }
    if let Some(value) = preferences {
        answer.insert("preferences".to_string(), value?);
    }
    Ok(Json(Value::Object(answer)))
}

// ---- Network campaigns -----------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/campaigns/page",
    summary = "The campaigns page in one read (apiary-dashboard#578).",
    responses(
        (status = 200, description = "{campaigns: the first 100 of GET /api/v1/campaigns, cred_reuse: GET /api/v1/cred-reuse (administrators only, else null)}.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn campaigns_page(
    State(state): State<AppState>,
    actor: Option<Extension<VerifiedActor>>,
) -> Answer {
    let admin = is_admin(&actor);
    let (campaigns, cred_reuse) = tokio::join!(
        async {
            part(
                "campaigns",
                crate::stores::campaigns(
                    State(state.clone()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            )
            .await
        },
        async {
            if admin {
                part(
                    "cred-reuse",
                    crate::correlations::cred_reuse(State(state.clone())).await,
                )
                .await
            } else {
                Ok(Value::Null)
            }
        },
    );
    Ok(Json(
        json!({"campaigns": campaigns?, "cred_reuse": cred_reuse?}),
    ))
}

// ---- Auth events -----------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/auth-events/page",
    summary = "The identity-provider failures page in one read (apiary-dashboard#578).",
    responses(
        (status = 200, description = "{page: the newest 100 of GET /api/v1/store/auth-events, day: {total, by_client: [{key, count}] (top 10, a missing client as \"\"), top_sources: [{key, count}] (top 10)} over the last 24 hours, counted over the whole window}.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn auth_events_page(State(state): State<AppState>) -> Answer {
    let (page, day) = tokio::join!(
        async {
            part(
                "auth-events",
                crate::stores::generic(
                    State(state.clone()),
                    Path("auth-events".to_string()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            )
            .await
        },
        day_counts(
            &state,
            "auth-failure-events",
            &[
                ("by_client", "client_id", 10, Some("")),
                ("top_sources", "ip_address", 10, None)
            ]
        ),
    );
    Ok(Json(json!({"page": page?, "day": day?})))
}

// ---- One ML anomaly --------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/ml-anomalies/{id}/page",
    summary = "One ML anomaly's page in one read (apiary-dashboard#578).",
    params(("id" = inline(String), Path, description = "The ml-anomalies document id.")),
    responses(
        (status = 200, description = "{row: the ml-anomalies document with its `_doc_id`, acks: GET /api/v1/ml-anomalies/acks, event: GET /api/v1/event/{source_event_id} (null without one)}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such anomaly.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ml_anomaly_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let (status, Json(mut row)) = crate::entity_details::store_detail(
        State(state.clone()),
        Path(("ml-anomalies".to_string(), id.clone())),
    )
    .await?;
    if status == StatusCode::NOT_FOUND || row.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    row["_doc_id"] = json!(id);
    let source_event = row["source_event_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    let (acks, event) = tokio::join!(
        async {
            part(
                "acks",
                crate::detail::ml_anomaly_acks(State(state.clone())).await,
            )
            .await
        },
        async {
            match source_event {
                Some(event) => {
                    part(
                        "event",
                        crate::event_page::get(State(state.clone()), Path(event)).await,
                    )
                    .await
                }
                None => Ok(Value::Null),
            }
        },
    );
    Ok((
        StatusCode::OK,
        Json(json!({"row": row, "acks": acks?, "event": event?})),
    ))
}

// ---- One recording ---------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/recordings/{shasum}/page",
    summary = "One recording's replay page in one read (apiary-dashboard#578).",
    params(("shasum" = inline(String), Path, description = "The recording's SHA-256.")),
    responses(
        (status = 200, description = "{replay: GET /api/v1/recordings/{shasum} (null when there is none), sessions: the rows of the newest 100 recordings that carry this shasum (one recording is shared by every session that produced the same bytes)}.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn recording_page(State(state): State<AppState>, Path(shasum): Path<String>) -> Answer {
    let (replay, page) = tokio::join!(
        async {
            part(
                "replay",
                crate::replay::replay(State(state.clone()), Path(shasum.clone())).await,
            )
            .await
        },
        async {
            part(
                "recordings",
                crate::stores::recordings(
                    State(state.clone()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            )
            .await
        },
    );
    Ok(Json(
        json!({"replay": replay?, "sessions": sessions_of(&page?, &shasum)}),
    ))
}

/// The recordings page rows that carry `shasum`.
fn sessions_of(page: &Value, shasum: &str) -> Value {
    Value::Array(
        page["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| row["shasum"].as_str() == Some(shasum))
            .cloned()
            .collect(),
    )
}

// ---- One network campaign --------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/campaigns/{id}/page",
    summary = "One network campaign's page in one read (apiary-dashboard#578).",
    params(("id" = inline(String), Path, description = "The campaigns-v1 document id.")),
    responses(
        (status = 200, description = "{campaign: the campaigns-v1 document, events: the correlated event rows of its block (GET /api/v1/investigate/cidr/{cidr} records), correlation: {total, tunnel_connections, tunnel_os_guesses, sensors, sensors_total}, group: {members, first, last, countries, networks, ports, credentials, commands, payloads} folded from those rows, shared: the signals two or more member addresses share}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such campaign.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn campaign_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let campaign = part(
        "campaign",
        crate::entity_details::campaign(State(state.clone()), Path(id)).await,
    )
    .await?;
    if campaign.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    let cidr = campaign["cidr"].as_str().unwrap_or_default().to_string();
    let wire = if cidr.is_empty() {
        Value::Null
    } else {
        part(
            "correlation",
            crate::investigate::cidr(State(state.clone()), Path(cidr)).await,
        )
        .await?
    };
    let correlation = &wire["correlation"];
    let events: Vec<Value> = correlation["records"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    Ok((
        StatusCode::OK,
        Json(json!({
            "campaign": campaign,
            "correlation": {
                "total": correlation["total"].as_u64().unwrap_or(0),
                "tunnel_connections": correlation["tunnel_connections"].as_u64().unwrap_or(0),
                "tunnel_os_guesses": correlation["tunnel_os_guesses"].as_array().cloned().unwrap_or_default(),
                "sensors": count_rows_of(&correlation["sensors"]),
                "sensors_total": correlation["sensors_total"].as_u64().unwrap_or_else(|| correlation["sensors"].as_array().map_or(0, |rows| rows.len() as u64)),
            },
            "group": crate::source_group::fold(&events),
            "shared": crate::source_group::shared_signals(&events),
            "events": events,
        })),
    ))
}

/// `[{key, count}]` → `[{id, label, count}]`.
fn count_rows_of(rows: &Value) -> Value {
    Value::Array(
        rows.as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let key = match &row["key"] {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                json!({"id": key, "label": key, "count": row["count"].as_u64().unwrap_or(0)})
            })
            .collect(),
    )
}

// ---- One payload's delivery --------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{id}/delivery/page",
    summary = "One payload's delivery tab in one read (apiary-dashboard#578).",
    params(("id" = inline(String), Path, description = "Payload SHA-256.")),
    responses(
        (status = 200, description = "{events: the newest 100 event rows carrying the hash over the last 365 days (GET /api/v1/events?shasum=&since=365d), sessions: [{id, srcIp, sensors, first, last, events, logins?, commands?, downloads?}], sources: [{id, label, count}]}. Sessions and sources are the delivery aggregation's (GET /api/v1/payloads/{id}/delivery) when it has the hash, else folded from the rows.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn payload_delivery_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Answer {
    let names = crate::entity_details::file_names(&state, &id)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?
        .all;
    let window =
        query(json!({"offset": 0, "size": 100, "shasum": names.join(","), "since": "365d"}));
    let (delivery, page) = tokio::join!(
        async {
            part(
                "delivery",
                crate::entity_details::payload_delivery(State(state.clone()), Path(id.clone()))
                    .await,
            )
            .await
        },
        async {
            part(
                "events",
                crate::events::list(State(state.clone()), window).await,
            )
            .await
        },
    );
    let (delivery, page) = (delivery?, page?);
    let events: Vec<Value> = page["rows"].as_array().cloned().unwrap_or_default();
    let (sessions, sources) = if delivery.is_null() {
        (
            crate::source_group::session_summaries(&events),
            crate::source_group::source_counts(&events),
        )
    } else {
        let buckets = delivery["sessions"].as_array().cloned().unwrap_or_default();
        let sources = count_rows_of(&delivery["sources"]);
        let sources = Value::Array(
            sources
                .as_array()
                .into_iter()
                .flatten()
                .filter(|row| row["id"] != "")
                .cloned()
                .collect(),
        );
        (
            crate::source_group::session_buckets(&buckets, &events),
            sources,
        )
    };
    Ok(Json(
        json!({"events": events, "sessions": sessions, "sources": sources}),
    ))
}

// ---- One attacker identity, one autonomous system ----------------------------

/// The most member addresses a group profiles and reads events for.
const MEMBER_LIMIT: usize = 50;

/// How many values of each indicator list the identity page carries at once;
/// the full lists are paged separately.
const INDICATOR_PREVIEW: usize = 25;

const INDICATOR_LISTS: [&str; 4] = ["fingerprints", "payloads", "credentials", "sensors"];

/// Cuts each indicator list of an identity to its preview and writes the full
/// sizes to `indicator_counts`.
fn preview_indicators(identity: &mut Value) {
    let mut counts = serde_json::Map::new();
    for list in INDICATOR_LISTS {
        let size = identity[list].as_array().map_or(0, Vec::len);
        counts.insert(list.to_string(), json!(size));
        if let Some(values) = identity[list].as_array_mut() {
            values.truncate(INDICATOR_PREVIEW);
        }
    }
    identity["indicator_counts"] = Value::Object(counts);
}

/// The members of an identity or an AS: the profile of each address, the
/// newest events `filter` names over 365 days, and what is folded from them.
/// `total` is the events read's own count.
async fn members_page(
    state: &AppState,
    ips: &[String],
    filter: (&str, String),
) -> Result<(Value, Vec<Value>, u64), (StatusCode, String)> {
    let mut window = json!({"offset": 0, "size": 100, "since": "365d"});
    window[filter.0] = json!(filter.1);
    let (page, members) = tokio::join!(
        async {
            part(
                "events",
                crate::events::list(State(state.clone()), query(window)).await,
            )
            .await
        },
        crate::aggregates::profiles(state, ips),
    );
    let page = page?;
    let members = members?;
    let events: Vec<Value> = page["rows"].as_array().cloned().unwrap_or_default();
    let total = page["total"].as_u64().unwrap_or(0);
    let mut group = crate::source_group::fold(&events);
    group["networks"] = crate::source_group::networks(members.iter().map(|row| row.ip.as_str()));
    group["sensors"] = crate::source_group::sensors(&events);
    group["members"] = serde_json::to_value(members)
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("members: {error}")))?;
    Ok((group, events, total))
}

#[utoipa::path(
    get,
    path = "/api/v1/investigate/identity/{id}/page",
    summary = "One attacker identity's page in one read (apiary-dashboard#644).",
    params(("id" = inline(String), Path, description = "The attackers-v1 document id.")),
    responses(
        (status = 200, description = "{identity: the attackers-v1 document with fingerprints, payloads, credentials and sensors cut to their first 25 and indicator_counts giving the full sizes, events: the newest 100 event rows of its first 50 addresses over 365 days, total: how many there are, group: {members (each address's source profile), first, last, countries, networks, ports, credentials, commands, payloads, sensors}, shared: the signals two or more member addresses share}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn identity_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let mut identity = part(
        "identity",
        crate::entity_details::identity(State(state.clone()), Path(id)).await,
    )
    .await?;
    if identity.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    let ips: Vec<String> = identity["ips"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(MEMBER_LIMIT)
        .map(str::to_string)
        .collect();
    // An identity with no address has no events to read: an empty group.
    let (group, events, total) = if ips.is_empty() {
        let mut group = crate::source_group::fold(&[]);
        group["sensors"] = json!([]);
        (group, Vec::new(), 0)
    } else {
        members_page(&state, &ips, ("ips", ips.join(","))).await?
    };
    let shared = crate::source_group::shared_signals(&events);
    // Before the cut, not only on the way out: a viewer's credential pairs
    // fold to their accounts, so the count and the preview must too.
    if crate::credential_view::accounts_only() {
        crate::credential_view::strip_secrets(&mut identity);
    }
    preview_indicators(&mut identity);
    Ok((
        StatusCode::OK,
        Json(json!({"identity": identity, "events": events, "total": total, "group": group, "shared": shared})),
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/investigate/asn/{id}/page",
    summary = "One autonomous system's page in one read (apiary-dashboard#644).",
    params(("id" = inline(String), Path, description = "AS number, with or without the AS prefix.")),
    responses(
        (status = 200, description = "{asn: \"AS<number>\", organization, events: the newest 100 event rows of the AS over 365 days, total: all events of the AS, group: {members (the profiles of its top 50 addresses), first, last (over every event of the AS), countries, networks, ports, credentials, commands, payloads, sensors}}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Not an AS number.", body = String, content_type = "text/plain"),
        (status = 404, description = "No events from this ASN.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn asn_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let asn = part(
        "asn",
        crate::entity_details::asn(State(state.clone()), Path(id)).await,
    )
    .await?;
    if asn.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    let number = asn["asn"].as_i64().unwrap_or(0);
    let ips: Vec<String> = asn["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["key"].as_str())
        .filter(|ip| !ip.is_empty())
        .take(MEMBER_LIMIT)
        .map(str::to_string)
        .collect();
    let (mut group, events, _) =
        members_page(&state, &ips, ("asn", number.to_string())).await?;
    for bound in ["first", "last"] {
        if asn[bound].as_str().is_some_and(|value| !value.is_empty()) {
            group[bound] = asn[bound].clone();
        }
    }
    Ok((
        StatusCode::OK,
        Json(json!({
            "asn": format!("AS{number}"),
            "organization": asn["organization"],
            "events": events,
            "total": asn["events"],
            "group": group,
        })),
    ))
}

// ---- One source address ------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/investigate/ip/{ip}/page",
    summary = "One source address's profile in one read (apiary-dashboard#578).",
    params(("ip" = inline(String), Path, description = "The source address.")),
    responses(
        (status = 200, description = "{profile: GET /api/v1/investigate/ip/{ip}, block: GET /api/v1/ip-block/{ip} (null when it has none), attacker_id: the id of the attacker identity holding the address (null when none)}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "Nothing is known about the address.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ip_page(
    State(state): State<AppState>,
    Path(ip): Path<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let (profile, block, attackers) = tokio::join!(
        async {
            part(
                "profile",
                crate::investigate::ip(State(state.clone()), Path(ip.clone())).await,
            )
            .await
        },
        async {
            part(
                "block",
                crate::ip_block::get_block(State(state.clone()), Path(ip.clone())).await,
            )
            .await
        },
        async {
            part(
                "attackers",
                crate::stores::attackers(
                    State(state.clone()),
                    query(json!({"offset": 0, "size": 100, "ip": ip})),
                )
                .await,
            )
            .await
        },
    );
    let profile = profile?;
    if profile.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    let attacker_id = attackers?["rows"][0]["id"].clone();
    Ok((
        StatusCode::OK,
        Json(json!({"profile": profile, "block": block?, "attacker_id": attacker_id})),
    ))
}

// ---- One sensor ----------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/sensors/{sensor}/page",
    summary = "One sensor's page in one read (apiary-dashboard#578).",
    params(
        ("sensor" = inline(String), Path, description = "The sensor name."),
        ("view" = inline(Option<String>), Query, description = "summary omits event history. The default retains the latest 200 events."),
    ),
    responses(
        (status = 200, description = "{overview: GET /api/v1/sensors/{sensor}/overview, events: GET /api/v1/sensors/{sensor}/events?limit=200, feed_state: this sensor's state in GET /api/v1/source-health (null when it has none), exposure: this sensor's row in GET /api/v1/topology (null when it has none), feed: that source-health row as the page shows it ({sensor, state: fresh|delayed|stale|silent, documents, lastSeen}, null when none), exposure_view: this sensor's row of the topology page's `view` (null when none), about: {kind, what, protocols, ports, ingress} and reading: {what, nameLabel?, columns: [{header, field, mono?, badge?}], artefacts: [{label, field}]} from the sensor's add-on manifest, sensors: every sensor name of GET /api/v1/sensors/catalog, busiest first}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such sensor.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn sensor_page(
    State(state): State<AppState>,
    Path(sensor): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let summary = params.get("view").is_some_and(|view| view == "summary");
    let (overview, events, health, topology, catalog) = tokio::join!(
        async {
            part(
                "overview",
                crate::sensors::overview(State(state.clone()), Path(sensor.clone())).await,
            )
            .await
        },
        async {
            if summary {
                return Ok(None);
            }
            let limit = Query(std::collections::HashMap::from([("limit".into(), "200".into())]));
            part(
                "events",
                crate::sensors::events(State(state.clone()), Path(sensor.clone()), limit).await,
            )
            .await
            .map(Some)
        },
        async {
            part(
                "source health",
                crate::health::source_health(State(state.clone()), None).await,
            )
            .await
        },
        async { part("topology", crate::topology::topology().await).await },
        async {
            part(
                "sensor catalog",
                crate::sensors::catalog(State(state.clone())).await,
            )
            .await
        },
    );
    let overview = overview?;
    if overview.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    let of_sensor = |doc: &Value| -> Value {
        doc["sensors"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["sensor"].as_str() == Some(sensor.as_str()))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let health = health?;
    let topology = topology?;
    let feed = of_sensor(&health);
    // apiary-dashboard#578: the rows the dashboard used to find itself in
    // three more reads (catalog, source health, topology), page-shaped.
    let view = topology_view(&topology, &health, &Value::Null);
    let sensors: Vec<Value> = catalog?["sensors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["sensor"].as_str().map(|name| json!(name)))
        .collect();
    let mut page = json!({
        "overview": overview,
        "feed_state": feed["state"].clone(),
        "exposure": of_sensor(&topology),
        "feed": if feed.is_null() { Value::Null } else { feed_row(&feed) },
        "exposure_view": of_sensor(&view),
        "about": crate::sensor_catalog::about(&sensor),
        "reading": crate::sensor_catalog::reading(&sensor),
        "sensors": sensors,
    });
    if let Some(events) = events? {
        page["events"] = events;
    }
    Ok((StatusCode::OK, Json(page)))
}

// ---- Topology ------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/topology/page",
    summary = "The topology page in one read (apiary-dashboard#578).",
    responses(
        (status = 200, description = "{view: the page as drawn: {flow: {nodes: [{name}], links: [{source, target, value: 1}] (node indices)}, sensors: [{sensor, ingress (traefik, portbridge, tunnel-only, direct or proxy only), hostnames, ports: [{proto: tcp|udp, public, host}], rawIndex, feed: fresh|delayed|stale|silent}], stacks: [{stack, containers: [{name, state: running|restarting|exited|unknown, exitCode? (an exited container's)}]}]}}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "A part failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn topology_page(State(state): State<AppState>) -> Answer {
    let (shape, health, services) = tokio::join!(
        async { part("topology", crate::topology::topology().await).await },
        async {
            part(
                "source health",
                crate::health::source_health(State(state.clone()), None).await,
            )
            .await
        },
        async {
            part(
                "services",
                crate::services_control::list(State(state.clone())).await,
            )
            .await
        },
    );
    // The parts stay here: the page draws the view, and the service list is
    // the administration's.
    let view = topology_view(&shape?, &health?, &services?);
    Ok(Json(json!({"view": view})))
}

/// A source-health sensor state as the page names it.
fn feed_state(state: &str) -> &'static str {
    match state {
        "ACTIVE" => "fresh",
        "QUIET" => "delayed",
        "STALE" => "stale",
        _ => "silent",
    }
}

/// One source-health sensor row as the page shows it.
fn feed_row(row: &Value) -> Value {
    json!({
        "sensor": row["sensor"],
        "state": feed_state(row["state"].as_str().unwrap_or("")),
        "documents": row["documents"].as_u64().unwrap_or(0),
        "lastSeen": row["last_seen"].as_str().unwrap_or(""),
    })
}

/// The ingress kinds the topology page draws; any other is left out.
const INGRESS: &[&str] = &["traefik", "portbridge", "tunnel-only", "direct", "proxy"];

/// A Docker status as one of the page's four container states.
fn container_state(state: &str) -> &'static str {
    match state {
        "running" => "running",
        "exited" => "exited",
        "restarting" => "restarting",
        _ => "unknown",
    }
}

/// The topology page as the dashboard draws it (apiary-dashboard#578, which
/// joined these three reads itself): the flow's links by node index, each
/// sensor's known ingress kinds, ports and feed state (from source health,
/// `silent` when it has no row), and each stack's containers with their
/// live state (from the services list, `unknown` outside it) and an exited
/// container's exit code.
fn topology_view(shape: &Value, health: &Value, services: &Value) -> Value {
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let nodes = list(&shape["flow"]["nodes"]);
    let index: std::collections::HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .filter_map(|(at, node)| node["name"].as_str().map(|name| (name, at)))
        .collect();
    let at = |value: &Value| value.as_str().and_then(|name| index.get(name)).copied().unwrap_or(0);
    let feeds: std::collections::HashMap<String, &'static str> = list(&health["sensors"])
        .iter()
        .filter_map(|row| row["sensor"].as_str().map(|sensor| (sensor.to_string(), feed_state(row["state"].as_str().unwrap_or("")))))
        .collect();
    let running = list(&services["services"]);
    let service = |name: &str| running.iter().find(|row| row["name"].as_str() == Some(name));
    json!({
        "flow": {
            "nodes": nodes.iter().map(|node| json!({"name": node["name"]})).collect::<Vec<_>>(),
            "links": list(&shape["flow"]["links"]).iter().map(|link| json!({"source": at(&link["source"]), "target": at(&link["target"]), "value": 1})).collect::<Vec<_>>(),
        },
        "sensors": list(&shape["sensors"]).iter().map(|row| {
            let sensor = row["sensor"].as_str().unwrap_or("");
            json!({
                "sensor": sensor,
                "ingress": list(&row["ingress"]).into_iter().filter(|kind| kind.as_str().is_some_and(|kind| INGRESS.contains(&kind))).collect::<Vec<_>>(),
                "hostnames": row["hostnames"],
                "ports": list(&row["ports"]).iter().map(|port| json!({
                    "proto": if port["proto"].as_str() == Some("udp") { "udp" } else { "tcp" },
                    "public": port["public"],
                    "host": port["host"],
                })).collect::<Vec<_>>(),
                "rawIndex": row["rawIndex"],
                "feed": feeds.get(sensor).copied().unwrap_or("silent"),
            })
        }).collect::<Vec<_>>(),
        "stacks": list(&shape["stacks"]).iter().map(|stack| json!({
            "stack": stack["stack"],
            "containers": list(&stack["containers"]).iter().map(|container| {
                let name = container["name"].as_str().unwrap_or("");
                let found = service(name);
                let state = found.map(|row| container_state(row["state"].as_str().unwrap_or(""))).unwrap_or("unknown");
                let mut out = json!({"name": name, "state": state});
                if state == "exited" {
                    if let Some(code) = found.and_then(|row| row["exit_code"].as_i64()) {
                        out["exitCode"] = json!(code);
                    }
                }
                out
            }).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

// ---- ML anomalies ----------------------------------------------------------------

/// The severity scale the page shows; a stored value outside it reads as info.
const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];

#[utoipa::path(
    get,
    path = "/api/v1/ml-anomalies/page",
    summary = "The ML anomalies page in one read (apiary-dashboard#578).",
    responses(
        (status = 200, description = "{page: the newest 100 ml-anomalies documents, acks, stats, health: GET /api/v1/ml-health, scores: [{time, isolation_forest, lstm_ae, hbos}] (the GET /api/v1/charts/ml-anomaly-scores series, one row per instant, 0 where a model has no point), day: {total, by_severity (top 5, a value outside critical/high/medium/low/info counted as info), top_sources (top 10), event_types (top 10)} over the last 24 hours, counted over the whole window}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "A part failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ml_anomalies_page(State(state): State<AppState>) -> Answer {
    let (listing, health, scores, day) = tokio::join!(
        async {
            let page = part(
                "ml-anomalies",
                crate::stores::generic(
                    State(state.clone()),
                    Path("ml-anomalies".to_string()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            ).await?;
            let visible: Vec<_> = page["rows"].as_array().into_iter().flatten()
                .filter_map(|row| row["_doc_id"].as_str()).collect();
            let (stats, acks) = crate::detail::ml_decisions(&state, &visible).await
                .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
            Ok::<_, (StatusCode, String)>((page, acks, stats))
        },
        async {
            part(
                "ml-health",
                crate::ml_health::list(State(state.clone())).await,
            )
            .await
        },
        async {
            part(
                "scores",
                crate::charts::ml_anomaly_scores(State(state.clone())).await,
            )
            .await
        },
        day_counts(
            &state,
            "ml-anomalies",
            &[
                ("by_severity", "severity", 50, Some("")),
                ("top_sources", "src_ip", 10, None),
                ("event_types", "event_type", 10, None)
            ]
        ),
    );
    let (page, acks, stats) = listing?;
    let mut day = day?;
    day["by_severity"] = severity_counts(&day["by_severity"]);
    Ok(Json(json!({
        "page": page,
        "acks": acks,
        "stats": stats,
        "health": health?,
        "scores": score_rows(&scores?),
        "day": day,
    })))
}

/// Severity buckets folded onto the page's scale, most frequent first, top 5.
fn severity_counts(buckets: &Value) -> Value {
    let mut counts: Vec<(&str, u64)> = Vec::new();
    for bucket in buckets.as_array().into_iter().flatten() {
        let key = bucket["key"].as_str().unwrap_or("");
        let key = SEVERITIES
            .iter()
            .copied()
            .find(|s| *s == key)
            .unwrap_or("info");
        let count = bucket["count"].as_u64().unwrap_or(0);
        match counts.iter_mut().find(|(k, _)| *k == key) {
            Some(entry) => entry.1 += count,
            None => counts.push((key, count)),
        }
    }
    counts.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    Value::Array(
        counts
            .into_iter()
            .take(5)
            .map(|(key, count)| json!({"key": key, "count": count}))
            .collect(),
    )
}

/// The per-model score series, transposed: one row per instant (ascending),
/// a field per model the page names, 0 where a model has no point there. A
/// model outside the three has no column and is left out.
fn score_rows(series: &Value) -> Value {
    let mut rows: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();
    for model in series.as_array().into_iter().flatten() {
        let name = model["name"].as_str().unwrap_or("");
        for point in model["points"].as_array().into_iter().flatten() {
            let Some(time) = point["time"].as_str() else {
                continue;
            };
            let row = rows.entry(time.to_string()).or_insert_with(
                || json!({"time": time, "isolation_forest": 0, "lstm_ae": 0, "hbos": 0}),
            );
            if matches!(name, "isolation_forest" | "lstm_ae" | "hbos") {
                row[name] = point["value"].clone();
            }
        }
    }
    Value::Array(rows.into_values().collect())
}

// ---- Overview views -------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct ViewsQuery {
    #[serde(default)]
    view: String,
    #[serde(default)]
    section: String,
}

/// What one region of the drill-down views is drawn from (APIARY#4679).
/// Nothing outside its list is read, so a part that fails elsewhere cannot
/// take the region with it.
struct Needs {
    /// The dashboard aggregation's `?parts=`; `""` is every slice, `None` no read.
    dashboard: Option<&'static str>,
    payloads: bool,
    campaigns: bool,
    charts: &'static [&'static str],
}

const EVERY_CHART: &[&str] = &[
    "os-distribution",
    "tcp-stack-clusters",
    "ics-functions",
    "decoy-requests",
    "decoy-client-fingerprints",
    "ja4h-fingerprints",
    "ja4l-fingerprints",
    "ja4x-fingerprints",
    "tls-fingerprints",
    "ssh-fingerprints",
    "endlessh-held-histogram",
    "dionaea-cves",
    "ml-backlog",
    "netflow-bytes",
    "netflow-packets",
    "anomaly-trend",
];

/// The reads of one (view, section). No view is the whole answer, as callers
/// from before the selector get it; a blank section is the view's first one.
fn needs(view: &str, section: &str) -> Result<Needs, String> {
    let only = |dashboard, charts| Needs { dashboard, payloads: false, campaigns: false, charts };
    Ok(match (view, section) {
        ("", "") => Needs { dashboard: Some(""), payloads: true, campaigns: true, charts: EVERY_CHART },
        ("health", _) => only(Some("sensors,protocols"), &["ml-backlog"]),
        ("threats", "" | "who") => only(Some("top_ips,top_ports,countries,asns,providers"), &[]),
        ("threats", "traffic") => only(None, &["netflow-bytes", "netflow-packets", "anomaly-trend"]),
        // Its figures are a read of their own (`/api/v1/exploits`).
        ("threats", "exploits") => only(None, &[]),
        ("behavior", "" | "input") => only(Some("top_creds,top_commands,clients,top_paths"), &[]),
        ("behavior", "fingerprints") => only(
            Some("fingerprints"),
            &[
                "os-distribution",
                "tcp-stack-clusters",
                "tls-fingerprints",
                "ssh-fingerprints",
                "ja4h-fingerprints",
                "ja4l-fingerprints",
                "ja4x-fingerprints",
            ],
        ),
        ("behavior", "decoys") => only(None, &["decoy-requests", "decoy-client-fingerprints", "ics-functions", "endlessh-held-histogram"]),
        ("evidence", _) => Needs { dashboard: Some("alerts,alert_cats"), payloads: true, campaigns: true, charts: &[] },
        _ => return Err("view: health, threats (who, traffic, exploits), behavior (input, fingerprints, decoys) or evidence".into()),
    })
}

/// One chart by its route name.
async fn chart(state: &AppState, name: &'static str) -> Part {
    use crate::charts;
    let s = State(state.clone());
    match name {
        "os-distribution" => part(name, charts::os_distribution(s).await).await,
        "tcp-stack-clusters" => part(name, charts::tcp_stack_clusters(s).await).await,
        "ics-functions" => part(name, charts::ics_functions(s).await).await,
        "decoy-requests" => part(name, charts::decoy_requests(s).await).await,
        "decoy-client-fingerprints" => part(name, charts::decoy_client_fingerprints(s).await).await,
        "ja4h-fingerprints" => part(name, charts::ja4h_fingerprints(s).await).await,
        "ja4l-fingerprints" => part(name, charts::ja4l_fingerprints(s).await).await,
        "ja4x-fingerprints" => part(name, charts::ja4x_fingerprints(s).await).await,
        "tls-fingerprints" => part(name, charts::tls_fingerprints(s).await).await,
        "ssh-fingerprints" => part(name, charts::ssh_fingerprints(s).await).await,
        "endlessh-held-histogram" => part(name, charts::endlessh_histogram(s).await).await,
        "dionaea-cves" => part(name, charts::dionaea_cves(s).await).await,
        "ml-backlog" => part(name, charts::ml_backlog(s).await).await,
        "netflow-bytes" => part(name, charts::netflow_bytes(s).await).await,
        "netflow-packets" => part(name, charts::netflow_packets(s).await).await,
        "anomaly-trend" => part(name, charts::anomaly_trend(s).await).await,
        _ => Ok(Value::Null),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/overview/views",
    summary = "The overview's drill-down views, or one region of them (apiary-dashboard#578, APIARY#4679).",
    params(
        ("view" = inline(Option<String>), Query, description = "health, threats, behavior or evidence; absent is every part at once."),
        ("section" = inline(Option<String>), Query, description = "threats: who, traffic or exploits; behavior: input, fingerprints or decoys; blank is the first."),
    ),
    responses(
        (status = 200, description = "{dashboard: GET /api/v1/overview/dashboard, payloads: GET /api/v1/payloads?size=15&aggs=sources, campaigns: GET /api/v1/campaigns?size=15, charts: {<chart name>: GET /api/v1/charts/<chart name>}}. With a view, only what that region draws is read: the rest is null and `charts` holds its charts alone.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no such view or section.", body = String, content_type = "text/plain"),
        (status = 502, description = "A part failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn overview_views(State(state): State<AppState>, Query(selection): Query<ViewsQuery>) -> Answer {
    let needs = needs(&selection.view, &selection.section).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let s = || State(state.clone());
    let (dashboard, payloads, campaigns) = tokio::join!(
        async {
            let Some(parts) = needs.dashboard else { return Ok(Value::Null) };
            let slices = if parts.is_empty() { json!({}) } else { json!({"parts": parts}) };
            part("dashboard", crate::dashboard::dashboard(s(), query(slices)).await).await
        },
        async {
            if !needs.payloads {
                return Ok(Value::Null);
            }
            part(
                "payloads",
                crate::stores::payloads(s(), query(json!({"offset": 0, "size": 15, "aggs": "sources"})), query(json!({}))).await,
            )
            .await
        },
        async {
            if !needs.campaigns {
                return Ok(Value::Null);
            }
            part("campaigns", crate::stores::campaigns(s(), query(json!({"offset": 0, "size": 15}))).await).await
        },
    );
    let (dashboard, payloads, campaigns) = (dashboard?, payloads?, campaigns?);
    let mut charts = serde_json::Map::new();
    // Eight at a time, as before the selector.
    for names in needs.charts.chunks(8) {
        let answers = futures::future::join_all(names.iter().map(|name| chart(&state, name))).await;
        for (name, answer) in names.iter().zip(answers) {
            charts.insert(name.to_string(), answer?);
        }
    }
    Ok(Json(json!({"dashboard": dashboard, "payloads": payloads, "campaigns": campaigns, "charts": charts})))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    /// A store that answers every search with nothing, keeps what it was asked
    /// for, and can fail one index.
    async fn recording_store(failing: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = asked.clone();
        let app = axum::Router::new().fallback(axum::routing::any(move |uri: axum::http::Uri| {
            let log = log.clone();
            async move {
                log.lock().unwrap().push(uri.path().to_owned());
                if !failing.is_empty() && uri.path().contains(failing) {
                    return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({"error": "broken"})));
                }
                let empty = serde_json::json!({"id": "pit", "took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}, "aggregations": {"points": {"doc_count": 0, "by_place": {"buckets": []}}}});
                (axum::http::StatusCode::OK, axum::Json(empty))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (address, asked)
    }

    async fn views(url: &str, view: &str, section: &str) -> super::Answer {
        let state = crate::caller_limits_router_tests::state(url);
        let selection = super::ViewsQuery { view: view.into(), section: section.into() };
        super::overview_views(axum::extract::State(state), axum::extract::Query(selection)).await
    }

    /// APIARY#4679: a region reads what it draws and nothing else.
    #[tokio::test]
    async fn each_overview_region_reads_only_its_own_parts() {
        let regions = [
            ("health", "", &["ml-backlog"][..]),
            ("threats", "who", &[]),
            ("threats", "traffic", &["netflow-bytes", "netflow-packets", "anomaly-trend"]),
            ("threats", "exploits", &[]),
            ("behavior", "", &[]),
            ("behavior", "fingerprints", &["os-distribution", "tcp-stack-clusters", "tls-fingerprints", "ssh-fingerprints", "ja4h-fingerprints", "ja4l-fingerprints", "ja4x-fingerprints"]),
            ("behavior", "decoys", &["decoy-requests", "decoy-client-fingerprints", "ics-functions", "endlessh-held-histogram"]),
            ("evidence", "", &[]),
        ];
        let (url, asked) = recording_store("").await;
        let whole = views(&url, "", "").await.expect("the whole answer").0;
        assert_eq!(whole["charts"].as_object().unwrap().len(), super::EVERY_CHART.len());
        let everything = std::mem::take(&mut *asked.lock().unwrap()).len();
        for (view, section, charts) in regions {
            let answer = views(&url, view, section).await.expect(view).0;
            let mut given: Vec<&str> = answer["charts"].as_object().unwrap().keys().map(String::as_str).collect();
            let mut wanted = charts.to_vec();
            given.sort_unstable();
            wanted.sort_unstable();
            assert_eq!(given, wanted, "{view} {section}");
            assert_eq!(answer["payloads"].is_null(), view != "evidence", "{view} {section}");
            assert_eq!(answer["campaigns"].is_null(), view != "evidence", "{view} {section}");
            let asked = std::mem::take(&mut *asked.lock().unwrap());
            println!("{view} {section}: {} store requests of {everything}", asked.len());
            assert!(asked.len() < everything, "{view} {section}: {asked:?}");
        }
    }

    async fn settings(url: &str, parts: &str) -> super::Answer {
        let state = crate::caller_limits_router_tests::state(url);
        let app = crate::router(state);
        let request = axum::http::Request::get(format!("/api/v1/settings/page?parts={parts}"))
            .header("x-service-token", crate::caller_limits_router_tests::BFF)
            .header("x-actor-username", "operator")
            .header("x-actor-role", "admin")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        if status.is_success() {
            Ok(axum::Json(serde_json::from_slice(&body).unwrap()))
        } else {
            Err((status, String::from_utf8_lossy(&body).into_owned()))
        }
    }

    /// APIARY#4683: a tab of the administration page reads its own parts only.
    #[tokio::test]
    async fn a_settings_part_is_read_alone_and_does_not_fail_with_another() {
        let (url, asked) = recording_store("reporter").await;
        let answer = settings(&url, "templates").await.expect("templates").0;
        assert_eq!(answer.as_object().unwrap().keys().collect::<Vec<_>>(), ["templates"]);
        assert!(asked.lock().unwrap().is_empty(), "the templates are compiled in");
        let two = settings(&url, "templates,%20users").await.expect("two parts").0;
        assert_eq!(two.as_object().unwrap().keys().collect::<Vec<_>>(), ["templates", "users"]);
        let (status, text) = settings(&url, "users,everything").await.unwrap_err();
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{text}");
    }

    #[test]
    fn no_named_part_is_every_part() {
        for all in ["", " , "] {
            assert_eq!(super::settings_parts(all).unwrap(), super::SETTINGS_PARTS);
        }
        assert_eq!(super::settings_parts("audit, config").unwrap(), ["audit", "config"]);
        assert!(super::settings_parts("Audit").is_err());
    }

    #[tokio::test]
    async fn the_subtitle_is_read_without_the_head() {
        let (url, asked) = recording_store("").await;
        let state = crate::caller_limits_router_tests::state(&url);
        let query = serde_json::from_value(serde_json::json!({"part": "description"})).unwrap();
        let answer = crate::overview_page::page(axum::extract::State(state), None, axum::extract::Query(query)).await.expect("subtitle").0;
        assert!(answer["description"].as_str().unwrap().contains(" · generated "), "{answer}");
        assert!(asked.lock().unwrap().iter().all(|path| !path.ends_with("_search")), "{asked:?}");
    }

    #[tokio::test]
    async fn an_overview_region_does_not_fail_with_a_part_it_does_not_draw() {
        let (url, _) = recording_store("payload").await;
        let _ = views(&url, "health", "").await.expect("health draws no payload");
        views(&url, "evidence", "").await.expect_err("evidence draws them");
        for (view, section) in [("nothing", ""), ("threats", "nothing"), ("", "who")] {
            let (status, _) = views(&url, view, section).await.unwrap_err();
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{view} {section}");
        }
    }

    #[test]
    fn the_topology_view_joins_shape_health_and_services_as_the_page_draws_them() {
        let shape = json!({
            "flow": {"nodes": [{"name": "internet", "layer": 0}, {"name": "traefik", "layer": 1}], "links": [{"source": "internet", "target": "traefik"}, {"source": "internet", "target": "nowhere"}]},
            "sensors": [
                {"sensor": "cowrie", "ingress": ["portbridge", "carrier-pigeon"], "hostnames": ["h"], "ports": [{"proto": "tcp", "public": 22, "host": 2222}, {"proto": "udp", "public": 161, "host": 1161}, {"proto": "sctp", "public": 1, "host": 1}], "rawIndex": "honeypot-v2-cowrie"},
                {"sensor": "conpot", "ingress": [], "hostnames": [], "ports": [], "rawIndex": ""}
            ],
            "stacks": [{"stack": "s", "containers": [{"name": "a", "adapter_visible": true}, {"name": "b", "adapter_visible": true}, {"name": "c", "adapter_visible": false}]}]
        });
        let health = json!({"sensors": [{"sensor": "cowrie", "state": "QUIET"}]});
        let services = json!({"available": true, "services": [{"name": "a", "state": "running", "exit_code": null}, {"name": "b", "state": "exited", "exit_code": 137}]});
        let view = topology_view(&shape, &health, &services);
        assert_eq!(view["flow"]["nodes"], json!([{"name": "internet"}, {"name": "traefik"}]));
        assert_eq!(view["flow"]["links"], json!([{"source": 0, "target": 1, "value": 1}, {"source": 0, "target": 0, "value": 1}]));
        assert_eq!(view["sensors"][0]["ingress"], json!(["portbridge"]));
        assert_eq!(view["sensors"][0]["ports"][1], json!({"proto": "udp", "public": 161, "host": 1161}));
        assert_eq!(view["sensors"][0]["ports"][2]["proto"], "tcp");
        assert_eq!(view["sensors"][0]["feed"], "delayed");
        assert_eq!(view["sensors"][1]["feed"], "silent");
        assert_eq!(view["stacks"][0]["containers"], json!([{"name": "a", "state": "running"}, {"name": "b", "state": "exited", "exitCode": 137}, {"name": "c", "state": "unknown"}]));
        let offline = topology_view(&shape, &health, &json!({"available": false}));
        assert_eq!(offline["stacks"][0]["containers"][0]["state"], "unknown");
    }

    #[test]
    fn a_feed_row_reads_as_the_page_names_it() {
        assert_eq!(
            feed_row(&json!({"sensor": "conpot", "state": "ACTIVE", "documents": 5, "last_seen": "2026-12-13T00:00:00Z"})),
            json!({"sensor": "conpot", "state": "fresh", "documents": 5, "lastSeen": "2026-12-13T00:00:00Z"})
        );
        assert_eq!(feed_row(&json!({"sensor": "x", "state": "GONE"}))["state"], "silent");
    }
    use super::*;

    #[test]
    fn indicator_lists_are_cut_to_their_preview_and_counted_whole() {
        let many: Vec<String> = (0..INDICATOR_PREVIEW + 5).map(|n| n.to_string()).collect();
        let mut identity = json!({"fingerprints": many, "payloads": [], "credentials": ["a"], "ips": many});
        preview_indicators(&mut identity);
        assert_eq!(identity["fingerprints"].as_array().map(Vec::len), Some(INDICATOR_PREVIEW));
        assert_eq!(identity["indicator_counts"], json!({"fingerprints": INDICATOR_PREVIEW + 5, "payloads": 0, "credentials": 1, "sensors": 0}));
        // The addresses are not a list of indicators: all of them stay.
        assert_eq!(identity["ips"].as_array().map(Vec::len), Some(INDICATOR_PREVIEW + 5));
    }

    #[test]
    fn buckets_are_key_and_count() {
        let aggs = json!({"by_client": {"buckets": [{"key": "web", "doc_count": 3}, {"key": "", "doc_count": 1}]}, "ips": {"buckets": [{"key": "198.51.100.7", "doc_count": 2}]}});
        assert_eq!(
            buckets(&aggs, "by_client"),
            json!([{"key": "web", "count": 3}, {"key": "", "count": 1}])
        );
        assert_eq!(
            buckets(&aggs, "ips"),
            json!([{"key": "198.51.100.7", "count": 2}])
        );
        assert_eq!(buckets(&aggs, "absent"), json!([]));
    }

    #[test]
    fn a_recording_page_keeps_only_its_own_sessions() {
        let page = json!({"rows": [{"shasum": "a", "session": "s1"}, {"shasum": "b", "session": "s2"}, {"shasum": "a", "session": "s3"}]});
        assert_eq!(
            sessions_of(&page, "a"),
            json!([{"shasum": "a", "session": "s1"}, {"shasum": "a", "session": "s3"}])
        );
        assert_eq!(sessions_of(&Value::Null, "a"), json!([]));
    }

    #[test]
    fn only_a_verified_administrator_is_admin() {
        let actor = |role| {
            Some(Extension(VerifiedActor {
                subject: "s".into(),
                username: "u".into(),
                role,
            }))
        };
        assert!(is_admin(&actor(Role::Admin)));
        assert!(!is_admin(&actor(Role::Viewer)));
        assert!(!is_admin(&None));
    }

    #[tokio::test]
    async fn a_404_part_is_null_and_any_other_failure_fails_the_page() {
        assert_eq!(
            part("x", (StatusCode::NOT_FOUND, Json(Value::Null))).await,
            Ok(Value::Null)
        );
        assert_eq!(
            part("x", (StatusCode::OK, Json(json!({"a": 1})))).await,
            Ok(json!({"a": 1}))
        );
        let failed = part("users", (StatusCode::BAD_GATEWAY, "es down".to_string())).await;
        assert_eq!(
            failed,
            Err((StatusCode::BAD_GATEWAY, "users: es down".to_string()))
        );
        let busy = part(
            "services",
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"available": false})),
            ),
        )
        .await;
        assert_eq!(busy.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn unknown_severities_count_as_info_and_the_top_five_stay() {
        let buckets = json!([{"key": "critical", "count": 2}, {"key": "weird", "count": 3}, {"key": "info", "count": 1}, {"key": "", "count": 1}]);
        assert_eq!(
            severity_counts(&buckets),
            json!([{"key": "info", "count": 5}, {"key": "critical", "count": 2}])
        );
    }

    #[test]
    fn score_series_are_one_row_per_instant_with_a_field_per_model() {
        let series = json!([
            {"name": "hbos", "points": [{"time": "2026-12-13T01:00:00Z", "value": 0.5}]},
            {"name": "isolation_forest", "points": [{"time": "2026-12-13T00:00:00Z", "value": 0.9}, {"time": "2026-12-13T01:00:00Z", "value": 0.2}]},
            {"name": "other", "points": [{"time": "2026-12-13T02:00:00Z", "value": 1.0}]}
        ]);
        assert_eq!(
            score_rows(&series),
            json!([
                {"time": "2026-12-13T00:00:00Z", "isolation_forest": 0.9, "lstm_ae": 0, "hbos": 0},
                {"time": "2026-12-13T01:00:00Z", "isolation_forest": 0.2, "lstm_ae": 0, "hbos": 0.5},
                {"time": "2026-12-13T02:00:00Z", "isolation_forest": 0, "lstm_ae": 0, "hbos": 0}
            ])
        );
    }

    #[test]
    fn key_counts_become_count_rows() {
        assert_eq!(
            count_rows_of(&json!([{"key": "cowrie", "count": 3}])),
            json!([{"id": "cowrie", "label": "cowrie", "count": 3}])
        );
        assert_eq!(count_rows_of(&Value::Null), json!([]));
    }
}
