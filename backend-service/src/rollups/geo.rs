//! One realtime GET reads the entire generation. There is no bulk write,
//! refresh barrier, manifest or deletion that can expose half a map.
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    es::{Es, WriteError},
    AppState,
};

const INDEX: &str = "geo-rollup-v1";
const ID: &str = "current";
const LIMIT: usize = 500;
const MAX_AGE: Duration = Duration::minutes(15);
/// An older map says nothing about today any more.
const OLDEST: Duration = Duration::hours(24);

#[derive(Serialize, Deserialize)]
pub(crate) struct City {
    pub city: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
    pub events: u64,
    pub unique_ips: u64,
}

impl City {
    fn valid(&self) -> bool {
        (-90.0..=90.0).contains(&self.lat)
            && (-180.0..=180.0).contains(&self.lon)
            && self.events > 0
            && !self.city.is_empty()
            && !self.country.is_empty()
    }
}

/// How much of the window the map can show (apiary-dashboard#717). Each part
/// contains the next: events with a source address, those whose country is
/// known, those whose city is known.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Coverage {
    pub eligible_events: u64,
    pub country_events: u64,
    pub placed_events: u64,
    /// Different cities, of which the map keeps the busiest [`LIMIT`].
    pub places: u64,
}

impl Coverage {
    /// None unless the counts fit together: a wrong number is worse than none.
    fn from_search(result: &Value) -> Option<Self> {
        let points = &result["aggregations"]["points"];
        let sources = &result["aggregations"]["sources"];
        let countries = &points["by_country"];
        let shown = points["by_place"]["buckets"].as_array()?.len() as u64;
        let mut places = 0;
        for country in countries["buckets"].as_array()? {
            places += country["cities"]["value"].as_u64()?;
        }
        let coverage = Self {
            eligible_events: sources["doc_count"].as_u64()?,
            country_events: sources["with_country"]["doc_count"].as_u64()?,
            placed_events: points["doc_count"].as_u64()?,
            // Counted per country, and approximate where a country has thousands.
            places: places.max(shown),
        };
        (countries["sum_other_doc_count"] == 0
            && coverage.eligible_events >= coverage.country_events
            && coverage.country_events >= coverage.placed_events)
            .then_some(coverage)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Snapshot {
    pub generation: i64,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    completed_at: DateTime<Utc>,
    row_count: usize,
    source_status: String,
    pub rows: Vec<City>,
    /// Absent from a snapshot of a worker that did not count it.
    #[serde(default)]
    pub coverage: Option<Coverage>,
}

impl Snapshot {
    fn from_search(end: DateTime<Utc>, result: &Value) -> Result<Self> {
        let rows = cities(result)?;
        Ok(Self {
            generation: end.timestamp_micros(),
            window_start: end - Duration::hours(24),
            window_end: end,
            completed_at: Utc::now(),
            row_count: rows.len(),
            source_status: "complete".into(),
            rows,
            coverage: Coverage::from_search(result),
        })
    }

    /// The snapshot's age, if it is whole and no older than `oldest`.
    fn age_within(&self, now: DateTime<Utc>, oldest: Duration) -> Result<i64> {
        let age = now - self.window_end;
        ensure!(
            self.source_status == "complete"
                && self.row_count == self.rows.len()
                && self.row_count <= LIMIT
                && self.rows.iter().all(City::valid),
            "invalid geo snapshot"
        );
        ensure!(
            self.generation == self.window_end.timestamp_micros()
                && self.window_end - self.window_start == Duration::hours(24)
                && self.completed_at >= self.window_end
                && self.completed_at <= now + Duration::seconds(30)
                && age <= oldest,
            "invalid or expired geo window"
        );
        Ok(age.num_seconds().max(0))
    }

    fn age(&self, now: DateTime<Utc>) -> Result<i64> {
        self.age_within(now, MAX_AGE)
    }

    pub(crate) fn is_current(&self) -> bool {
        self.age(Utc::now()).is_ok()
    }
}

pub(crate) fn cities(result: &Value) -> Result<Vec<City>> {
    let shards = &result["_shards"];
    ensure!(
        result["timed_out"] == false
            && result["terminated_early"] != true
            && shards["failed"] == 0
            && shards["total"].as_u64().is_some_and(|n| n > 0)
            && shards["successful"] == shards["total"],
        "incomplete geo search"
    );
    let points = &result["aggregations"]["points"];
    let count = points["doc_count"].as_u64().context("missing geo count")?;
    let buckets = points["by_place"]["buckets"]
        .as_array()
        .context("missing geo buckets")?;
    ensure!(
        buckets.len() <= LIMIT && (count == 0) == buckets.is_empty(),
        "inconsistent geo buckets"
    );
    buckets
        .iter()
        .map(|b| {
            let key = b["key"].as_array().context("missing city key")?;
            ensure!(key.len() == 2, "invalid city key");
            let location = &b["centroid"]["location"];
            let city = City {
                city: key[0].as_str().context("missing city")?.into(),
                country: key[1].as_str().context("missing country")?.into(),
                lat: location["lat"].as_f64().context("missing latitude")?,
                lon: location["lon"].as_f64().context("missing longitude")?,
                events: b["doc_count"].as_u64().context("missing events")?,
                unique_ips: b["unique_ips"]["value"]
                    .as_u64()
                    .context("missing unique IPs")?,
            };
            ensure!(city.valid() && city.events <= count, "invalid geo pin");
            Ok(city)
        })
        .collect()
}

pub(crate) async fn read(es: &Es) -> Result<Option<(Vec<City>, i64)>> {
    let Some(doc) = es.get_doc(INDEX, ID).await? else {
        return Ok(None);
    };
    let snapshot: Snapshot = serde_json::from_value(doc)?;
    let age = snapshot.age(Utc::now())?;
    Ok(Some((snapshot.rows, age)))
}

/// The last whole snapshot, also when the worker has stopped renewing it:
/// for a reader that says how old it is.
pub(crate) async fn last(es: &Es) -> Result<Option<Snapshot>> {
    let Some(doc) = es.get_doc(INDEX, ID).await? else {
        return Ok(None);
    };
    let snapshot: Snapshot = serde_json::from_value(doc)?;
    snapshot.age_within(Utc::now(), OLDEST)?;
    Ok(Some(snapshot))
}

async fn publish(es: &Es, snapshot: &Snapshot) -> Result<()> {
    for _ in 0..3 {
        let current = es.get_doc_meta(INDEX, ID).await?;
        snapshot.age(Utc::now())?;
        let doc = serde_json::to_value(snapshot)?;
        let write = match current {
            Some((old, seq, term)) => {
                let previous = old["generation"]
                    .as_i64()
                    .context("missing geo generation")?;
                ensure!(snapshot.generation > previous, "superseded geo generation");
                es.index_doc_cas(INDEX, ID, doc, seq, term).await
            }
            None => es.index_doc_create(INDEX, ID, doc).await,
        };
        match write {
            Ok(()) => return Ok(()),
            Err(WriteError::Conflict) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("geo publication conflicts")
}

pub(crate) fn points_aggregation() -> Value {
    json!({
        "filter": {"bool": {"filter": [
            {"exists": {"field": "source.geo.location"}},
            {"exists": {"field": "source.geo.city_name"}},
            {"exists": {"field": "source.geo.country_iso_code"}}
        ]}},
        "aggs": {"by_place": {
            "multi_terms": {"terms": [
                {"field": "source.geo.city_name"}, {"field": "source.geo.country_iso_code"}
            ], "size": LIMIT},
            "aggs": {
                "centroid": {"geo_centroid": {"field": "source.geo.location"}},
                "unique_ips": {"cardinality": {"field": "source.ip"}}
            }
        }}
    })
}

async fn materialize(es: &Es) -> Result<()> {
    let end = Utc::now();
    let mut points = points_aggregation();
    points["aggs"]["by_country"] = json!({
        "terms": {"field": "source.geo.country_iso_code", "size": crate::aggregates::COUNTRY_CAP},
        "aggs": {"cities": {"cardinality": {"field": "source.geo.city_name"}}}
    });
    let body = json!({
        "size": 0,
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": end - Duration::hours(24), "lt": end}}}],
            "must_not": super::clean_exclusions()
        }},
        "aggs": {
            "points": points,
            "sources": {
                "filter": {"exists": {"field": "source.ip"}},
                "aggs": {"with_country": {"filter": {"exists": {"field": "source.geo.country_iso_code"}}}}
            }
        }
    });
    let result = es.complete_aggregation(body).await?;
    publish(es, &Snapshot::from_search(end, &result)?).await
}

pub(crate) async fn refresh(state: &AppState) -> Result<()> {
    materialize(&state.es).await.inspect_err(|_| {
        state
            .observability
            .metrics
            .geo_rejections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State,
        http::{Method, StatusCode, Uri},
        Json, Router,
    };
    use std::sync::{Arc, Mutex};

    fn search(n: usize) -> Value {
        let buckets: Vec<_> = (0..n)
            .map(|i| {
                json!({
                    "key": [format!("City-{i}"), "DE"], "doc_count": 1,
                    "centroid": {"location": {"lat": 49, "lon": 11}},
                    "unique_ips": {"value": 1}
                })
            })
            .collect();
        json!({
            "timed_out": false, "_shards": {"total": 2, "successful": 2, "failed": 0},
            "aggregations": {"points": {"doc_count": n, "by_place": {"buckets": buckets}}}
        })
    }

    #[test]
    fn only_a_complete_search_can_replace_the_map() {
        for (path, value) in [
            ("/timed_out", json!(true)),
            ("/_shards/failed", json!(1)),
            ("/_shards/successful", json!(1)),
            ("/aggregations", Value::Null),
            ("/aggregations/points/by_place/buckets", json!([])),
            (
                "/aggregations/points/by_place/buckets/1/centroid",
                Value::Null,
            ),
        ] {
            let mut answer = search(2);
            *answer.pointer_mut(path).unwrap() = value;
            assert!(
                Snapshot::from_search(Utc::now(), &answer).is_err(),
                "{path}"
            );
        }
        assert!(cities(&search(501)).is_err());
        let end = Utc::now();
        let mut snapshot = Snapshot::from_search(end, &search(500)).unwrap();
        assert_eq!(snapshot.age(end + MAX_AGE).unwrap(), 900);
        assert!(snapshot.age(end + MAX_AGE + Duration::seconds(1)).is_err());
        snapshot.rows.pop();
        assert!(snapshot.age(end).is_err());
    }

    /// apiary-dashboard#717: one place more than the map holds, an event
    /// known by country only and one without a location.
    #[test]
    fn a_snapshot_counts_what_the_map_cannot_show() {
        let mut answer = search(500);
        answer["aggregations"]["points"]["doc_count"] = json!(501);
        answer["aggregations"]["points"]["by_country"] = json!({"sum_other_doc_count": 0, "buckets": [
            {"key": "DE", "doc_count": 500, "cities": {"value": 500}}, {"key": "NL", "doc_count": 1, "cities": {"value": 1}}
        ]});
        answer["aggregations"]["sources"] = json!({"doc_count": 503, "with_country": {"doc_count": 502}});
        let coverage = |answer: &Value| Snapshot::from_search(Utc::now(), answer).unwrap().coverage;
        assert_eq!(
            coverage(&answer),
            Some(Coverage { eligible_events: 503, country_events: 502, placed_events: 501, places: 501 })
        );
        // Counts that contradict each other are not shown at all.
        answer["aggregations"]["sources"]["doc_count"] = json!(3);
        assert_eq!(coverage(&answer), None);
        // A snapshot of the worker before this one has none, and still reads.
        let mut old = serde_json::to_value(Snapshot::from_search(Utc::now(), &search(2)).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("coverage");
        let old: Snapshot = serde_json::from_value(old).unwrap();
        assert!(old.is_current() && old.coverage.is_none());
    }

    #[derive(Default)]
    struct Store {
        current: Option<Value>,
        version: usize,
        reject: bool,
    }

    async fn write_or_read(
        State(store): State<Arc<Mutex<Store>>>,
        method: Method,
        uri: Uri,
        body: axum::body::Bytes,
    ) -> (StatusCode, Json<Value>) {
        let mut store = store.lock().unwrap();
        let query = uri.query().unwrap_or_default();
        if method == Method::GET {
            return match &store.current {
                Some(doc) => (
                    StatusCode::OK,
                    Json(json!({"_source": doc, "_seq_no":store.version, "_primary_term":1})),
                ),
                None => (StatusCode::NOT_FOUND, Json(Value::Null)),
            };
        }
        if store.reject {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(Value::Null));
        }
        let matches = if store.current.is_none() {
            query.contains("op_type=create")
        } else {
            query == format!("if_seq_no={}&if_primary_term=1", store.version)
        };
        if !matches {
            return (StatusCode::CONFLICT, Json(Value::Null));
        }
        store.current = Some(serde_json::from_slice(&body).unwrap());
        store.version += 1;
        (StatusCode::OK, Json(json!({})))
    }

    #[tokio::test]
    async fn readers_see_whole_generations_across_conflicts_and_failed_writes() {
        let store = Arc::new(Mutex::new(Store::default()));
        let app = Router::new()
            .route(
                "/geo-rollup-v1/_doc/current",
                axum::routing::any(write_or_read),
            )
            .with_state(store.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let es = Es::connect(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let generation = |seconds, n| {
            Snapshot::from_search(Utc::now() - Duration::seconds(seconds), &search(n)).unwrap()
        };
        let first = generation(5, 2);
        let slow = generation(4, 3);
        let newest = generation(3, 5);
        assert!(read(&es).await.unwrap().is_none());
        publish(&es, &first).await.unwrap();
        let reader = async {
            for _ in 0..10 {
                let (rows, _) = read(&es).await.unwrap().unwrap();
                assert!(matches!(rows.len(), 2 | 3 | 5));
                for (i, row) in rows.iter().enumerate() {
                    assert_eq!(row.city, format!("City-{i}"));
                }
            }
        };
        let (_, _, fast) = tokio::join!(reader, publish(&es, &slow), publish(&es, &newest));
        fast.unwrap();
        assert!(publish(&es, &slow).await.is_err());
        let empty = generation(1, 0);
        store.lock().unwrap().reject = true;
        assert!(publish(&es, &empty).await.is_err());
        assert_eq!(read(&es).await.unwrap().unwrap().0.len(), 5);
        store.lock().unwrap().reject = false;
        publish(&es, &empty).await.unwrap();
        assert!(read(&es).await.unwrap().unwrap().0.is_empty());
    }
}
