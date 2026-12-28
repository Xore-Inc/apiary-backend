//! A small Elasticsearch for tests: it holds invented documents and evaluates
//! the queries and aggregations the session and trail code sends, so that a
//! test can say what is stored and what has to come out. A part of the query
//! language it does not know fails the test.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{extract::State, http::Uri, routing::any, Json, Router};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

/// `(index, id, source)`.
pub type Doc = (&'static str, &'static str, Value);

/// Serves the documents and returns the address.
pub async fn serve(docs: Vec<Doc>) -> String {
    let docs: Arc<Vec<Value>> = Arc::new(docs.into_iter().map(|(index, id, source)| json!({"_index": index, "_id": id, "_source": source})).collect());
    let app = Router::new().fallback(any(answer)).with_state(docs);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

async fn answer(State(docs): State<Arc<Vec<Value>>>, uri: Uri, body: String) -> (axum::http::StatusCode, Json<Value>) {
    let path = crate::trust::percent_decode(uri.path());
    let mut parts = path.trim_start_matches('/').splitn(3, '/');
    let (indices, action, id) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let body: Value = serde_json::from_str(&body).unwrap_or_default();
    // A snapshot's id is the list of its indices.
    let (indices, action) = match body["pit"]["id"].as_str() {
        Some(pit) => (pit, indices),
        None => (indices, action),
    };
    if action == "_pit" || indices == "_pit" {
        return (axum::http::StatusCode::OK, Json(json!({"id": indices, "succeeded": true})));
    }
    let within = |doc: &&Value| indices.split(',').any(|pattern| {
        let index = doc["_index"].as_str().unwrap();
        pattern.strip_suffix('*').map_or(index == pattern, |start| index.starts_with(start))
    });
    if action == "_doc" {
        return match docs.iter().filter(within).find(|doc| doc["_id"] == id) {
            Some(doc) => (axum::http::StatusCode::OK, Json(json!({"found": true, "_id": id, "_seq_no": 1, "_primary_term": 1, "_source": doc["_source"]}))),
            None => (axum::http::StatusCode::NOT_FOUND, Json(json!({"found": false}))),
        };
    }
    if action.is_empty() || action == "_field_caps" {
        return (axum::http::StatusCode::OK, Json(json!({"indices": [], "fields": {}})));
    }
    assert_eq!(action, "_search", "not known here: {path}");
    let mut hits: Vec<Value> = docs.iter().filter(within).filter(|doc| body.get("query").is_none_or(|query| matches(doc, query))).cloned().collect();
    for hit in &mut hits {
        let mut names = Vec::new();
        named(hit, &body["query"], &mut names);
        if !names.is_empty() {
            hit["matched_queries"] = json!(names);
        }
    }
    let mut answer = json!({"took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": top(&hits, &body)});
    if let Some(aggs) = body["aggs"].as_object() {
        answer["aggregations"] = aggregate(&hits, aggs);
    }
    (axum::http::StatusCode::OK, Json(answer))
}

fn top(hits: &[Value], spec: &Value) -> Value {
    let mut sorted: Vec<&Value> = hits.iter().collect();
    if let Some((field, how)) = spec["sort"][0].as_object().and_then(|sort| sort.iter().next()) {
        let order = how["order"].as_str().or(how.as_str()).unwrap_or("asc");
        sorted.sort_by_key(|hit| values(hit, field).first().map(Value::to_string));
        if order == "desc" {
            sorted.reverse();
        }
    }
    let size = spec["size"].as_u64().unwrap_or(10) as usize;
    // A walk goes by place: a hit's sort values end in it.
    let start = spec["search_after"].as_array().and_then(|after| after.last()).and_then(Value::as_u64).map_or(0, |last| last as usize + 1);
    let page: Vec<Value> = sorted
        .into_iter()
        .enumerate()
        .skip(start)
        .take(size)
        .map(|(place, hit)| {
            let mut hit = hit.clone();
            if !spec["pit"].is_null() {
                hit["sort"] = json!([place]);
            }
            hit
        })
        .collect();
    json!({"total": {"value": hits.len(), "relation": "eq"}, "hits": page})
}

/// The values of a field, as a keyword or date field has them.
fn values(doc: &Value, field: &str) -> Vec<Value> {
    if field == "_id" {
        return vec![doc["_id"].clone()];
    }
    let mut found = vec![&doc["_source"]];
    for part in field.trim_end_matches(".keyword").split('.') {
        found = found.into_iter().flat_map(|value| value.as_array().map_or_else(|| vec![value], |list| list.iter().collect())).map(|value| &value[part]).collect();
    }
    found.into_iter().flat_map(|value| value.as_array().cloned().unwrap_or_else(|| vec![value.clone()])).filter(|value| !value.is_null()).collect()
}

/// A date, with the arithmetic `||+60s` and `now-7d`.
fn time(text: &str) -> DateTime<Utc> {
    let (base, shift) = match (text.split_once("||"), text.strip_prefix("now")) {
        (Some((base, shift)), _) => (base.to_string(), shift),
        (None, Some(shift)) => (Utc::now().to_rfc3339(), shift),
        _ => (text.to_string(), ""),
    };
    let base = DateTime::parse_from_rfc3339(&base).unwrap_or_else(|_| panic!("no date: {text}")).with_timezone(&Utc);
    if shift.is_empty() {
        return base;
    }
    let (amount, unit) = shift.split_at(shift.len() - 1);
    let seconds = match unit { "s" => 1, "m" => 60, "h" => 3600, "d" => 86400, other => panic!("no unit: {other}") };
    base + chrono::Duration::seconds(amount.parse::<i64>().unwrap() * seconds)
}

fn list(value: &Value) -> Vec<&Value> {
    value.as_array().map_or_else(|| if value.is_null() { Vec::new() } else { vec![value] }, |list| list.iter().collect())
}

fn in_network(value: &Value, wanted: &Value) -> bool {
    let (Some(ip), Some((base, bits))) = (value.as_str().and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok()), wanted.as_str().and_then(|cidr| cidr.split_once('/'))) else { return false };
    let (Ok(base), Ok(bits)) = (base.parse::<std::net::Ipv4Addr>(), bits.parse::<u32>()) else { return false };
    (u32::from(ip) ^ u32::from(base)).checked_shr(32 - bits).unwrap_or(0) == 0
}

pub fn matches(doc: &Value, query: &Value) -> bool {
    let (kind, spec) = query.as_object().and_then(|query| query.iter().next()).unwrap_or_else(|| panic!("no query: {query}"));
    let field = || spec.as_object().and_then(|spec| spec.iter().find(|(name, _)| *name != "_name")).unwrap();
    let is = |field: &str, wanted: &Value| {
        let wanted = wanted.get("value").unwrap_or(wanted);
        values(doc, field).iter().any(|value| value == wanted || in_network(value, wanted))
    };
    match kind.as_str() {
        "match_all" => true,
        "match_none" => false,
        "bool" => {
            let should = list(&spec["should"]);
            let all = list(&spec["filter"]).into_iter().chain(list(&spec["must"])).all(|part| matches(doc, part));
            all && !list(&spec["must_not"]).into_iter().any(|part| matches(doc, part)) && (should.is_empty() || should.into_iter().any(|part| matches(doc, part)))
        }
        "term" => is(field().0, field().1),
        "terms" => field().1.as_array().unwrap().iter().any(|wanted| is(field().0, wanted)),
        "ids" => spec["values"].as_array().unwrap().contains(&doc["_id"]),
        "exists" => !values(doc, spec["field"].as_str().unwrap()).is_empty(),
        "prefix" => values(doc, field().0).iter().any(|value| value.as_str().is_some_and(|text| text.starts_with(field().1.as_str().or(field().1["value"].as_str()).unwrap()))),
        "range" => values(doc, field().0).iter().any(|value| {
            let at = time(value.as_str().unwrap_or_else(|| panic!("only dates here: {query}")));
            field().1.as_object().unwrap().iter().all(|(end, limit)| {
                let limit = time(limit.as_str().unwrap());
                match end.as_str() { "gte" => at >= limit, "gt" => at > limit, "lte" => at <= limit, "lt" => at < limit, other => panic!("no end: {other}") }
            })
        }),
        other => panic!("not known here: {other} in {query}"),
    }
}

fn named(doc: &Value, query: &Value, names: &mut Vec<String>) {
    if let Some(spec) = query["bool"].as_object() {
        if let Some(name) = spec.get("_name").and_then(Value::as_str).filter(|_| matches(doc, query)) {
            names.push(name.into());
        }
        for part in ["filter", "must", "should"].iter().flat_map(|part| spec.get(*part).map(list).unwrap_or_default()) {
            named(doc, part, names);
        }
    }
}

fn aggregate(hits: &[Value], aggs: &Map<String, Value>) -> Value {
    let one = |spec: &Value| -> Value {
        let (kind, how) = spec.as_object().unwrap().iter().find(|(name, _)| *name != "aggs").unwrap();
        let below = |hits: &[Value], mut bucket: Value| {
            if let Some(aggs) = spec["aggs"].as_object() {
                bucket.as_object_mut().unwrap().extend(aggregate(hits, aggs).as_object().unwrap().clone());
            }
            bucket
        };
        let field = how["field"].as_str().unwrap_or("");
        let found = || hits.iter().flat_map(|hit| values(hit, field));
        match kind.as_str() {
            "min" | "max" => {
                let mut times: Vec<String> = found().map(|value| value.as_str().unwrap().to_string()).collect();
                times.sort();
                let at = if kind == "min" { times.first() } else { times.last() };
                at.map_or(json!({"value": null}), |at| json!({"value": time(at).timestamp_millis(), "value_as_string": at}))
            }
            "cardinality" => {
                let mut all: Vec<String> = found().map(|value| value.to_string()).collect();
                all.sort();
                all.dedup();
                json!({"value": all.len()})
            }
            "filter" => {
                let kept: Vec<Value> = hits.iter().filter(|hit| matches(hit, how)).cloned().collect();
                below(&kept, json!({"doc_count": kept.len()}))
            }
            "filters" => json!({"buckets": how["filters"].as_object().unwrap().iter().map(|(name, query)| {
                let kept: Vec<Value> = hits.iter().filter(|hit| matches(hit, query)).cloned().collect();
                (name.clone(), below(&kept, json!({"doc_count": kept.len()})))
            }).collect::<Map<_, _>>()}),
            "terms" => {
                let mut groups: BTreeMap<String, (Value, Vec<Value>)> = BTreeMap::new();
                for hit in hits {
                    for value in values(hit, field) {
                        groups.entry(value.to_string()).or_insert_with(|| (value, Vec::new())).1.push(hit.clone());
                    }
                }
                let mut buckets: Vec<Value> = groups.into_values().map(|(key, group)| below(&group, json!({"key": key, "doc_count": group.len()}))).collect();
                match how["order"].as_object().and_then(|order| order.keys().next()) {
                    Some(name) => buckets.sort_by_key(|bucket| std::cmp::Reverse(bucket[name]["value"].as_i64())),
                    None => buckets.sort_by_key(|bucket| std::cmp::Reverse(bucket["doc_count"].as_u64())),
                }
                buckets.truncate(how["size"].as_u64().unwrap_or(10) as usize);
                json!({"buckets": buckets})
            }
            // Keyword sources only, in the order of their values.
            "composite" => {
                let sources: Vec<(&String, &str)> = list(&how["sources"]).into_iter().map(|source| {
                    let (name, source) = source.as_object().unwrap().iter().next().unwrap();
                    (name, source["terms"]["field"].as_str().unwrap())
                }).collect();
                let mut groups: BTreeMap<Vec<String>, Vec<Value>> = BTreeMap::new();
                for hit in hits {
                    let key: Option<Vec<String>> = sources.iter().map(|(_, field)| values(hit, field).first()?.as_str().map(String::from)).collect();
                    if let Some(key) = key {
                        groups.entry(key).or_default().push(hit.clone());
                    }
                }
                let named = |key: &[String]| Value::Object(sources.iter().zip(key).map(|((name, _), part)| ((*name).clone(), json!(part))).collect());
                let after: Option<Vec<String>> = how.get("after").map(|after| sources.iter().map(|(name, _)| after[*name].as_str().unwrap().to_string()).collect());
                let page: Vec<_> = groups.iter().filter(|(key, _)| after.as_ref().is_none_or(|after| *key > after)).take(how["size"].as_u64().unwrap() as usize).collect();
                let mut found = json!({"buckets": page.iter().map(|(key, group)| below(group, json!({"key": named(key), "doc_count": group.len()}))).collect::<Vec<_>>()});
                if let Some((key, _)) = page.last() {
                    found["after_key"] = named(key);
                }
                found
            }
            "date_histogram" => {
                assert_eq!((how["fixed_interval"].as_str(), how["min_doc_count"].as_u64()), (Some("1h"), Some(1)), "only filled hours here");
                let mut hours: BTreeMap<i64, u64> = BTreeMap::new();
                for value in found() {
                    *hours.entry(time(value.as_str().unwrap()).timestamp() / 3600).or_default() += 1;
                }
                json!({"buckets": hours.iter().map(|(hour, count)| json!({"key": hour * 3_600_000, "doc_count": count})).collect::<Vec<_>>()})
            }
            "top_hits" => json!({"hits": top(hits, how)}),
            other => panic!("not known here: {other}"),
        }
    };
    Value::Object(aggs.iter().map(|(name, spec)| (name.clone(), one(spec))).collect())
}
