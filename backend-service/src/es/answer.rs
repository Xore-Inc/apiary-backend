//! What Elasticsearch answered, in three kinds: everything, a part, or nothing
//! to go by (#130, #106, #226).
//!
//! A search can succeed (status 200) and still leave something out: a shard
//! that failed or has no copy, a search that ran out of time or ended early.
//! [`Es::ask`] looks at that once, and a caller gets at the numbers only through
//! the kind of answer it has: [`Whole`] can't be made of a part, so what stores,
//! replaces, compares or deletes by an answer takes a `&Whole`.
//!
//! - An answer is whole when Elasticsearch says so. Nothing said is not enough.
//! - An index that isn't there is not a fault: nothing was stored in it, and the
//!   answer is whole and empty ([`Whole::no_index`]). A failed read is
//!   [`Answer::NotAvailable`].
//! - [`Coverage`] is the same for the reader of a page. It says nothing of why
//!   a shard failed (the log does), and names only parts that were asked for:
//!   what a route doesn't ask for a view-only account is not missing.
//! - Whether a total is exact (`relation`) and whether a list shows every value
//!   are other questions, and each caller's own.

use serde::Serialize;
use serde_json::Value;

use super::Es;

/// The answer to one search.
#[must_use]
#[derive(Debug)]
pub(crate) enum Answer {
    Complete(Whole),
    Partial(Part),
    /// No usable answer. Why, for the log and a 502.
    NotAvailable(anyhow::Error),
}

/// An answer that nothing is missing from.
#[derive(Debug)]
pub(crate) struct Whole(Value);

/// An answer with something missing.
#[derive(Debug)]
pub(crate) struct Part {
    found: Value,
    gaps: Vec<Gap>,
}

/// What an answer lacks.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Gap {
    /// So many of the shards asked did not answer.
    Shards { lost: u64, of: u64 },
    TimedOut,
    EndedEarly,
    /// Elasticsearch did not say that the answer is whole.
    Unconfirmed,
    /// Aggregations that were asked for and aren't there, by name; [`TOTAL`]
    /// for the number of hits.
    Parts(Vec<String>),
}

/// The name of the number of hits in [`Gap::Parts`].
pub(crate) const TOTAL: &str = "hits.total";

impl Whole {
    /// None of the indices asked exists: nothing was ever stored in them. Such
    /// an answer has no aggregations.
    pub(crate) fn no_index(&self) -> bool {
        self.0["_shards"]["total"] == 0
    }

    pub(crate) fn into_value(self) -> Value {
        self.0
    }
}

impl std::ops::Deref for Whole {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}

/// For tests of what is done with a whole answer.
#[cfg(test)]
impl From<Value> for Whole {
    fn from(answer: Value) -> Self {
        Whole(answer)
    }
}

impl Part {
    /// What was found, and what is missing from it.
    pub(crate) fn into_found(self) -> (Value, Vec<Gap>) {
        (self.found, self.gaps)
    }
}

impl Answer {
    /// The answer `json` (of a successful request) to the search `body`.
    pub(super) fn to(body: &Value, json: Value) -> Answer {
        let (shards, hits) = (&json["_shards"], &json["hits"]);
        let count = |name: &str| shards[name].as_u64();
        let (total, successful, failed) = (count("total"), count("successful"), count("failed"));
        // Without rows a list would look read to its end.
        if !hits.is_object() || (body["size"] != 0 && !hits["hits"].is_array()) {
            return Answer::NotAvailable(anyhow::anyhow!("elasticsearch: a search was answered without hits"));
        }
        if total.is_some_and(|all| all > 0) && successful == Some(0) {
            return Answer::NotAvailable(anyhow::anyhow!("elasticsearch: none of {} shards answered", total.unwrap_or(0)));
        }

        let mut gaps = Vec::new();
        let mut unconfirmed = false;
        match (total, successful, failed) {
            (Some(all), Some(good), Some(bad)) => {
                // A shard without any copy is in neither count.
                let lost = all.saturating_sub(good).max(bad);
                if lost > 0 {
                    gaps.push(Gap::Shards { lost, of: all });
                }
            }
            _ => unconfirmed = true,
        }
        match json["timed_out"].as_bool() {
            Some(late) => gaps.extend(late.then_some(Gap::TimedOut)),
            None => unconfirmed = true,
        }
        let asked = body.get("aggs").or_else(|| body.get("aggregations")).and_then(Value::as_object);
        match &json["terminated_early"] {
            Value::Null | Value::Bool(false) => {}
            // A search that sets the limit itself asks whether there is one, and
            // is answered. Its numbers are never all of them.
            Value::Bool(true) if body.get("terminate_after").is_some() && asked.is_none() => {}
            Value::Bool(true) => gaps.push(Gap::EndedEarly),
            _ => unconfirmed = true,
        }
        gaps.extend(unconfirmed.then_some(Gap::Unconfirmed));

        let mut missing = Vec::new();
        if body["track_total_hits"] != false && !hits["total"]["value"].is_u64() {
            missing.push(TOTAL.to_string());
        }
        // Without an index there are no aggregations, and nothing to count.
        if total != Some(0) {
            missing.extend(asked.into_iter().flatten().filter(|(name, one)| !fits(one, &json["aggregations"][name.as_str()])).map(|(name, _)| name.clone()));
        }
        if !missing.is_empty() {
            gaps.push(Gap::Parts(missing));
        }
        if gaps.is_empty() { Answer::Complete(Whole(json)) } else { Answer::Partial(Part { found: json, gaps }) }
    }

    /// The whole answer; anything less is an error.
    pub(crate) fn whole(self) -> anyhow::Result<Whole> {
        match self {
            Answer::Complete(whole) => Ok(whole),
            Answer::Partial(part) => anyhow::bail!("elasticsearch answered in part: {:?}", part.gaps),
            Answer::NotAvailable(error) => Err(error),
        }
    }
}

/// Whether `got` can be the answer to the aggregation `asked`, and to those in
/// it where it has one bucket. The buckets of a list are not looked into.
fn fits(asked: &Value, got: &Value) -> bool {
    const ONE_BUCKET: &[&str] = &["filter", "global", "missing", "nested", "reverse_nested", "sampler"];
    const BUCKETS: &[&str] =
        &["terms", "multi_terms", "rare_terms", "significant_terms", "histogram", "date_histogram", "auto_date_histogram", "range", "date_range", "filters", "composite"];
    const NUMBER: &[&str] = &["cardinality", "value_count"];
    // Of no value at all, `null`.
    const PERHAPS_NUMBER: &[&str] = &["min", "max", "avg", "sum"];
    let is = |kinds: &[&str]| kinds.iter().any(|kind| asked.get(kind).is_some());
    if is(ONE_BUCKET) {
        let inner = asked.get("aggs").or_else(|| asked.get("aggregations")).and_then(Value::as_object);
        got["doc_count"].is_u64() && inner.into_iter().flatten().all(|(name, one)| fits(one, &got[name.as_str()]))
    } else if is(BUCKETS) {
        got["buckets"].is_array() || got["buckets"].is_object()
    } else if is(NUMBER) {
        got["value"].is_number()
    } else if is(PERHAPS_NUMBER) {
        got.get("value").is_some_and(|value| value.is_number() || value.is_null())
    } else {
        got.is_object()
    }
}

/// How much of what a page shows is there, in the answer of the route.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Coverage {
    pub state: State,
    /// Whether the numbers may be set against those of another time.
    pub comparable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<Reason>,
    /// The parts that are not there, in the words of the page. Their values are
    /// `null` or left out, never 0.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Complete,
    Partial,
    Unavailable,
}

/// Why something is missing: a fixed word, and a sentence to show.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Reason {
    pub code: &'static str,
    pub text: String,
}

impl Coverage {
    pub(crate) fn complete() -> Coverage {
        Coverage { state: State::Complete, comparable: true, reasons: Vec::new(), missing: Vec::new() }
    }

    /// `name` gives a part the word the page has for it.
    pub(crate) fn partial(gaps: &[Gap], name: impl Fn(&str) -> String) -> Coverage {
        let missing = gaps.iter().filter_map(|gap| if let Gap::Parts(parts) = gap { Some(parts) } else { None }).flatten().map(|part| name(part)).collect();
        Coverage { state: State::Partial, comparable: false, reasons: gaps.iter().map(Gap::reason).collect(), missing }
    }

    pub(crate) fn unavailable(text: String) -> Coverage {
        Coverage { state: State::Unavailable, comparable: false, reasons: vec![Reason { code: "not_read", text }], missing: Vec::new() }
    }
}

impl Gap {
    fn reason(&self) -> Reason {
        let (code, text) = match self {
            Gap::Shards { lost, of } => ("shards_failed", format!("{lost} of {of} parts of the store did not answer.")),
            Gap::TimedOut => ("timed_out", "The search ran out of time.".into()),
            Gap::EndedEarly => ("ended_early", "The search ended before everything was read.".into()),
            Gap::Unconfirmed => ("unconfirmed", "The store did not confirm that everything was read.".into()),
            Gap::Parts(_) => ("parts_missing", "Some figures are missing from the answer.".into()),
        };
        Reason { code, text }
    }
}

impl Es {
    /// One search over `indices`, answered in one of three kinds. New reads use
    /// this, or [`Es::search_complete`] where a part is of no use.
    pub(crate) async fn ask(&self, indices: &[&str], mut body: Value) -> Answer {
        let answer = match self.search_with_policy(indices, &mut body, false).await {
            Ok(json) => Answer::to(&body, json),
            Err(error) => Answer::NotAvailable(error),
        };
        if let Answer::Partial(part) = &answer {
            tracing::warn!(indices = indices.join(","), gaps = ?part.gaps, "elasticsearch answered in part");
        }
        answer
    }

    /// Every row that `body` finds in `indices`, read page by page from one
    /// snapshot; an error if one could be missing, or if there are more than
    /// `most`. Indices that don't exist have none. `body` has the query, and a
    /// sort that tells every two rows apart.
    pub(crate) async fn every_row(&self, indices: &[&str], mut body: Value, page: u64, most: usize) -> anyhow::Result<Vec<Value>> {
        body["track_total_hits"] = true.into();
        let mut rows = Vec::new();
        let mut after: Option<String> = None;
        let read = loop {
            let found = match self.search_cursor_whole(indices, body.clone(), page, after.as_deref()).await {
                Ok(found) => found,
                Err(error) => break Err(error),
            };
            rows.extend(found.hits);
            after = found.next;
            if after.is_none() {
                break if rows.len() as u64 == found.total { Ok(rows) } else { Err(anyhow::anyhow!("{} of {} rows came", rows.len(), found.total)) };
            }
            if rows.len() > most {
                break Err(anyhow::anyhow!("more than {most} rows"));
            }
        };
        if let (Err(_), Some(cursor)) = (&read, after) {
            self.close_cursor(indices, &body, &cursor).await;
        }
        read
    }
}
