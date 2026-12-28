//! #4654: per-collector capture-loss windows, so a quiet sensor can be told
//! apart from one that loses what it should see.
//!
//! Two measurements, never combined: Suricata's cumulative kernel counters and
//! Zeek's estimate from TCP acknowledgements. Both arrive in
//! `capture-stats-v1-*`, one record a minute and one every 15 minutes, apart
//! from the event indices so that they never count as something a sensor saw.

use serde::Serialize;
use serde_json::{json, Value};

use crate::es::Es;

const CAPTURE_STATS_INDEX: &str = "capture-stats-v1-*";
const WINDOW_S: i64 = 3600;
const WINDOWS: i64 = 24;
/// Share of a window that has to be measured before it can read as healthy.
const MIN_COVERAGE: f64 = 0.75;
const LOSS_THRESHOLD: f64 = 0.01;
/// Windows in a row above the threshold before the loss counts as sustained.
const SUSTAINED_WINDOWS: usize = 3;

struct Collector {
    id: &'static str,
    label: &'static str,
    measure: &'static str,
    volume_unit: &'static str,
    interval_s: i64,
    min_volume: u64,
}

const SURICATA: Collector = Collector {
    id: "suricata",
    label: "Suricata (edge)",
    measure: "Packets the kernel dropped, out of all packets it saw on the one capture interface. Says nothing about traffic that never reached the interface.",
    volume_unit: "packets",
    interval_s: 60,
    min_volume: 1000,
};

const ZEEK_MEASURE: &str = "Estimate of TCP data that was acknowledged but never seen, out of all acknowledgements on the one capture interface. TCP only; one-way visibility raises it as well as loss does.";

const ZEEK: [Collector; 2] = [
    Collector { id: "zeek", label: "Zeek (edge)", measure: ZEEK_MEASURE, volume_unit: "acknowledgements", interval_s: 900, min_volume: 100 },
    Collector { id: "zeek-proxy", label: "Zeek (relay side)", measure: ZEEK_MEASURE, volume_unit: "acknowledgements", interval_s: 900, min_volume: 100 },
];

#[derive(Serialize)]
pub struct CaptureHealth {
    pub window_seconds: i64,
    pub loss_threshold: f64,
    pub collectors: Vec<CollectorHealth>,
}

#[derive(Serialize)]
pub struct CollectorHealth {
    pub id: String,
    pub label: String,
    /// The newest window's state, or `stale` (nothing for three intervals),
    /// `not_collected` (nothing at all) or `unavailable` (the read failed).
    pub state: String,
    pub sustained_loss: bool,
    pub measure: String,
    pub volume_unit: String,
    pub min_volume: u64,
    pub interval_seconds: i64,
    /// Where the records behind the windows are.
    pub source: String,
    /// Time of the newest record, and when it was indexed.
    pub last_sample: String,
    pub last_ingest: String,
    /// Newest first.
    pub windows: Vec<CaptureWindow>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct CaptureWindow {
    pub from: String,
    pub to: String,
    /// ok / loss / insufficient_traffic / incomplete /
    /// counters_unavailable / no_data
    pub state: String,
    pub lost: u64,
    pub total: u64,
    pub loss_ratio: Option<f64>,
    pub covered_seconds: i64,
    pub samples: u64,
    /// The counters restarted inside the window.
    pub reset: bool,
}

/// One record as read: its own time, and the counters if it carried them.
#[derive(Clone, Copy)]
struct Sample {
    at: i64,
    /// Suricata: uptime, packets seen, packets dropped (all cumulative).
    /// Zeek: seconds covered, acknowledgements, gaps (this record only).
    counters: Option<[u64; 3]>,
}

/// What one record adds to the window its time falls into.
#[derive(Default)]
struct Span {
    at: i64,
    covered_s: i64,
    lost: u64,
    total: u64,
    reset: bool,
    unavailable: bool,
}

/// Cumulative counters become differences between neighbours of one run.
fn counter_spans(samples: &[Sample], interval_s: i64) -> Vec<Span> {
    let max_gap = interval_s * 5 / 2;
    let mut spans = Vec::new();
    let mut previous: Option<(i64, [u64; 3])> = None;
    for sample in samples {
        let mut span = Span { at: sample.at, ..Span::default() };
        match sample.counters {
            None => span.unavailable = true,
            Some([uptime, total, lost]) => {
                if let Some((at, [before_uptime, before_total, before_lost])) = previous {
                    let elapsed = sample.at - at;
                    if elapsed <= 0 {
                        continue;
                    }
                    let restarted = uptime < before_uptime
                        || total < before_total
                        || lost < before_lost
                        || (uptime.saturating_sub(before_uptime)).abs_diff(elapsed.unsigned_abs()) > max_gap.unsigned_abs();
                    if restarted {
                        span.reset = true;
                    } else if elapsed <= WINDOW_S {
                        // Records missing in between lose no count, the
                        // counters are cumulative, but the time was not
                        // watched and does not count as covered.
                        span.total = total - before_total;
                        span.lost = lost - before_lost;
                        if elapsed <= max_gap {
                            span.covered_s = elapsed;
                        }
                    }
                }
                previous = Some((sample.at, [uptime, total, lost]));
            }
        }
        spans.push(span);
    }
    spans
}

fn interval_spans(samples: &[Sample]) -> Vec<Span> {
    samples
        .iter()
        .map(|sample| match sample.counters {
            Some([covered, total, lost]) => Span { at: sample.at, covered_s: covered.try_into().unwrap_or(i64::MAX), total, lost, ..Span::default() },
            None => Span { at: sample.at, unavailable: true, ..Span::default() },
        })
        .collect()
}

fn rfc3339(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default()
}

/// The last 24 hours in hour-long windows ending now, newest first.
fn windows(spans: &[Span], min_volume: u64, now: i64) -> Vec<CaptureWindow> {
    (0..WINDOWS)
        .map(|index| {
            let to = now - index * WINDOW_S;
            let from = to - WINDOW_S;
            let (mut lost, mut total, mut covered, mut samples, mut unavailable, mut reset) = (0, 0, 0, 0, 0, false);
            for span in spans.iter().filter(|span| span.at > from && span.at <= to) {
                samples += 1;
                lost = u64::saturating_add(lost, span.lost);
                total = u64::saturating_add(total, span.total);
                covered = i64::saturating_add(covered, span.covered_s);
                reset |= span.reset;
                unavailable += u64::from(span.unavailable);
            }
            let covered = covered.min(WINDOW_S);
            let ratio = (total > 0).then(|| lost as f64 / total as f64);
            let state = if samples == 0 {
                "no_data"
            } else if unavailable == samples {
                "counters_unavailable"
            } else if total >= min_volume && ratio.is_some_and(|ratio| ratio >= LOSS_THRESHOLD) {
                // Loss that was seen stays evidence however patchy the window.
                "loss"
            } else if reset || (covered as f64) < MIN_COVERAGE * WINDOW_S as f64 {
                "incomplete"
            } else if total < min_volume {
                "insufficient_traffic"
            } else {
                "ok"
            };
            CaptureWindow {
                from: rfc3339(from),
                to: rfc3339(to),
                state: state.to_string(),
                lost,
                total,
                loss_ratio: ratio,
                covered_seconds: covered,
                samples,
                reset,
            }
        })
        .collect()
}

fn collector_health(collector: &Collector, mut samples: Vec<Sample>, last_ingest: String, now: i64) -> CollectorHealth {
    samples.sort_by_key(|sample| sample.at);
    // A record read twice by the shipper must not count twice.
    samples.dedup_by_key(|sample| sample.at);
    let spans = if collector.id == SURICATA.id {
        counter_spans(&samples, collector.interval_s)
    } else {
        interval_spans(&samples)
    };
    let windows = windows(&spans, collector.min_volume, now);
    let last = samples.last().map(|sample| sample.at);
    let state = match last {
        None => "not_collected",
        Some(at) if now - at > 3 * collector.interval_s => "stale",
        Some(_) => windows[0].state.as_str(),
    }
    .to_string();
    CollectorHealth {
        id: collector.id.to_string(),
        label: collector.label.to_string(),
        state,
        sustained_loss: windows.iter().take(SUSTAINED_WINDOWS).all(|window| window.state == "loss"),
        measure: collector.measure.to_string(),
        volume_unit: collector.volume_unit.to_string(),
        min_volume: collector.min_volume,
        interval_seconds: collector.interval_s,
        source: format!("{CAPTURE_STATS_INDEX}, logset {}", collector.id),
        last_sample: last.map(rfc3339).unwrap_or_default(),
        last_ingest,
        windows,
    }
}

fn suricata_sample(source: &Value) -> Option<Sample> {
    let eve = &source["suricata"]["eve"];
    // Suricata writes the offset without a colon, which is not RFC 3339.
    let at = chrono::DateTime::parse_from_str(eve["timestamp"].as_str()?, "%Y-%m-%dT%H:%M:%S%.f%z").ok()?.timestamp();
    let stats = &eve["stats"];
    let counters = match (
        stats["uptime"].as_u64(),
        stats["capture"]["kernel_packets"].as_u64(),
        stats["capture"]["kernel_drops"].as_u64(),
    ) {
        // The kernel's packet count already includes the dropped ones.
        (Some(uptime), Some(packets), Some(drops)) => Some([uptime, packets, drops]),
        _ => None,
    };
    Some(Sample { at, counters })
}

fn zeek_sample(source: &Value) -> Option<Sample> {
    let zeek = &source["zeek"];
    let at = zeek["ts"].as_f64()? as i64;
    let counters = match (zeek["ts_delta"].as_f64(), zeek["acks"].as_u64(), zeek["gaps"].as_u64()) {
        (Some(covered), Some(acks), Some(gaps)) => Some([covered as u64, acks, gaps]),
        _ => None,
    };
    Some(Sample { at, counters })
}

async fn read(es: &Es, collector: &Collector, now: i64) -> CollectorHealth {
    // One window more than shown, so the oldest has a record to count from.
    let body = json!({
        "size": (WINDOWS + 1) * WINDOW_S / collector.interval_s + 100,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "suricata.eve.timestamp", "suricata.eve.stats", "zeek.ts", "zeek.ts_delta", "zeek.acks", "zeek.gaps"],
        "query": {"bool": {"filter": [
            {"term": {"logset": collector.id}},
            {"range": {"@timestamp": {"gte": format!("now-{}h", WINDOWS + 1)}}}
        ]}}
    });
    let result = match es.search_index(&[CAPTURE_STATS_INDEX], body).await {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(collector = collector.id, %error, "capture statistics could not be read");
            let mut health = collector_health(collector, Vec::new(), String::new(), now);
            health.state = "unavailable".to_string();
            return health;
        }
    };
    let hits = result["hits"]["hits"].as_array().cloned().unwrap_or_default();
    let last_ingest = hits.first().and_then(|hit| hit["_source"]["@timestamp"].as_str()).unwrap_or("").to_string();
    let parse = if collector.id == SURICATA.id { suricata_sample } else { zeek_sample };
    let samples = hits.iter().filter_map(|hit| parse(&hit["_source"])).collect();
    collector_health(collector, samples, last_ingest, now)
}

pub(crate) async fn load(es: &Es) -> CaptureHealth {
    let now = chrono::Utc::now().timestamp();
    let (suricata, zeek, proxy) = tokio::join!(read(es, &SURICATA, now), read(es, &ZEEK[0], now), read(es, &ZEEK[1], now));
    CaptureHealth { window_seconds: WINDOW_S, loss_threshold: LOSS_THRESHOLD, collectors: vec![suricata, zeek, proxy] }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000;

    /// One record a minute over the last `minutes`, each adding `seen`
    /// packets of which `dropped` were lost.
    fn minutes(minutes: i64, seen: u64, dropped: u64) -> Vec<Sample> {
        (0..=minutes)
            .map(|i| Sample { at: NOW - (minutes - i) * 60, counters: Some([1000 + i as u64 * 60, i as u64 * seen, i as u64 * dropped]) })
            .collect()
    }

    fn suricata(samples: Vec<Sample>) -> CollectorHealth {
        collector_health(&SURICATA, samples, String::new(), NOW)
    }

    #[test]
    fn loss_and_a_quiet_hour_read_differently() {
        // 1000 packets seen, 10 of them dropped.
        let mut lossy = minutes(60, 0, 0);
        lossy.last_mut().unwrap().counters = Some([4600, 1000, 10]);
        let lossy = suricata(lossy);
        assert_eq!((lossy.windows[0].state.as_str(), lossy.windows[0].loss_ratio), ("loss", Some(0.01)));
        // The same records with counters that did not move.
        let quiet = suricata(minutes(60, 0, 0));
        assert_eq!((quiet.state.as_str(), quiet.windows[0].loss_ratio), ("insufficient_traffic", None));
        let healthy = suricata(minutes(60, 100, 0));
        assert_eq!((healthy.state.as_str(), healthy.windows[0].total), ("ok", 6000));
        assert!(!healthy.sustained_loss);
    }

    #[test]
    fn a_reset_gives_no_negative_rate_and_no_healthy_window() {
        let mut samples = minutes(60, 100, 0);
        // Restart half way: counters and uptime begin again.
        for (i, sample) in samples.iter_mut().enumerate().skip(30) {
            let run = i as u64 - 30;
            sample.counters = Some([run * 60, run * 100, 0]);
        }
        let health = suricata(samples);
        assert_eq!((health.state.as_str(), health.windows[0].reset), ("incomplete", true));
        assert_eq!(health.windows[0].total, 5900);
    }

    #[test]
    fn missing_records_are_not_a_healthy_window_and_keep_their_count() {
        let mut samples = minutes(60, 100, 0);
        samples.drain(10..40);
        let health = suricata(samples);
        assert_eq!(health.windows[0].state, "incomplete");
        assert_eq!(health.windows[0].total, 6000);
        assert_eq!(health.windows[0].covered_seconds, 29 * 60);
        assert_eq!(health.windows[2].state, "no_data");
    }

    #[test]
    fn silence_is_stale_and_never_anything_at_all_is_not_collected() {
        let mut samples = minutes(60, 100, 0);
        samples.truncate(50);
        assert_eq!(suricata(samples).state, "stale");
        assert_eq!(suricata(Vec::new()).state, "not_collected");
        let blind = vec![Sample { at: NOW, counters: None }];
        assert_eq!(suricata(blind).state, "counters_unavailable");
    }

    #[test]
    fn three_lossy_hours_in_a_row_are_sustained() {
        let health = suricata(minutes(180, 100, 5));
        assert_eq!(health.state, "loss");
        assert!(health.sustained_loss);
        assert!(!suricata(minutes(120, 100, 5)).sustained_loss);
    }

    #[test]
    fn zeek_sums_its_own_intervals_and_stays_apart() {
        let record = |ago: i64, acks: u64, gaps: u64| {
            zeek_sample(&json!({"zeek": {"ts": (NOW - ago) as f64 + 0.5, "ts_delta": 900.0, "acks": acks, "gaps": gaps}})).unwrap()
        };
        let health = |records| collector_health(&ZEEK[0], records, String::new(), NOW);
        let lossy = health(vec![record(1, 100, 5), record(901, 100, 0), record(1801, 100, 0), record(2701, 100, 0)]);
        assert_eq!((lossy.windows[0].state.as_str(), lossy.windows[0].lost, lossy.windows[0].total), ("loss", 5, 400));
        // Zeek's own zero with nothing acknowledged is not a healthy zero.
        let idle = health((0..4).map(|i| record(1 + i * 900, 0, 0)).collect());
        assert_eq!(idle.state, "insufficient_traffic");
        assert_eq!(health(vec![record(1, 5000, 0)]).state, "incomplete");
        // Read twice, two records are still half an hour.
        let twice = health(vec![record(1, 100, 0), record(1, 100, 0), record(901, 100, 0), record(901, 100, 0)]);
        assert_eq!((twice.windows[0].state.as_str(), twice.windows[0].total), ("incomplete", 200));
    }

    #[test]
    fn reads_the_record_as_filebeat_ships_it() {
        let sample = suricata_sample(&json!({"suricata": {"eve": {
            "timestamp": "2026-12-27T09:31:00.123456+0100",
            "stats": {"uptime": 93784, "capture": {"kernel_packets": 1000000, "kernel_drops": 1234}}
        }}}))
        .unwrap();
        assert_eq!(sample.at, chrono::DateTime::parse_from_rfc3339("2026-12-27T08:31:00Z").unwrap().timestamp());
        assert_eq!(sample.counters, Some([93784, 1000000, 1234]));
    }
}
