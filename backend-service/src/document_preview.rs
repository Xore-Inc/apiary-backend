//! Still pictures of the pages of a stored PDF file (APIARY#4726).
//!
//! The renderer (apiary-analysis, `payload-analysis/document-pages`) draws
//! them without a network and leaves PNG files and one manifest per document
//! in a directory this service only reads. Nothing of the document itself is
//! in an answer from here: the list has numbers, sizes and states, the other
//! read is one picture.
//!
//! Both reads are an administrator's, like the file. They ask the inventory
//! each time, so a file that is gone takes its pages with it at once; the
//! renderer removes the pictures on its next pass. No share, export or search
//! knows them.

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::host_fs::Root;
use crate::AppState;

const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
const MAX_MANIFEST: u64 = 256 << 10;
/// The renderer's own limits (its `MAX_DOCUMENT_OUTPUT`, `MAX_INPUT`, `MAX_DOCUMENTS`).
const MAX_PICTURE: u64 = 20 << 20;
const MAX_DOCUMENT: u64 = 64 << 20;
const KEPT_DOCUMENTS: u32 = 200;

/// The renderer's record of one document.
#[derive(Debug, Deserialize)]
struct Manifest {
    version: u32,
    sha256: String,
    renderer: String,
    rendered_at: String,
    state: String,
    pages_total: u32,
    order_certain: bool,
    pages: Vec<Drawn>,
}

#[derive(Debug, Deserialize)]
struct Drawn {
    page: u32,
    state: String,
    width: Option<u32>,
    height: Option<u32>,
    sha256: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, utoipa::ToSchema)]
pub struct DocumentPages {
    /// complete, partial, encrypted, failed, waiting, too_large, unsupported or unavailable.
    pub state: &'static str,
    pub label: &'static str,
    /// What the state means for this document, as a sentence.
    pub note: String,
    /// How many pages the document says it has; 0 when that is not known.
    pub pages_total: u32,
    /// The pages the renderer worked on, by their number in the document.
    pub pages: Vec<DocumentPage>,
    pub renderer: Option<String>,
    pub rendered_at: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, utoipa::ToSchema)]
pub struct DocumentPage {
    pub page: u32,
    /// rendered, incomplete, blank, failed or skipped.
    pub state: &'static str,
    pub label: &'static str,
    /// The words for the picture, or for its place when there is none.
    pub text: String,
    /// Whether a picture can be read for it.
    pub has_picture: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

type Failure = (StatusCode, String);
/// Reads at most so many bytes of a file the renderer left, and its full size.
type Read<'a> = &'a (dyn Fn(&str, u64) -> std::io::Result<(Vec<u8>, u64)> + Sync);

fn left_by_renderer(name: &str, cap: u64) -> std::io::Result<(Vec<u8>, u64)> {
    crate::host_fs::host().read(Root::DocumentPages, name, cap)
}

/// The manifest of `hash`, or None when there is no usable one.
fn manifest(read: Read, hash: &str) -> Option<Manifest> {
    let (bytes, size) = read(&format!("{hash}.json"), MAX_MANIFEST).ok()?;
    if size > MAX_MANIFEST {
        return None;
    }
    let found: Manifest = serde_json::from_slice(&bytes).ok()?;
    let in_order = found.pages.windows(2).all(|pair| pair[0].page < pair[1].page);
    (found.version == 1 && found.sha256 == hash && in_order).then_some(found)
}

fn nothing(state: &'static str, label: &'static str, note: String) -> DocumentPages {
    DocumentPages { state, label, note, pages_total: 0, pages: Vec::new(), renderer: None, rendered_at: None }
}

fn page_of(drawn: &Drawn, total: u32) -> DocumentPage {
    let at = format!("Page {} of {total}", drawn.page);
    let (state, label, text) = match drawn.state.as_str() {
        "rendered" => ("rendered", "Shown", at),
        "incomplete" => ("incomplete", "Shown with gaps", format!("{at}. Parts of it could not be drawn")),
        "blank" => ("blank", "Blank", format!("{at}. Nothing is on it")),
        "skipped" => ("skipped", "Left out", format!("{at} was left out: the document reached the limit on time or size")),
        _ => ("failed", "Could not be drawn", format!("{at} could not be drawn")),
    };
    let has_picture = matches!(state, "rendered" | "incomplete" | "blank") && drawn.sha256.is_some();
    DocumentPage { page: drawn.page, state, label, text, has_picture, width: drawn.width, height: drawn.height }
}

/// Free text of the manifest, as far as it is shown.
fn short(text: &str) -> String {
    text.chars().take(64).collect()
}

fn pages_of(found: Manifest) -> DocumentPages {
    let pages: Vec<DocumentPage> = found.pages.iter().map(|drawn| page_of(drawn, found.pages_total)).collect();
    let shown = pages.iter().filter(|page| page.has_picture).count();
    let total = found.pages_total;
    let (state, label, mut note) = match found.state.as_str() {
        "complete" => ("complete", "All pages shown", format!("All {total} pages are shown.")),
        "partial" => ("partial", "Not everything is shown", format!("{shown} of {total} pages are shown.")),
        "encrypted" => ("encrypted", "Needs a password", "The document opens only with a password, so there are no pictures of its pages.".to_string()),
        _ => ("failed", "Could not be drawn", "The document is damaged or uses something the renderer cannot draw.".to_string()),
    };
    if state == "complete" && total == 1 {
        note = "Its only page is shown.".into();
    }
    if let Some(last) = pages.last().filter(|last| last.page < total) {
        note += &format!(" Pictures are made only up to page {}.", last.page);
    }
    if !found.order_certain {
        note += " Its list of pages is damaged, so the numbers may differ from the document's own.";
    }
    DocumentPages { state, label, note, pages_total: total, pages, renderer: Some(short(&found.renderer)), rendered_at: Some(short(&found.rendered_at)) }
}

/// What there is to show for a stored file.
fn answer(inventory: &Value, found: Option<Manifest>, configured: bool) -> DocumentPages {
    if let Some(found) = found {
        return pages_of(found);
    }
    if inventory["KindCode"] != "pdf" {
        return nothing("unsupported", "No page pictures", "Page pictures are made of PDF files only.".into());
    }
    if !configured {
        return nothing("unavailable", "Not available", "This installation makes no page pictures.".into());
    }
    if inventory["Size"].as_u64().unwrap_or(0) > MAX_DOCUMENT {
        return nothing("too_large", "Too large", format!("Page pictures are made of files up to {} MB.", MAX_DOCUMENT >> 20));
    }
    nothing("waiting", "No pictures yet", format!("Pictures are made within a few minutes, for the newest {KEPT_DOCUMENTS} PDF files."))
}

/// The inventory's row of a file that is still stored, and the key its pictures are under.
async fn stored(state: &AppState, hash: &str) -> Result<(String, Value), Failure> {
    let hash = crate::payload_paths::canonical_key(hash).to_lowercase();
    if !crate::payload_paths::is_valid_hash(&hash) {
        return Err((StatusCode::BAD_REQUEST, "invalid payload id".into()));
    }
    let row = state
        .es
        .get_doc(INVENTORY_INDEX, &hash)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?
        // The row outlives the file: it then counts no copies.
        .filter(|row| row["Copies"].as_u64() != Some(0))
        .ok_or((StatusCode::NOT_FOUND, "no such payload".to_string()))?;
    // A capture stored under its MD5 has its SHA-256 in the row.
    let key = row["sha256"].as_str().filter(|sha256| sha256.len() == 64 && crate::payload_paths::is_valid_hash(sha256)).unwrap_or(&hash).to_lowercase();
    Ok((key, row))
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/pages",
    summary = "The pages of a stored PDF file: which have a picture, and why others have none (administrators).",
    params(
        ("hash" = inline(crate::contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
    ),
    responses(
        (status = 200, description = "Success.", body = DocumentPages, content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "Refused for this caller: an administrator's read.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such stored file.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(State(state): State<AppState>, Path(hash): Path<String>) -> Result<Json<DocumentPages>, Failure> {
    let (key, row) = stored(&state, &hash).await?;
    let configured = crate::host_fs::host().configured(Root::DocumentPages);
    Ok(Json(answer(&row, manifest(&left_by_renderer, &key), configured)))
}

/// The picture of one page, exactly as the manifest names it.
fn picture(read: Read, hash: &str, page: u32) -> Option<Vec<u8>> {
    let found = manifest(read, hash)?;
    let digest = found.pages.into_iter().find(|drawn| drawn.page == page)?.sha256?;
    let (bytes, size) = read(&format!("{hash}-{page}.png"), MAX_PICTURE).ok()?;
    let whole = size == bytes.len() as u64 && bytes.starts_with(b"\x89PNG\r\n\x1a\n");
    (whole && crate::mail::hex(&Sha256::digest(&bytes)) == digest).then_some(bytes)
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/pages/{page}",
    summary = "The picture of one page of a stored PDF file (administrators).",
    params(
        ("hash" = inline(crate::contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("page" = inline(u32), Path, description = "The page's number in the document, from 1."),
    ),
    responses(
        (status = 200, description = "The picture.", body = Vec<u8>, content_type = "image/png"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "Refused for this caller: an administrator's read.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such stored file, or no picture of that page.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn read(State(state): State<AppState>, Path((hash, page)): Path<(String, u32)>) -> Result<impl IntoResponse, Failure> {
    let (key, _) = stored(&state, &hash).await?;
    let bytes = picture(&left_by_renderer, &key, page).ok_or((StatusCode::NOT_FOUND, "no picture of that page".to_string()))?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        bytes,
    ))
}

#[cfg(test)]
#[path = "document_preview_tests.rs"]
mod tests;
