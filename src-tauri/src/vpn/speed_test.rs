//! On-device speed test module
//!
//! Measures actual throughput through the VPN tunnel by downloading
//! and uploading test data to the speed-test endpoint on the Birdo API host (api.birdo.app, see
//! `commands/speed_test.rs`).
//!
//! The speed test:
//! - Downloads a fixed payload (e.g. 10MB) and measures throughput
//! - Uploads a random payload (e.g. 5MB) and measures throughput
//! - Reports download/upload Mbps and latency
//!
//! Privacy: No user data is transmitted. Only random/zero-filled payloads.

use serde::Serialize;
use std::time::Instant;

/// Speed test result reported to the frontend
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestResult {
    /// Download speed in Mbps
    pub download_mbps: f64,
    /// Upload speed in Mbps
    pub upload_mbps: f64,
    /// Latency in milliseconds (ICMP or HTTP)
    pub latency_ms: u32,
    /// Jitter in milliseconds (stddev of latency samples)
    pub jitter_ms: u32,
    /// Total bytes downloaded during test
    pub bytes_downloaded: u64,
    /// Total bytes uploaded during test
    pub bytes_uploaded: u64,
    /// Test duration in seconds
    pub duration_seconds: f64,
    /// Server endpoint used
    pub server_endpoint: String,
}

/// Download speed test — fetches a binary payload from the speed test endpoint
pub async fn measure_download(
    client: &reqwest::Client,
    speed_test_url: &str,
    size_bytes: u64,
    token: Option<&str>,
) -> Result<(f64, u64), String> {
    let url = format!("{}/download?size={}", speed_test_url, size_bytes);

    let start = Instant::now();
    let mut req = client.get(&url);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let response = req
        .send()
        .await
        .map_err(|e| format!("Download request failed: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("Download returned status {}", response.status()));
    }

    // Guard against a malicious/misbehaving server returning a far larger body
    // than requested, which would otherwise be buffered entirely into RAM.
    // Allow some slack (4x + 1MB) over the requested size before rejecting.
    let max_bytes = size_bytes.saturating_mul(4).saturating_add(1024 * 1024);
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes {
            return Err(format!(
                "Download body too large: {} bytes (max {})",
                content_length, max_bytes
            ));
        }
    }

    // P1-dk-speedtest-unbounded-body: the Content-Length check above only holds
    // when the server declares a length. Stream the body and count, so the cap
    // is enforced regardless of what the server sends (chunked, lying, etc).
    let mut response = response;
    let mut bytes_received: u64 = 0;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Failed to read download body: {}", e))?
    {
        bytes_received = bytes_received.saturating_add(chunk.len() as u64);
        if bytes_received > max_bytes {
            return Err(format!(
                "Download body too large: > {} bytes (max {})",
                bytes_received, max_bytes
            ));
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    let mbps = if elapsed > 0.0 {
        (bytes_received as f64 * 8.0) / (elapsed * 1_000_000.0)
    } else {
        0.0
    };

    Ok((mbps, bytes_received))
}

/// Upload speed test — sends a random payload to the speed test endpoint
pub async fn measure_upload(
    client: &reqwest::Client,
    speed_test_url: &str,
    size_bytes: usize,
    token: Option<&str>,
) -> Result<(f64, u64), String> {
    let url = format!("{}/upload", speed_test_url);
    // Zero-filled payload — speed-test content is irrelevant (no user data is sent).
    let payload = vec![0u8; size_bytes];

    let start = Instant::now();
    let mut req = client.post(&url).body(payload);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let response = req
        .send()
        .await
        .map_err(|e| format!("Upload request failed: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("Upload returned status {}", response.status()));
    }

    let elapsed = start.elapsed().as_secs_f64();
    let bytes_sent = size_bytes as u64;
    let mbps = if elapsed > 0.0 {
        (bytes_sent as f64 * 8.0) / (elapsed * 1_000_000.0)
    } else {
        0.0
    };

    Ok((mbps, bytes_sent))
}

/// Measure latency by timing multiple small HTTP requests
pub async fn measure_latency(
    client: &impl Fn() -> Result<reqwest::Client, String>,
    speed_test_url: &str,
    samples: u32,
    token: Option<&str>,
) -> Result<(u32, u32), String> {
    let mut latencies = Vec::with_capacity(samples as usize);

    for _ in 0..samples {
        let url = format!("{}/ping", speed_test_url);
        let start = Instant::now();
        let mut req = client()?.get(&url);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        match req.send().await {
            Ok(_) => latencies.push(start.elapsed().as_millis() as f64),
            Err(e) => tracing::warn!("Latency ping sample failed: {}", e),
        }
    }

    // Distinguish "all samples failed" (endpoint unreachable) from a genuine 0ms
    // result. Returning Err lets the frontend surface a real failure instead of
    // displaying misleading zero metrics.
    if latencies.is_empty() {
        return Err("All latency samples failed (speed-test endpoint unreachable)".to_string());
    }

    let avg = latencies.iter().sum::<f64>() / latencies.len() as f64;
    let variance =
        latencies.iter().map(|l| (l - avg).powi(2)).sum::<f64>() / latencies.len() as f64;
    let jitter = variance.sqrt();

    Ok((avg as u32, jitter as u32))
}

/// Run a complete speed test. `client` is asked again for each request
/// (`BirdoApi::http_client`).
pub async fn run_speed_test(
    client: impl Fn() -> Result<reqwest::Client, String>,
    speed_test_url: &str,
    server_endpoint: &str,
    token: Option<&str>,
) -> Result<SpeedTestResult, String> {
    let start = Instant::now();

    // 1. Latency (5 samples)
    let (latency_ms, jitter_ms) = measure_latency(&client, speed_test_url, 5, token).await?;

    // 2. Download test (10MB)
    let (download_mbps, bytes_downloaded) =
        measure_download(&client()?, speed_test_url, 10 * 1024 * 1024, token).await?;

    // 3. Upload test (5MB)
    let (upload_mbps, bytes_uploaded) =
        measure_upload(&client()?, speed_test_url, 5 * 1024 * 1024, token).await?;

    let duration_seconds = start.elapsed().as_secs_f64();

    Ok(SpeedTestResult {
        download_mbps,
        upload_mbps,
        latency_ms,
        jitter_ms,
        bytes_downloaded,
        bytes_uploaded,
        duration_seconds,
        server_endpoint: server_endpoint.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::connections::counting::{plain, Server};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The app's clients can start over between two pings.
    #[tokio::test]
    async fn every_ping_asks_for_the_client_again() {
        let server = Server::start().await;
        let asked = AtomicUsize::new(0);
        let client = || {
            asked.fetch_add(1, Ordering::SeqCst);
            plain().map_err(|e| e.to_string())
        };
        measure_latency(&client, &server.url, 3, None)
            .await
            .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }
}
