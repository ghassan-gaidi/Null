//! Release update CLI (Task 7): `check` verifies a manifest+binary pair
//! against explicit release keys (zero writes); `apply` verifies then
//! installs via temp-file + atomic rename; `fetch` downloads
//! manifest+binary from a Tor `.onion` service (HTTP over the Tor
//! SOCKS stream), verifies in RAM through the same path, and writes
//! nothing unless `--to` installs. Trust comes from signatures, never
//! the transport — the onion fetch is untrusted delivery only.
//!
//! Posture: the installed binary is the single deliberate on-disk
//! artifact (explicit `--to`, never implied). Secrets stay RAM-only.

use anyhow::Result;
use ed25519_dalek::VerifyingKey;
use null_update::{UpdateManifest, UpdateStore};

use super::UpdateCmd;

fn flag_or_env(flag: &Option<String>, env: &str, what: &str) -> Result<String> {
    match flag {
        Some(v) => Ok(v.clone()),
        None => std::env::var(env)
            .map_err(|_| anyhow::anyhow!("missing {what}: pass the flag or set {env}")),
    }
}

fn hex_bytes(h: &str, what: &str) -> Result<Vec<u8>> {
    let h = h.trim();
    if !h.len().is_multiple_of(2) || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("{what} must be even-length hex");
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|e| anyhow::anyhow!("{what}: {e}")))
        .collect()
}

fn parse_release_vk(hex: &str) -> Result<VerifyingKey> {
    let b = hex_bytes(hex, "--release-vk")?;
    let arr: [u8; 32] = b
        .try_into()
        .map_err(|_| anyhow::anyhow!("--release-vk must decode to 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| anyhow::anyhow!("bad ed25519 vk: {e}"))
}

fn parse_slh_vk(hex: &str) -> Result<Vec<u8>> {
    let b = hex_bytes(hex, "--release-vk-slh")?;
    if b.len() != 32 {
        anyhow::bail!("--release-vk-slh must decode to 32 bytes (SLH-DSA-SHA2-128s)");
    }
    Ok(b)
}

/// Release binaries are small; refuse absurd inputs before hashing.
const BINARY_MAX_BYTES: usize = 256 * 1024 * 1024;

struct Verified {
    manifest: UpdateManifest,
    binary: Vec<u8>,
}

fn parse_keys(
    vk_hex: &Option<String>,
    slh_hex: &Option<String>,
    current: &Option<String>,
) -> Result<(VerifyingKey, Vec<u8>, u64)> {
    let vk = parse_release_vk(&flag_or_env(vk_hex, "NULL_RELEASE_VK", "--release-vk")?)?;
    let slh = parse_slh_vk(&flag_or_env(
        slh_hex,
        "NULL_RELEASE_VK_SLH",
        "--release-vk-slh",
    )?)?;
    let current_version: u64 = flag_or_env(current, "NULL_CURRENT_VERSION", "--current-version")?
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("--current-version must be a u64 shipment number"))?;
    Ok((vk, slh, current_version))
}

/// Verify floor → Ed25519 → SLH-DSA → binary SHA3, in that order (the
/// store enforces exactly this). Writes nothing. Shared by the file
/// verbs and the onion fetch (bytes already in RAM).
fn verify_bytes(
    manifest_bytes: &[u8],
    binary: &[u8],
    vk_hex: &Option<String>,
    slh_hex: &Option<String>,
    current: &Option<String>,
) -> Result<Verified> {
    let (vk, slh, current_version) = parse_keys(vk_hex, slh_hex, current)?;
    let manifest =
        UpdateManifest::from_bytes(manifest_bytes).map_err(|e| anyhow::anyhow!("manifest: {e}"))?;
    if binary.len() > BINARY_MAX_BYTES {
        anyhow::bail!(
            "binary too large (>{} MiB)",
            BINARY_MAX_BYTES / (1024 * 1024)
        );
    }
    let mut store = UpdateStore::new(vk, slh, current_version);
    store
        .offer(manifest.clone(), binary)
        .map_err(|e| anyhow::anyhow!("offer rejected: {e}"))?;
    Ok(Verified {
        manifest,
        binary: binary.to_vec(),
    })
}

fn verify(
    manifest_path: &str,
    binary_path: &str,
    vk_hex: &Option<String>,
    slh_hex: &Option<String>,
    current: &Option<String>,
) -> Result<Verified> {
    let manifest_bytes =
        std::fs::read(manifest_path).map_err(|e| anyhow::anyhow!("read manifest: {e}"))?;
    let binary = std::fs::read(binary_path).map_err(|e| anyhow::anyhow!("read binary: {e}"))?;
    verify_bytes(&manifest_bytes, &binary, vk_hex, slh_hex, current)
}

/// Install via temp-file in the target dir + fsync + atomic rename.
/// The single deliberate on-disk write in the update surface.
fn install(binary: &[u8], to: &str) -> Result<()> {
    let to = std::path::PathBuf::from(to);
    let parent = to
        .parent()
        .ok_or_else(|| anyhow::anyhow!("--to has no parent dir"))?;
    if !parent.is_dir() {
        anyhow::bail!(
            "target dir does not exist (not created implicitly): {}",
            parent.display()
        );
    }
    let tmp = parent.join(format!(".null-update-tmp-{}", std::process::id()));
    let cleanup = |e: anyhow::Error| {
        let _ = std::fs::remove_file(&tmp);
        e
    };
    (|| -> Result<()> {
        std::fs::write(&tmp, binary).map_err(|e| anyhow::anyhow!("write tmp: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| anyhow::anyhow!("chmod tmp: {e}"))?;
        }
        std::fs::File::open(&tmp)?
            .sync_all()
            .map_err(|e| anyhow::anyhow!("fsync tmp: {e}"))?;
        std::fs::rename(&tmp, &to).map_err(|e| anyhow::anyhow!("rename into place: {e}"))?;
        Ok(())
    })()
    .map_err(cleanup)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Onion fetch: minimal HTTP/1.1 GET over a Tor SOCKS5 stream.
// Tor encrypts to the onion service, so plain http is used deliberately
// (no TLS stack in the tree); hosts are restricted to .onion fail-closed.
// ---------------------------------------------------------------------------

const TOR_SOCKS_PORT: u16 = 9050;
const MANIFEST_MAX_BYTES: usize = 1024 * 1024;

struct FetchTarget {
    host: String,
    port: u16,
    base: String,
}

fn parse_fetch_url(url: &str) -> Result<FetchTarget> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        anyhow::anyhow!(
            "update fetch requires an http://…onion URL (Tor provides transport \
             encryption to the onion service; this build has no TLS stack)"
        )
    })?;
    if rest.contains('@') {
        anyhow::bail!("userinfo in update URL is not allowed");
    }
    if rest.contains('#') {
        anyhow::bail!("fragment in update URL is not allowed");
    }
    if rest.contains('?') {
        anyhow::bail!("query in update URL is not allowed (fixed paths are appended)");
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    let (host_raw, port) = match authority.split_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("bad port in update URL: {p:?}"))?;
            if port == 0 {
                anyhow::bail!("port 0 in update URL");
            }
            (h, port)
        }
        None => (authority, 80),
    };
    let host = host_raw.to_ascii_lowercase();
    if !host.ends_with(".onion") || host.len() <= ".onion".len() {
        anyhow::bail!("update fetch is .onion-only (fail-closed, no clearnet): {host_raw:?}");
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        anyhow::bail!("invalid host in update URL: {host_raw:?}");
    }
    let base = match path.trim_matches('/') {
        "" => String::new(),
        p => format!("/{p}"),
    };
    Ok(FetchTarget { host, port, base })
}

fn decode_chunked(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    loop {
        let line_end = (i..data.len().saturating_sub(1))
            .find(|&j| &data[j..j + 2] == b"\r\n")
            .ok_or_else(|| anyhow::anyhow!("truncated chunk header"))?;
        let line = String::from_utf8_lossy(&data[i..line_end]);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| anyhow::anyhow!("bad chunk size: {size_str:?}"))?;
        i = line_end + 2;
        if size == 0 {
            break;
        }
        if out.len() + size > cap {
            anyhow::bail!("response body too large (>{} bytes)", cap);
        }
        if i + size > data.len() {
            anyhow::bail!("truncated chunk body");
        }
        out.extend_from_slice(&data[i..i + size]);
        i += size;
        if data.get(i..i + 2) != Some(b"\r\n") {
            anyhow::bail!("missing CRLF after chunk");
        }
        i += 2;
    }
    Ok(out)
}

async fn http_get(
    mut stream: tokio::net::TcpStream,
    host: &str,
    path: &str,
    cap: usize,
) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: */*\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("send HTTP request: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if std::time::Instant::now() > deadline {
            anyhow::bail!("HTTP read timed out (300s deadline)");
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("HTTP read timed out (30s idle)"))?
            .map_err(|e| anyhow::anyhow!("HTTP read: {e}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > cap + 64 * 1024 {
            anyhow::bail!("response too large (>{} bytes)", cap);
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response (no header terminator)"))?;
    let header = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = header.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line: {status_line:?}"))?;
    if status != 200 {
        anyhow::bail!("HTTP {status} for {path}");
    }
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "content-length" => {
                    content_length = v.trim().parse().ok();
                }
                _ => {}
            }
        }
    }
    let body = &raw[split + 4..];
    if chunked {
        return decode_chunked(body, cap);
    }
    if let Some(n) = content_length {
        if body.len() != n {
            anyhow::bail!("content-length mismatch: declared {n}, got {}", body.len());
        }
    }
    if body.len() > cap {
        anyhow::bail!("response body too large (>{} bytes)", cap);
    }
    Ok(body.to_vec())
}

async fn fetch_path(
    transport: &null_transport::TorTransport,
    target: &FetchTarget,
    path: &str,
    cap: usize,
    socks_port: u16,
) -> Result<Vec<u8>> {
    let conn = tokio::time::timeout(
        // Onion circuit establishment on first contact takes tens of
        // seconds (descriptor fetch + intro); 60s was too tight live.
        std::time::Duration::from_secs(180),
        transport.dial_live_ep(&target.host, target.port),
    )
    .await
    .map_err(|_| anyhow::anyhow!("tor dial timed out"))?
    .map_err(|e| {
        anyhow::anyhow!(
            "tor dial failed (is Tor running with SOCKS on 127.0.0.1:{socks_port}?): {e}"
        )
    })?;
    let stream = conn
        .into_stream()
        .ok_or_else(|| anyhow::anyhow!("no live stream from tor dial"))?;
    http_get(stream, &target.host, path, cap).await
}

/// Fetch `{base}/manifest.json` then `{base}/null` from a .onion service
/// over Tor. Returns raw bytes; verification happens in `verify_bytes`.
async fn fetch_url(url: &str, socks_port: u16) -> Result<(Vec<u8>, Vec<u8>)> {
    let target = parse_fetch_url(url)?;
    let mut cfg = null_transport::DaemonConfig::tor_default();
    cfg.socks_port = socks_port;
    let transport = null_transport::TorTransport::new(cfg);
    let manifest = fetch_path(
        &transport,
        &target,
        &format!("{}/manifest.json", target.base),
        MANIFEST_MAX_BYTES,
        socks_port,
    )
    .await?;
    let binary = fetch_path(
        &transport,
        &target,
        &format!("{}/null", target.base),
        BINARY_MAX_BYTES,
        socks_port,
    )
    .await?;
    Ok((manifest, binary))
}

pub async fn dispatch(cmd: UpdateCmd) -> Result<()> {
    match cmd {
        UpdateCmd::Check {
            manifest,
            binary,
            release_vk,
            release_vk_slh,
            current_version,
        } => {
            let v = verify(
                &manifest,
                &binary,
                &release_vk,
                &release_vk_slh,
                &current_version,
            )?;
            println!(
                "OFFER version={} sha3={} lock={}",
                v.manifest.version, v.manifest.sha3_256_hex, v.manifest.cargo_lock_digest_hex
            );
            println!("OK adoptable update verified; nothing written");
        }
        UpdateCmd::Apply {
            manifest,
            binary,
            release_vk,
            release_vk_slh,
            current_version,
            to,
        } => {
            let v = verify(
                &manifest,
                &binary,
                &release_vk,
                &release_vk_slh,
                &current_version,
            )?;
            install(&v.binary, &to)?;
            println!("installed version={} to={}", v.manifest.version, to);
        }
        UpdateCmd::Fetch {
            url,
            release_vk,
            release_vk_slh,
            current_version,
            to,
        } => {
            let url = flag_or_env(&url, "NULL_UPDATE_URL", "--url")?;
            let (manifest_bytes, binary) = fetch_url(&url, TOR_SOCKS_PORT).await?;
            let v = verify_bytes(
                &manifest_bytes,
                &binary,
                &release_vk,
                &release_vk_slh,
                &current_version,
            )?;
            println!(
                "OFFER version={} sha3={} lock={}",
                v.manifest.version, v.manifest.sha3_256_hex, v.manifest.cargo_lock_digest_hex
            );
            match &to {
                Some(to) => {
                    install(&v.binary, to)?;
                    println!("installed version={} to={}", v.manifest.version, to);
                }
                None => println!("OK adoptable update verified; nothing written"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    struct Fixture {
        manifest_bytes: Vec<u8>,
        binary: Vec<u8>,
        vk_hex: String,
        slh_hex: String,
    }

    fn fixture(version: u64, binary: &[u8]) -> Fixture {
        // from_bytes(random seed) == SigningKey::generate()'s internals;
        // avoids the rand_core version split (see null-update tests).
        let mut seed = [0u8; 32];
        {
            use rand::RngCore as _;
            rand::rngs::OsRng.fill_bytes(&mut seed);
        }
        let sk = SigningKey::from_bytes(&seed);
        let sk_slh = null_update::slh::SlhReleaseKey::generate();
        let m = null_update::sign_manifest(&sk, &sk_slh, version, binary, b"lock-bytes");
        Fixture {
            manifest_bytes: m.to_bytes().unwrap(),
            binary: binary.to_vec(),
            vk_hex: hex_of(&sk.verifying_key().to_bytes()),
            slh_hex: hex_of(&sk_slh.verifying_bytes()),
        }
    }

    fn verify_fixture(
        f: &Fixture,
        manifest: &[u8],
        binary: &[u8],
        current: &str,
    ) -> Result<Verified> {
        verify_bytes(
            manifest,
            binary,
            &Some(f.vk_hex.clone()),
            &Some(f.slh_hex.clone()),
            &Some(current.to_string()),
        )
    }

    /// Tiny HTTP server: manifest at */manifest.json, binary at */null.
    async fn serve_http(manifest: Option<Vec<u8>>, binary: Vec<u8>, chunked: bool) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let manifest = manifest.clone();
                let binary = binary.clone();
                tokio::spawn(async move {
                    let mut req: Vec<u8> = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 65536 {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let path = String::from_utf8_lossy(&req)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    let body: Option<Vec<u8>> = if path.ends_with("/manifest.json") {
                        manifest
                    } else if path.ends_with("/null") {
                        Some(binary)
                    } else {
                        None
                    };
                    let resp: Vec<u8> = match body {
                        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                        Some(body) if chunked => {
                            let mut r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
                            let mid = body.len() / 2;
                            for part in [&body[..mid], &body[mid..]] {
                                r.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                                r.extend_from_slice(part);
                                r.extend_from_slice(b"\r\n");
                            }
                            r.extend_from_slice(b"0\r\n\r\n");
                            r
                        }
                        Some(body) => {
                            let mut r =
                                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
                                    .into_bytes();
                            r.extend_from_slice(&body);
                            r
                        }
                    };
                    let _ = s.write_all(&resp).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        port
    }

    /// Minimal SOCKS5 stub: CONNECT any host to the stub HTTP server.
    async fn serve_socks(http_port: u16) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut h = [0u8; 2];
                    if c.read_exact(&mut h).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; h[1] as usize];
                    if c.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if c.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut head = [0u8; 4];
                    if c.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    match head[3] {
                        0x03 => {
                            let mut l = [0u8; 1];
                            if c.read_exact(&mut l).await.is_err() {
                                return;
                            }
                            let mut host = vec![0u8; l[0] as usize + 2];
                            if c.read_exact(&mut host).await.is_err() {
                                return;
                            }
                        }
                        0x01 => {
                            let mut a = [0u8; 6];
                            if c.read_exact(&mut a).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    if c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut up =
                        match tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                });
            }
        });
        port
    }

    #[test]
    fn parse_url_rules() {
        let t = parse_fetch_url("http://abc.onion").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.base.as_str()),
            ("abc.onion", 80, "")
        );
        let t = parse_fetch_url("http://abc.onion:8080/base/").unwrap();
        assert_eq!((t.port, t.base.as_str()), (8080, "/base"));
        assert!(parse_fetch_url("https://abc.onion/").is_err());
        assert!(parse_fetch_url("http://example.com/").is_err());
        assert!(parse_fetch_url("http://user@abc.onion/").is_err());
        assert!(parse_fetch_url("http://abc.onion/base?x=1").is_err());
        assert!(parse_fetch_url("ftp://abc.onion/").is_err());
    }

    #[test]
    fn chunked_decode_rules() {
        assert_eq!(
            decode_chunked(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", 1024).unwrap(),
            b"hello world"
        );
        assert!(decode_chunked(b"5\r\nhell", 1024).is_err());
        assert!(decode_chunked(b"zz\r\nhello\r\n", 1024).is_err());
        assert!(decode_chunked(b"a\r\n0123456789\r\n0\r\n\r\n", 4).is_err());
    }

    #[tokio::test]
    async fn fetch_happy_path_verifies() {
        let f = fixture(2, b"fake-null-binary");
        let http = serve_http(Some(f.manifest_bytes.clone()), f.binary.clone(), false).await;
        let socks = serve_socks(http).await;
        let (m, b) = fetch_url("http://test.onion/base", socks).await.unwrap();
        let v = verify_fixture(&f, &m, &b, "1").unwrap();
        assert_eq!(v.manifest.version, 2);
        assert_eq!(v.binary, f.binary);
    }

    #[tokio::test]
    async fn fetch_chunked_verifies() {
        let f = fixture(2, b"fake-null-binary");
        let http = serve_http(Some(f.manifest_bytes.clone()), f.binary.clone(), true).await;
        let socks = serve_socks(http).await;
        let (m, b) = fetch_url("http://test.onion/", socks).await.unwrap();
        assert!(verify_fixture(&f, &m, &b, "1").is_ok());
    }

    #[tokio::test]
    async fn fetch_tampered_binary_rejected() {
        let f = fixture(2, b"fake-null-binary");
        let mut tampered = f.binary.clone();
        tampered.push(b'x');
        let http = serve_http(Some(f.manifest_bytes.clone()), tampered.clone(), false).await;
        let socks = serve_socks(http).await;
        let (m, b) = fetch_url("http://test.onion/base", socks).await.unwrap();
        assert!(verify_fixture(&f, &m, &b, "1").is_err());
    }

    #[tokio::test]
    async fn fetch_downgrade_rejected() {
        let f = fixture(1, b"fake-null-binary");
        let http = serve_http(Some(f.manifest_bytes.clone()), f.binary.clone(), false).await;
        let socks = serve_socks(http).await;
        let (m, b) = fetch_url("http://test.onion/base", socks).await.unwrap();
        assert!(verify_fixture(&f, &m, &b, "1").is_err());
    }

    #[tokio::test]
    async fn fetch_404_and_oversized_rejected() {
        let f = fixture(2, b"fake-null-binary");
        let http = serve_http(None, f.binary.clone(), false).await;
        let socks = serve_socks(http).await;
        let e = fetch_url("http://test.onion/base", socks)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("404"), "{e}");

        let big = vec![b'x'; MANIFEST_MAX_BYTES + 1];
        let http = serve_http(Some(big), f.binary.clone(), false).await;
        let socks = serve_socks(http).await;
        assert!(fetch_url("http://test.onion/base", socks).await.is_err());
    }
}
