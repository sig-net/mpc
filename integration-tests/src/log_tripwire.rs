//! Integration log tripwire (doc/secret-management.md, "Integration log
//! tripwire"): the harness knows every key it generates, so it scans the
//! output of spawned nodes for those secrets in raw, hex, base58 and base64
//! encodings, and fails the run on a hit. Placeholders shorter than 12 bytes
//! are skipped so short strings cannot become false-positive needles. This
//! catches leaks through dependencies that no type-level control sees.
//!
//! Hit records carry only the node id, stream and a static label. Needle
//! patterns (the secret values themselves) are never included in a hit, an
//! error, or a panic message.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use futures::AsyncReadExt as _;
use std::fmt;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Short strings (empty CLI placeholders, `--flag ""`, etc.) must never
/// become needles: a one-character needle would match every log line.
const MIN_PATTERN_BYTES: usize = 12;
const MIN_PATTERN_CHARS: usize = 12;
/// 12 bytes encoded as hex.
const MIN_HEX_CHARS: usize = 24;

/// One secret, in all of the encodings we look for in node logs.
#[derive(Clone, Debug)]
pub struct SecretNeedle {
    /// Static, human-readable name of the secret. Safe to print.
    pub label: &'static str,
    /// Alternative literal spellings of the same secret. Never print these.
    pub patterns: Vec<String>,
    /// Compare patterns as ASCII-lowercase (used for hex encodings).
    pub case_insensitive: bool,
}

/// A recorded hit. Deliberately holds no needle pattern: formatting this
/// value can never reveal the leaked secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripwireHit {
    pub node_id: String,
    pub stream: &'static str,
    pub label: &'static str,
}

impl fmt::Display for TripwireHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "node {} leaked {} on stream {}",
            self.node_id, self.label, self.stream
        )
    }
}

#[derive(Default)]
struct NeedleSet {
    needles: Vec<SecretNeedle>,
    /// Lowercased spellings, parallel to `needles`; empty for case-sensitive
    /// needles. Precomputed so scanning a line does not re-lowercase patterns.
    lowered: Vec<Vec<String>>,
}

impl NeedleSet {
    fn add(&mut self, label: &'static str, patterns: Vec<String>, case_insensitive: bool) {
        let patterns: Vec<String> = patterns
            .into_iter()
            .filter(|pattern| !pattern.is_empty())
            .collect();
        if patterns.is_empty() {
            return;
        }
        let lowered = if case_insensitive {
            patterns
                .iter()
                .map(|pattern| pattern.to_ascii_lowercase())
                .collect()
        } else {
            Vec::new()
        };
        self.needles.push(SecretNeedle {
            label,
            patterns,
            case_insensitive,
        });
        self.lowered.push(lowered);
    }

    fn add_string_pattern(&mut self, label: &'static str, value: &str) {
        if is_long_string(value) {
            self.add(label, vec![value.to_owned()], false);
        }
    }

    /// Register a secret byte slice as hex (case-insensitive), base58 and the
    /// three distinct base64 spellings (standard/URL-safe, padded/unpadded).
    fn add_bytes(&mut self, label: &'static str, bytes: &[u8]) {
        if bytes.len() < MIN_PATTERN_BYTES {
            return;
        }
        let hex_value = hex::encode(bytes);
        debug_assert!(hex_value.len() >= MIN_HEX_CHARS);
        self.add(label, vec![hex_value], true);
        let base58 = bs58::encode(bytes).into_string();
        if is_long_string(&base58) {
            self.add(label, vec![base58], false);
        }
        let mut base64_values: Vec<String> = Vec::new();
        for encoded in [
            STANDARD.encode(bytes),
            STANDARD_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
        ] {
            if is_long_string(&encoded) && !base64_values.contains(&encoded) {
                base64_values.push(encoded);
            }
        }
        for value in base64_values {
            self.add(label, vec![value], false);
        }
    }

    /// Register a secret string: its raw spelling, any stripped key prefix,
    /// and the bytes it decodes to (hex/base58/base64) when it is itself an
    /// encoding.
    fn add_string(&mut self, label: &'static str, value: &str) {
        self.add_string_pattern(label, value);
        let mut spellings = vec![value];
        for prefix in ["ed25519:", "secp256k1:", "0x"] {
            if let Some(stripped) = value.strip_prefix(prefix) {
                self.add_string_pattern(label, stripped);
                spellings.push(stripped);
            }
        }

        for spelling in spellings {
            if let Some(bytes) = decode_secret_string(spelling) {
                if bytes.len() == 64 {
                    // Solana (and NEAR) encode a 64-byte keypair as secret seed
                    // followed by public key. The whole keypair and its first
                    // 32 bytes are secret; the trailing 32 bytes are a public
                    // key and are legitimately logged, so never register them.
                    self.add_bytes(label, &bytes);
                    self.add_bytes(label, &bytes[..32]);
                } else {
                    self.add_bytes(label, &bytes);
                }
            }
        }
    }

    fn matched_labels(&self, line: &str) -> Vec<&'static str> {
        let lowered_line = if self.needles.iter().any(|needle| needle.case_insensitive) {
            Some(line.to_ascii_lowercase())
        } else {
            None
        };

        let mut labels = Vec::new();
        for (needle, lowered) in self.needles.iter().zip(&self.lowered) {
            let hit = if needle.case_insensitive {
                let haystack = lowered_line
                    .as_deref()
                    .expect("case-insensitive needle without a lowered line");
                lowered.iter().any(|pattern| haystack.contains(pattern))
            } else {
                needle.patterns.iter().any(|pattern| line.contains(pattern))
            };
            if hit && !labels.contains(&needle.label) {
                labels.push(needle.label);
            }
        }
        labels
    }
}

fn is_long_string(value: &str) -> bool {
    value.len() >= MIN_PATTERN_BYTES && value.chars().count() >= MIN_PATTERN_CHARS
}

/// A long hex or base58 string may itself encode the secret bytes. Only
/// attempt this for strings long enough to hold at least 12 bytes, so short
/// placeholders never turn into needles.
fn decode_secret_string(value: &str) -> Option<Vec<u8>> {
    if value.len() >= MIN_HEX_CHARS
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        if let Ok(bytes) = hex::decode(value) {
            if bytes.len() >= MIN_PATTERN_BYTES {
                return Some(bytes);
            }
        }
    }
    if is_long_string(value)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'))
    {
        if let Ok(bytes) = bs58::decode(value).into_vec() {
            if bytes.len() >= MIN_PATTERN_BYTES {
                return Some(bytes);
            }
        }
    }
    None
}

#[derive(Default)]
struct LogTripwireInner {
    node_id: String,
    needles: Mutex<NeedleSet>,
    hits: Mutex<Vec<TripwireHit>>,
}

impl LogTripwireInner {
    fn record_hits(&self, stream: &'static str, line: &str) {
        let labels = {
            let needles = self
                .needles
                .lock()
                .expect("log tripwire needles mutex poisoned");
            needles.matched_labels(line)
        };
        if labels.is_empty() {
            return;
        }
        let mut hits = self.hits.lock().expect("log tripwire hits mutex poisoned");
        for label in labels {
            if hits
                .iter()
                .any(|hit| hit.stream == stream && hit.label == label)
            {
                continue;
            }
            hits.push(TripwireHit {
                node_id: self.node_id.clone(),
                stream,
                label,
            });
        }
    }
}

/// Thread-safe collector of secrets for one spawned node.
#[derive(Clone, Default)]
pub struct LogTripwire(Arc<LogTripwireInner>);

impl LogTripwire {
    /// Start a fresh, empty tripwire for the given node id.
    pub fn new(node_id: impl Into<String>) -> Self {
        Self(Arc::new(LogTripwireInner {
            node_id: node_id.into(),
            ..Default::default()
        }))
    }

    pub fn builder(node_id: impl Into<String>) -> TripwireBuilder {
        TripwireBuilder::new(node_id)
    }

    /// Scan one completed log line and remember any secrets it contains.
    pub fn scan_line(&self, stream: &'static str, line: &str) {
        self.0.record_hits(stream, line);
    }

    /// All hits recorded so far, without any secret material.
    pub fn hits(&self) -> Vec<TripwireHit> {
        self.0
            .hits
            .lock()
            .expect("log tripwire hits mutex poisoned")
            .clone()
    }

    /// Fail if any secret has appeared in the node's output. The error names
    /// only node id, stream and static secret labels.
    pub fn check_leaks(&self) -> anyhow::Result<()> {
        let hits = self.hits();
        if hits.is_empty() {
            return Ok(());
        }
        let labels = hits
            .iter()
            .map(|hit| hit.label)
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::bail!(
            "secret leaked by node {} on stream(s) {}: labels [{}]",
            self.0.node_id,
            hits.iter()
                .map(|hit| hit.stream)
                .collect::<Vec<_>>()
                .join(", "),
            labels
        )
    }

    // Typed helpers, also available chainably on TripwireBuilder below.

    /// A NEAR `ed25519:`/`secp256k1:` secret key: the full string, its base58
    /// body, and the decoded bytes (hex and base58) are all secret.
    pub fn add_near_secret_key(&self, label: &'static str, key: &near_crypto::SecretKey) {
        self.0
            .needles
            .lock()
            .expect("log tripwire needles mutex poisoned")
            .add_string(label, &key.to_string());
    }

    /// The NEAR workspaces wrapper is displayed in exactly the same format as
    /// `near_crypto::SecretKey`, so register it the same way.
    pub fn add_near_workspaces_secret_key(
        &self,
        label: &'static str,
        key: &near_workspaces::types::SecretKey,
    ) {
        self.0
            .needles
            .lock()
            .expect("log tripwire needles mutex poisoned")
            .add_string(label, &key.to_string());
    }

    pub fn add_secret_bytes(&self, label: &'static str, bytes: &[u8]) {
        self.0
            .needles
            .lock()
            .expect("log tripwire needles mutex poisoned")
            .add_bytes(label, bytes);
    }

    pub fn add_secret_string(&self, label: &'static str, value: &str) {
        self.0
            .needles
            .lock()
            .expect("log tripwire needles mutex poisoned")
            .add_string(label, value);
    }

    /// Register only the password of a URL. The host and port (for example
    /// `127.0.0.1:6379`) are public and must never become needles.
    pub fn add_url_password(&self, label: &'static str, url: &str) {
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(password) = parsed.password().filter(|pw| !pw.is_empty()) {
                self.add_secret_string(label, password);
            }
        }
    }
}

/// Chainable builder used before spawning a node, so even a node that fails
/// during startup is monitored from its first line of output.
#[derive(Default)]
pub struct TripwireBuilder {
    node_id: String,
    needles: NeedleSet,
}

impl TripwireBuilder {
    pub fn new(node_id: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            needles: NeedleSet::default(),
        }
    }

    pub fn near_secret_key(mut self, label: &'static str, key: &near_crypto::SecretKey) -> Self {
        self.needles.add_string(label, &key.to_string());
        self
    }

    pub fn near_workspaces_secret_key(
        mut self,
        label: &'static str,
        key: &near_workspaces::types::SecretKey,
    ) -> Self {
        self.needles.add_string(label, &key.to_string());
        self
    }

    pub fn secret_bytes(mut self, label: &'static str, bytes: &[u8]) -> Self {
        self.needles.add_bytes(label, bytes);
        self
    }

    pub fn secret_string(mut self, label: &'static str, value: &str) -> Self {
        self.needles.add_string(label, value);
        self
    }

    pub fn url_password(mut self, label: &'static str, url: &str) -> Self {
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(password) = parsed.password().filter(|pw| !pw.is_empty()) {
                self.needles.add_string(label, password);
            }
        }
        self
    }

    pub fn build(self) -> LogTripwire {
        LogTripwire(Arc::new(LogTripwireInner {
            node_id: self.node_id,
            needles: Mutex::new(self.needles),
            hits: Mutex::new(Vec::new()),
        }))
    }
}

/// Forward a child's async output to `sink` while scanning every completed
/// line (and the trailing partial line at EOF) for registered secrets.
///
/// Output is written chunk-by-chunk so CI logs still print in real time.
pub async fn drain_async_stream<R: futures::io::AsyncRead + Unpin>(
    mut reader: R,
    sink: &mut dyn Write,
    tripwire: Arc<LogTripwire>,
    stream: &'static str,
) {
    let mut chunk = [0u8; 8192];
    let mut pending_line = Vec::new();
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => {
                // Forward everything, including bytes of a line we have not
                // scanned yet, so nothing is lost from CI output.
                let _ = sink.write_all(&chunk[..read]);
                for &byte in &chunk[..read] {
                    if byte == b'\n' {
                        let line = String::from_utf8_lossy(&pending_line);
                        tripwire.scan_line(stream, line.trim_end_matches('\r'));
                        pending_line.clear();
                    } else {
                        pending_line.push(byte);
                    }
                }
                let _ = sink.flush();
            }
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "log tripwire reader error on {stream}: {err}"
                );
                break;
            }
        }
    }
    if !pending_line.is_empty() {
        let line = String::from_utf8_lossy(&pending_line);
        tripwire.scan_line(stream, line.trim_end_matches('\r'));
    }
    let _ = sink.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::signers::local::PrivateKeySigner;
    use mpc_node::types::SecretKeyShare;
    use mpc_primitives::ScalarExt as _;
    use secrecy::ExposeSecret as _;
    use solana_sdk::signer::{keypair::Keypair, Signer as _};
    use std::panic::AssertUnwindSafe;

    fn assert_leak(wire: &LogTripwire, stream: &'static str, line: &str, label: &'static str) {
        wire.scan_line(stream, line);
        let hits = wire.hits();
        assert!(
            hits.iter()
                .any(|hit| hit.label == label && hit.stream == stream),
            "expected a hit for {label} on {stream}"
        );
    }

    fn assert_clean(wire: &LogTripwire, stream: &'static str, line: &str) {
        let before = wire.hits().len();
        wire.scan_line(stream, line);
        assert_eq!(
            wire.hits().len(),
            before,
            "unexpected tripwire hit on benign output"
        );
    }

    #[test]
    fn near_secret_key_is_caught_raw_stripped_hex_and_base58() {
        let key = near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "tripwire-near");
        let full = key.to_string();
        let (prefix, body) = full.split_once(':').unwrap();
        assert_eq!(prefix, "ed25519");
        let bytes = bs58::decode(body).into_vec().unwrap();

        let wire = LogTripwire::builder("node-0")
            .near_secret_key("near_sign_sk", &key)
            .build();
        assert_leak(&wire, "stdout", &full, "near_sign_sk");
        assert_leak(&wire, "stdout", body, "near_sign_sk");
        assert_leak(&wire, "stderr", &hex::encode(&bytes), "near_sign_sk");
        assert_leak(
            &wire,
            "stderr",
            &hex::encode(&bytes).to_ascii_uppercase(),
            "near_sign_sk",
        );
        assert_clean(&wire, "stdout", "node started on 127.0.0.1:8080");

        // The error and the hit must contain only node id, stream and label.
        let rendered = format!("{:?} {}", wire.hits(), wire.check_leaks().unwrap_err());
        assert!(rendered.contains("near_sign_sk"));
        assert!(!rendered.contains(&full));
        assert!(!rendered.contains(body));
        assert!(!rendered.contains(&hex::encode(&bytes)));
    }

    #[test]
    fn near_workspaces_secret_key_is_caught() {
        let key = near_workspaces::types::SecretKey::from_seed(
            near_workspaces::types::KeyType::ED25519,
            "tripwire-workspaces",
        );
        let full = key.to_string();
        let body = full.split_once(':').unwrap().1;
        let wire = LogTripwire::builder("node-1")
            .near_workspaces_secret_key("near_account_sk", &key)
            .build();
        assert_leak(&wire, "stdout", &full, "near_account_sk");
        assert_leak(&wire, "stdout", body, "near_account_sk");
        assert_leak(
            &wire,
            "stdout",
            &bs58::encode(bs58::decode(body).into_vec().unwrap()).into_string(),
            "near_account_sk",
        );
    }

    #[test]
    fn hpke_and_ethereum_secrets_are_caught_in_both_hex_cases_and_base58() {
        let (cipher_sk, _) = mpc_keys::hpke::generate();
        let cipher_bytes = cipher_sk.to_bytes();
        let signer = PrivateKeySigner::random();
        let eth_bytes: [u8; 32] = signer.credential().to_bytes().into();

        let wire = LogTripwire::builder("node-2")
            .secret_bytes("cipher_sk", &cipher_bytes)
            .secret_bytes("eth_account_sk", &eth_bytes)
            .build();
        for (label, bytes) in [("cipher_sk", cipher_bytes), ("eth_account_sk", eth_bytes)] {
            let lower = hex::encode(bytes);
            assert_leak(&wire, "stdout", &lower, label);
            assert_leak(&wire, "stdout", &lower.to_ascii_uppercase(), label);
            assert_leak(&wire, "stderr", &bs58::encode(bytes).into_string(), label);
            assert_leak(&wire, "stderr", &STANDARD.encode(bytes), label);
            assert_leak(&wire, "stderr", &STANDARD_NO_PAD.encode(bytes), label);
            assert_leak(&wire, "stderr", &URL_SAFE_NO_PAD.encode(bytes), label);
        }
        let rendered = format!("{}", wire.check_leaks().unwrap_err());
        assert!(!rendered.contains(&hex::encode(cipher_bytes)));
        assert!(!rendered.contains(&hex::encode(eth_bytes)));
    }

    #[test]
    fn solana_seed_leaks_but_its_public_key_does_not() {
        let keypair = Keypair::new();
        let full = keypair.to_base58_string();
        let seed = keypair.secret_bytes();
        let public = keypair.pubkey().to_bytes();

        let wire = LogTripwire::builder("node-3")
            .secret_string("sol_account_sk", &full)
            .build();
        assert_leak(&wire, "stdout", &full, "sol_account_sk");
        assert_leak(&wire, "stdout", &hex::encode(seed), "sol_account_sk");
        assert_leak(
            &wire,
            "stdout",
            &hex::encode(seed).to_ascii_uppercase(),
            "sol_account_sk",
        );
        assert_leak(
            &wire,
            "stderr",
            &bs58::encode(seed).into_string(),
            "sol_account_sk",
        );

        // The public key is deliberately not a needle, in raw, hex or base58.
        assert_clean(&wire, "stdout", &bs58::encode(public).into_string());
        assert_clean(&wire, "stdout", &hex::encode(public));
    }

    #[test]
    fn redis_url_registers_only_the_password() {
        let url = "redis://user:s3cr3t-p4ssw0rd-4242@127.0.0.1:6379";
        let wire = LogTripwire::builder("node-4")
            .url_password("redis", url)
            .build();
        assert_leak(&wire, "stdout", "s3cr3t-p4ssw0rd-4242", "redis");
        assert_clean(&wire, "stdout", "redis://user@127.0.0.1:6379");
        assert_clean(&wire, "stdout", "127.0.0.1:6379");
        let rendered = format!("{}", wire.check_leaks().unwrap_err());
        assert!(!rendered.contains("s3cr3t-p4ssw0rd-4242"));
        assert!(!rendered.contains("6379"));

        // A URL without a password registers nothing.
        let no_password = LogTripwire::builder("node-4")
            .url_password("redis", "redis://127.0.0.1:6379")
            .build();
        assert_clean(&no_password, "stdout", "redis://127.0.0.1:6379");
    }

    #[test]
    fn key_share_scalar_bytes_are_caught() {
        let share = SecretKeyShare::from_bytes([0x2a; 32]).unwrap();
        let bytes = share.to_bytes();
        let wire = LogTripwire::builder("node-5")
            .secret_bytes("key_share", &bytes)
            .build();
        assert_leak(&wire, "stdout", &hex::encode(bytes), "key_share");
        assert_leak(
            &wire,
            "stdout",
            &hex::encode(bytes).to_ascii_uppercase(),
            "key_share",
        );
        assert_leak(
            &wire,
            "stderr",
            &bs58::encode(bytes).into_string(),
            "key_share",
        );
        assert_leak(&wire, "stdout", &STANDARD.encode(bytes), "key_share");
        assert_leak(&wire, "stdout", &STANDARD_NO_PAD.encode(bytes), "key_share");
        assert_leak(&wire, "stdout", &URL_SAFE_NO_PAD.encode(bytes), "key_share");
        assert_clean(&wire, "stdout", "stored key share for participant");
    }

    #[test]
    fn drain_async_stream_scans_lines_and_trailing_partial_line() {
        const SECRET: &str = "drained-secret-0123456789";
        let wire = LogTripwire::builder("node-6")
            .secret_string("drained", SECRET)
            .build();
        let input = format!("first line\nsecond {SECRET}\ntrailing {SECRET}");
        let mut sink = Vec::new();
        futures::executor::block_on(drain_async_stream(
            futures::io::Cursor::new(input.clone()),
            &mut sink,
            Arc::new(wire.clone()),
            "stdout",
        ));
        assert_eq!(String::from_utf8(sink).unwrap(), input);
        let hits = wire.hits();
        assert_eq!(hits.len(), 1, "one hit per label and stream");
        assert_eq!(hits[0].label, "drained");
        assert_eq!(hits[0].stream, "stdout");
    }

    fn child_with_output(output: &str, to_stderr: bool) -> crate::execute::MonitoredChild {
        let script = if to_stderr {
            format!("printf '%s\\n' '{output}' >&2")
        } else {
            format!("printf '%s\\n' '{output}'")
        };
        let child = async_process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdout(async_process::Stdio::piped())
            .stderr(async_process::Stdio::piped())
            .spawn()
            .unwrap();
        let wire = LogTripwire::builder("child-node")
            .secret_string("child_secret", "leaky-child-secret-0123456789")
            .build();
        crate::execute::MonitoredChild::new(child, Arc::new(wire))
    }

    /// Dropping a monitored child that emitted a secret must panic (outside an
    /// existing panic), and the panic payload must not contain the secret.
    #[test]
    fn monitored_child_reports_leaks_on_drop() {
        const SECRET: &str = "leaky-child-secret-0123456789";
        for to_stderr in [false, true] {
            let child = child_with_output(SECRET, to_stderr);
            // Silence the panic hook only while we catch the expected panic,
            // so the secret label is not written to the test log twice.
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| drop(child)));
            std::panic::set_hook(hook);
            let message = match result {
                Err(payload) => payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default(),
                Ok(()) => panic!("a leaking child must panic when dropped"),
            };
            assert!(
                message.contains("child_secret"),
                "unexpected panic: {message}"
            );
            assert!(!message.contains(SECRET), "panic leaked the secret value");
        }
    }

    /// A leak found while the thread is already unwinding is reported to
    /// stderr instead of double-panicking (which would abort the process).
    #[test]
    fn monitored_child_does_not_double_panic_during_unwind() {
        const SECRET: &str = "leaky-child-secret-0123456789";
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _child = child_with_output(SECRET, true);
            panic!("outer test panic");
        }));
        std::panic::set_hook(hook);
        let message = result.expect_err("outer panic must propagate");
        let message = message
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| message.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert_eq!(message, "outer test panic");
    }

    #[test]
    fn monitored_child_does_not_panic_on_clean_output() {
        let child = child_with_output("just a benign log line", false);
        child.check_leaks().unwrap();
        drop(child);
    }

    #[test]
    fn empty_and_short_placeholders_are_ignored() {
        let wire = LogTripwire::builder("node-7")
            .secret_string("empty", "")
            .secret_string("short", "abc")
            .secret_bytes("tiny", &[0x2a; 4])
            .build();
        assert_clean(&wire, "stdout", "abc 0x 2a2a2a2a");
        assert!(wire.check_leaks().is_ok());
    }

    #[test]
    fn typed_helpers_on_log_tripwire_work_after_build() {
        let wire = LogTripwire::new("node-8");
        let key = near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "tripwire-api");
        wire.add_near_secret_key("near", &key);
        wire.add_secret_bytes("bytes", &[0x11; 32]);
        wire.add_secret_string("string", "another-secret-value-1234");
        let url = format!("redis://user:{}@redis.local:6379", "url-p4ssw0rd-9876");
        wire.add_url_password("url", &url);
        // secrecy::ExposeSecret is exercised by callers in local.rs; here we
        // just check the exposed-password helper directly.
        let exposed: secrecy::SecretString = "url-p4ssw0rd-9876".into();
        wire.add_secret_string("exposed", exposed.expose_secret());
        assert_leak(&wire, "stdout", &key.to_string(), "near");
        assert_leak(&wire, "stdout", &hex::encode([0x11; 32]), "bytes");
        assert_leak(&wire, "stdout", "another-secret-value-1234", "string");
        assert_leak(&wire, "stdout", "url-p4ssw0rd-9876", "url");
        assert_clean(&wire, "stdout", "redis.local:6379");
    }
}
