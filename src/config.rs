use anyhow::Result;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// `deny_unknown_fields` on every config struct: a misspelled key (e.g. `tsl:`
// or `cert_flie:`) must be a hard error, not silently ignored — silently
// dropping a `tls` block would leave a plaintext listener carrying PIN/key
// material with no signal. (Safe to apply: no struct here uses `#[serde(flatten)]`.)
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default)]
    pub listen: ListenConfig,
    /// Vendor module to serve, matched against each registered `VendorModule`'s
    /// `vendor()` string. The open core provides `"thales_payshield"`; enterprise
    /// bolt-ons register additional vendors (e.g. `"futurex_excrypt"`).
    pub vendor: String,
    pub aws: AwsConfig,
    /// Maps legacy key identifiers (label or LMK-encrypted hex) to APC key ARNs.
    #[serde(default, deserialize_with = "null_as_default")]
    pub key_mappings: HashMap<String, String>,
    /// Optional discovery / passthrough configuration.
    pub discover: Option<DiscoverConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// TLS configuration. Omit for plaintext (development only).
    pub tls: Option<TlsConfig>,
    /// Idle timeout in seconds for an inbound connection: if no bytes arrive
    /// within this window, the connection is closed. Omit to disable (default).
    /// Enable it to evict slow/idle connections on untrusted networks — it does
    /// not interrupt a connection that is actively sending, only truly idle
    /// ones, so it can safely bound slow-loris without breaking a persistent
    /// client that sends periodic traffic within the window.
    #[serde(default)]
    pub read_timeout_secs: Option<u64>,
}

/// TLS configuration for the inbound listener.
///
/// Provide cert_file + key_file for server-side TLS.
/// Add ca_file to additionally require client certificates (mTLS).
///
/// For FIPS-compliant TLS, replace the `ring` feature in Cargo.toml with
/// `aws-lc-rs` and recompile.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM file containing the server certificate chain (leaf first).
    pub cert_file: PathBuf,
    /// PEM file containing the server private key (PKCS8, RSA, or EC).
    pub key_file: PathBuf,
    /// PEM file containing the CA that signs client certs. Enables mTLS when present.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsConfig {
    pub region: String,
    /// Named AWS credential profile. Omit to use the default chain (IAM role, env, instance metadata).
    pub profile: Option<String>,
}

/// Discovery / passthrough mode.
///
/// When enabled, commands with no registered handler are forwarded to the
/// real HSM rather than returning error 68. The command code and safe
/// parameters are logged; sensitive fields (key blocks, PIN blocks) are
/// redacted. Use this to build a map of what commands your application
/// actually uses before writing plugins for them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hostname or IP of the real HSM to forward unhandled commands to.
    pub hsm_host: String,
    pub hsm_port: u16,
    /// Path to write the structured discovery log (NDJSON). Each unique command
    /// code is written once. Safe to feed directly to Claude Code as source context.
    pub log_file: Option<PathBuf>,
    /// Read timeout in seconds when waiting for the real HSM's response on a
    /// forwarded command. Default 30. Lower to surface unresponsive HSMs faster;
    /// raise if a legitimate operation can take longer.
    #[serde(default)]
    pub hsm_read_timeout_secs: Option<u64>,
    /// TLS configuration for the outbound leg to the real HSM. Omit for
    /// plaintext (development / legacy HSMs only). Production payShield
    /// deployments listen for host commands over TLS, often mTLS, so this
    /// block is required to reach them.
    pub tls: Option<ForwardTlsConfig>,
}

/// TLS configuration for the outbound forward leg (proxy → real HSM).
///
/// `ca_file` is required — the HSM's server cert must be validated against
/// a CA the operator has decided to trust. `client_cert_file` +
/// `client_key_file` together enable mTLS; provide both or neither.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardTlsConfig {
    /// PEM file containing the CA(s) that signed the HSM's server cert.
    pub ca_file: PathBuf,
    /// PEM file containing the proxy's client cert chain (leaf first) when
    /// the HSM requires mTLS. Must be paired with `client_key_file`.
    pub client_cert_file: Option<PathBuf>,
    /// PEM file containing the proxy's client private key when mTLS is in use.
    pub client_key_file: Option<PathBuf>,
    /// Override the server name used for SNI and certificate verification.
    /// Defaults to `hsm_host` from the surrounding `DiscoverConfig`. Set this
    /// when the HSM cert is issued for a different hostname than the address
    /// the proxy connects to (common when the HSM is reached by IP).
    pub server_name: Option<String>,
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}
fn default_port() -> u16 {
    1500
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            tls: None,
            read_timeout_secs: None,
        }
    }
}

/// A section written as a bare key with only comments under it (`key_mappings:`)
/// is YAML null. serde_yaml read that as an empty map; serde-saphyr rejects it,
/// so accept null explicitly and fall back to the default.
fn null_as_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

impl ProxyConfig {
    pub fn from_yaml(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(serde_saphyr::from_str(&content)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "vendor: thales_payshield\naws:\n  region: us-east-1\n";

    // The shipped configs must keep parsing whatever YAML library is underneath
    // (serde_yaml was replaced by serde-saphyr on 2026-12-24).
    #[test]
    fn shipped_configs_parse() {
        for (name, yaml) in [
            ("proxy.example.yaml", include_str!("../proxy.example.yaml")),
            ("proxy.yaml", include_str!("../proxy.yaml")),
        ] {
            serde_saphyr::from_str::<ProxyConfig>(yaml)
                .unwrap_or_else(|e| panic!("{name} does not parse: {e}"));
        }
    }

    #[test]
    fn minimal_config_parses() {
        let cfg: ProxyConfig = serde_saphyr::from_str(MINIMAL).expect("minimal config parses");
        assert_eq!(cfg.vendor, "thales_payshield");
        assert!(cfg.listen.tls.is_none());
        assert!(cfg.listen.read_timeout_secs.is_none());
    }

    #[test]
    fn misspelled_tls_block_is_rejected_not_silently_plaintext() {
        // `tsl` instead of `tls`: without deny_unknown_fields this would parse
        // as a plaintext listener (tls = None) with no error — shipping a
        // cleartext PIN/key interface. It must be a hard error instead.
        let yaml = "vendor: thales_payshield\naws:\n  region: us-east-1\n\
                    listen:\n  host: 127.0.0.1\n  tsl:\n    cert_file: /x\n    key_file: /y\n";
        let err = serde_saphyr::from_str::<ProxyConfig>(yaml).expect_err("must reject unknown key");
        assert!(
            err.to_string().contains("tsl") || err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn misspelled_nested_tls_field_is_rejected() {
        // Typo inside the tls block (`cert_flie`) must also be caught, not
        // dropped (which would leave the cert unset).
        let yaml = "vendor: thales_payshield\naws:\n  region: us-east-1\n\
                    listen:\n  tls:\n    cert_flie: /x\n    key_file: /y\n";
        assert!(
            serde_saphyr::from_str::<ProxyConfig>(yaml).is_err(),
            "misspelled nested tls field must be rejected"
        );
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        let yaml = format!("{MINIMAL}not_a_real_key: 1\n");
        assert!(serde_saphyr::from_str::<ProxyConfig>(&yaml).is_err());
    }
}
