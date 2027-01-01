//! Signed auto-update (slice 11).
//!
//! Design: a JSON manifest at a fixed HTTPS URL carries
//! {version, url, sha256, signature}. The signature is
//! Ed25519 over the canonical string
//! "lenabrowser-update\n<version>\n<url>\n<sha256hex>\n",
//! verified with the release public key embedded below
//! (host OpenSSL, same trust decision as host TLS). The
//! artefact is downloaded only after the manifest verifies,
//! its SHA-256 must match, and it is staged in the profile
//! directory — never installed silently. Applying an update
//! is a user action at the signed-alpha gate.
//!
//! RELEASE GATE: RELEASE_PUBKEY_HEX is all-zero until Jeff
//! generates the release keypair and the public half is
//! embedded. With a zero key every manifest is rejected,
//! which is the safe state before first signed release.
//! Key generation + manifest signing: packaging/sign-update.sh.

/// Ed25519 public key, hex. Zero = no release key yet;
/// all updates rejected (fail closed).
pub const RELEASE_PUBKEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const MANIFEST_URL: &str =
    "https://hipparchus2000.github.io/lenabrowser/update.json";

#[derive(Debug, PartialEq)]
pub struct Manifest {
    pub version: String,
    pub url: String,
    pub sha256_hex: String,
    pub signature_hex: String,
}

fn json_string(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let start = json.find(&pat)? + pat.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub fn parse_manifest(json: &str) -> Option<Manifest> {
    Some(Manifest {
        version: json_string(json, "version")?,
        url: json_string(json, "url")?,
        sha256_hex: json_string(json, "sha256")?,
        signature_hex: json_string(json, "signature")?,
    })
}

pub fn canonical(m: &Manifest) -> String {
    format!(
        "lenabrowser-update\n{}\n{}\n{}\n",
        m.version, m.url, m.sha256_hex
    )
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn verify_signature(
    pubkey_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> bool {
    let Some(pubkey) = hex_decode(pubkey_hex) else {
        return false;
    };
    if pubkey.len() != 32 || pubkey.iter().all(|b| *b == 0) {
        return false; // no release key embedded: fail closed
    }
    let Some(sig) = hex_decode(signature_hex) else {
        return false;
    };
    if sig.len() != 64 {
        return false;
    }
    #[cfg(not(unix))]
    {
        // Windows: Ed25519 verify via CNG is Windows-shell
        // work; fail closed until then.
        let _ = (pubkey, sig, message);
        false
    }
    #[cfg(unix)]
    {
        use openssl::pkey::{Id, PKey};
        use openssl::sign::Verifier;
        let Ok(key) =
            PKey::public_key_from_raw_bytes(&pubkey, Id::ED25519)
        else {
            return false;
        };
        let Ok(mut verifier) =
            Verifier::new_without_digest(&key)
        else {
            return false;
        };
        verifier.verify_oneshot(&sig, message).unwrap_or(false)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    crate::crypto::sha256::hash(data)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Check for an update. Returns a human-readable status;
/// downloads and stages the artefact only when the manifest
/// signature and artefact hash both verify and the version
/// differs from the running one. Never installs.
pub fn check(current_version: &str) -> String {
    let manifest_url = std::env::var("LENABROWSER_UPDATE_URL")
        .unwrap_or_else(|_| MANIFEST_URL.to_string());
    let req = match crate::net::http::Request::get(&manifest_url) {
        Ok(r) => r,
        Err(()) => return "update: bad manifest URL".into(),
    };
    let resp = match crate::net::http::request(&req) {
        Ok(r) if r.status == 200 => r,
        Ok(r) => {
            return format!("update: manifest HTTP {}", r.status)
        }
        Err(()) => return "update: manifest fetch failed".into(),
    };
    let json = String::from_utf8_lossy(&resp.body);
    let Some(manifest) = parse_manifest(&json) else {
        return "update: manifest unparseable".into();
    };
    if !verify_signature(
        RELEASE_PUBKEY_HEX,
        canonical(&manifest).as_bytes(),
        &manifest.signature_hex,
    ) {
        return "update: signature rejected (no release key \
                embedded yet, or bad signature)"
            .into();
    }
    if manifest.version == current_version {
        return format!("update: {} is current", current_version);
    }
    if !manifest.url.starts_with("https://") {
        return "update: artefact URL must be https".into();
    }
    let req = match crate::net::http::Request::get(&manifest.url) {
        Ok(r) => r,
        Err(()) => return "update: bad artefact URL".into(),
    };
    let resp = match crate::net::http::request(&req) {
        Ok(r) if r.status == 200 => r,
        Ok(r) => {
            return format!("update: artefact HTTP {}", r.status)
        }
        Err(()) => return "update: artefact fetch failed".into(),
    };
    if sha256_hex(&resp.body) != manifest.sha256_hex {
        return "update: artefact hash mismatch, discarded".into();
    }
    let dir = crate::fs::boot_disk::profile_dir().join("updates");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!(
        "lenabrowser-{}.tar.gz",
        manifest.version
    ));
    match std::fs::write(&path, &resp.body) {
        Ok(()) => format!(
            "update: {} staged at {} — install is your action",
            manifest.version,
            path.display()
        ),
        Err(e) => format!("update: staging failed: {}", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parse_and_canonical() {
        let m = parse_manifest(
            r#"{"version":"0.2","url":"https://x/y.tgz",
                "sha256":"ab","signature":"cd"}"#,
        )
        .unwrap();
        assert_eq!(m.version, "0.2");
        assert_eq!(
            canonical(&m),
            "lenabrowser-update\n0.2\nhttps://x/y.tgz\nab\n"
        );
    }

    #[test]
    fn zero_key_rejects_everything() {
        assert!(!verify_signature(
            RELEASE_PUBKEY_HEX,
            b"anything",
            &"00".repeat(64)
        ));
    }

    #[test]
    fn ed25519_verify_round_trip() {
        // RFC 8032 test vector 1: empty message.
        let pubkey =
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                   5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        assert!(verify_signature(pubkey, b"", sig));
        assert!(!verify_signature(pubkey, b"tampered", sig));
    }
}
