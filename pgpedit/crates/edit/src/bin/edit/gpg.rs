// pgpedit: OpenPGP core.
//
// The key material is embedded at build time from `pgpedit/config.js`, which is the very same
// CONFIG block that the Cryptool PGP HTML tools use (PRIVATE_KEY, ENCRYPTED_PASSPHRASE_BASE64,
// EXTRA_PUBLIC_KEYS). The "gate" is identical as well:
//
//   PIN --PBKDF2-SHA256(salt = lowercase hex fingerprint, 600 000 rounds)--> AES-256-GCM key
//   blob = base64( IV(12) || AES-GCM( {"passphrase": "..."} ) )
//
// so the same PIN unlocks both the HTML tool and pgpedit.

use std::io::Cursor;
use std::sync::{Mutex, OnceLock};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, MessageBuilder,
    SignedPublicKey, SignedSecretKey, TheRing, DecryptionOptions,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, Password};
use rand::thread_rng;
use sha2::Sha256;

pub const VERSION: &str = if cfg!(feature = "demo") { "v17.4-demo" } else { "v17.4" };
pub const PRODUCT: &str = "pgpedit";

/// The program name as it was actually started (file name of the exe without extension),
/// so that help, messages and the window title follow a renamed exe.
pub fn app_name() -> &'static str {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| {
        std::env::args_os()
            .next()
            .and_then(|a| std::path::Path::new(&a).file_stem().map(|s| s.to_string_lossy().into_owned()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| PRODUCT.to_string())
    })
}

/// Prefix of environment variables, derived from the exe name: pgpedit.exe -> PGPEDIT,
/// my-crypt.exe -> MY_CRYPT. Used as `<PREFIX>_PIN`, `<PREFIX>_UI_LANG`.
pub fn env_prefix() -> String {
    app_name().chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// `<PREFIX>_<suffix>` from the exe name, falling back to `PGPEDIT_<suffix>`.
pub fn env_var(suffix: &str) -> Option<(String, String)> {
    let own = format!("{}_{suffix}", env_prefix());
    if let Ok(v) = std::env::var(&own) {
        return Some((own, v));
    }
    let fallback = format!("PGPEDIT_{suffix}");
    std::env::var(&fallback).ok().map(|v| (fallback, v))
}
const PBKDF2_ITERATIONS: u32 = 600_000;

#[cfg(not(feature = "demo"))]
const CONFIG: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/pgpedit/config.js"));
#[cfg(feature = "demo")]
const CONFIG: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/pgpedit/config.demo.js"));

pub const MSG_BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
pub const MSG_END: &str = "-----END PGP MESSAGE-----";

pub type Result<T> = std::result::Result<T, String>;

pub struct Keyring {
    /// `None` in the demo build: only a public key is embedded.
    pub secret: Option<SignedSecretKey>,
    pub public: SignedPublicKey,
    pub extra: Vec<SignedPublicKey>,
    pub fp_hex: String,
    pub blob: String,
}

fn js_const<'a>(src: &'a str, name: &str) -> &'a str {
    let Some(pos) = src.find(&format!("const {name}")) else { return "" };
    let rest = &src[pos..];
    let Some(beg) = rest.find('`') else { return "" };
    let rest = &rest[beg + 1..];
    let end = rest.find('`').unwrap_or(rest.len());
    rest[..end].trim()
}

fn load() -> Result<Keyring> {
    let sk_armor = js_const(CONFIG, "PRIVATE_KEY");
    let pk_armor = js_const(CONFIG, "PUBLIC_KEY");
    let (secret, public) = if !sk_armor.is_empty() {
        let (secret, _) = SignedSecretKey::from_string(sk_armor)
            .map_err(|e| format!("Не вдалося прочитати PRIVATE_KEY: {e}"))?;
        let public = secret.to_public_key();
        (Some(secret), public)
    } else if !pk_armor.is_empty() {
        // Demo: public key only — encryption and signature checks work, nothing else.
        let (public, _) = SignedPublicKey::from_string(pk_armor)
            .map_err(|e| format!("Не вдалося прочитати PUBLIC_KEY: {e}"))?;
        (None, public)
    } else {
        return Err("У збірці немає ключа (PRIVATE_KEY або PUBLIC_KEY у pgpedit/config.js)".into());
    };
    let mut extra = Vec::new();
    let extra_armor = js_const(CONFIG, "EXTRA_PUBLIC_KEYS");
    if !extra_armor.is_empty() {
        let (iter, _) = SignedPublicKey::from_string_many(extra_armor)
            .map_err(|e| format!("Не вдалося прочитати EXTRA_PUBLIC_KEYS: {e}"))?;
        for k in iter {
            extra.push(k.map_err(|e| format!("EXTRA_PUBLIC_KEYS: {e}"))?);
        }
    }
    let fp_hex = hex_lower(public.fingerprint().as_bytes());
    let blob = js_const(CONFIG, "ENCRYPTED_PASSPHRASE_BASE64").to_string();
    Ok(Keyring { secret, public, extra, fp_hex, blob })
}

/// Demo build / config without a private key.
pub fn is_demo() -> bool {
    keyring().map(|k| k.secret.is_none()).unwrap_or(false)
}

pub fn demo_message() -> String {
    format!(
        "Це демо-версія {}: у неї вшитий лише відкритий ключ, закритого ключа немає.\n\n\
         Шифрування і перевірка підпису працюють, а розшифрування й підписування недоступні.",
        app_name()
    )
}

fn secret_key(kr: &Keyring) -> Result<&SignedSecretKey> {
    kr.secret.as_ref().ok_or_else(demo_message)
}

pub fn keyring() -> Result<&'static Keyring> {
    static KR: OnceLock<std::result::Result<Keyring, String>> = OnceLock::new();
    KR.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn fmt_fingerprint(hex: &str) -> String {
    let up = hex.to_uppercase();
    up.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(" ")
}

// ------------------------------------------------------------------ gate / passphrase

static PASSPHRASE: Mutex<Option<String>> = Mutex::new(None);

pub fn cached_passphrase() -> Option<String> {
    PASSPHRASE.lock().ok().and_then(|g| g.clone())
}

pub fn forget_passphrase() {
    if let Ok(mut g) = PASSPHRASE.lock() {
        *g = None;
    }
}

pub fn gate_configured() -> bool {
    keyring().map(|k| !k.blob.is_empty()).unwrap_or(false)
}

const SB2_PREFIX: &str = "SB2:";

/// Whether the blob says a PIN is required (SB2 flags bit0). Old-format blobs: unknown → true.
fn blob_has_pin(kr: &Keyring) -> bool {
    let b: String = kr.blob.split_whitespace().collect();
    match b.strip_prefix(SB2_PREFIX).and_then(|r| base64::engine::general_purpose::STANDARD.decode(r).ok()) {
        Some(raw) if !raw.is_empty() => raw[0] & 1 == 1,
        _ => true,
    }
}

/// Gate v2 (HTML v17.3+): "SB2:" + base64( flags | ops u32 LE | mem u32 LE | salt 16 | nonce 24 | secretbox )
/// key = libsodium crypto_pwhash (Argon2id v1.3, p=1), box = crypto_secretbox_easy (XSalsa20-Poly1305).
fn decrypt_blob_sb2(b64: &str, pin: &str) -> Result<String> {
    use xsalsa20poly1305::aead::{Aead as _, KeyInit as _};
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "Пошкоджений blob (base64)".to_string())?;
    if raw.len() < 1 + 4 + 4 + 16 + 24 + 16 {
        return Err("Пошкоджений blob (закороткий)".into());
    }
    let ops = u32::from_le_bytes(raw[1..5].try_into().unwrap());
    let mem = u32::from_le_bytes(raw[5..9].try_into().unwrap());
    let (salt, nonce, sbox) = (&raw[9..25], &raw[25..49], &raw[49..]);
    let params = argon2::Params::new(mem / 1024, ops, 1, Some(32))
        .map_err(|e| format!("Криптографія: некоректні параметри Argon2 ({e})"))?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    a2.hash_password_into(pin.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Криптографія недоступна: Argon2id не виконався ({e})"))?;
    let cipher = xsalsa20poly1305::XSalsa20Poly1305::new((&key).into());
    let plain = cipher
        .decrypt(xsalsa20poly1305::Nonce::from_slice(nonce), sbox)
        .map_err(|_| "Невірний PIN".to_string())?;
    let json = String::from_utf8(plain).map_err(|_| "Пошкоджений blob (JSON)".to_string())?;
    json_string_field(&json, "passphrase").ok_or_else(|| "Пошкоджений blob (немає passphrase)".to_string())
}

fn decrypt_blob(kr: &Keyring, pin: &str) -> Result<String> {
    let compact: String = kr.blob.split_whitespace().collect();
    if let Some(rest) = compact.strip_prefix(SB2_PREFIX) {
        return decrypt_blob_sb2(rest, pin);
    }
    // Old format (HTML ≤ v17.2): PBKDF2-SHA256(PIN, fingerprint, 600k) + AES-256-GCM.
    let raw = base64::engine::general_purpose::STANDARD
        .decode(kr.blob.split_whitespace().collect::<String>())
        .map_err(|_| "Пошкоджений ENCRYPTED_PASSPHRASE_BASE64".to_string())?;
    if raw.len() < 12 + 16 {
        return Err("Пошкоджений ENCRYPTED_PASSPHRASE_BASE64".into());
    }
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(pin.as_bytes(), kr.fp_hex.as_bytes(), PBKDF2_ITERATIONS, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
        .map_err(|_| "Невірний PIN".to_string())?;
    let json = String::from_utf8(plain).map_err(|_| "Невірний PIN".to_string())?;
    json_string_field(&json, "passphrase").ok_or_else(|| "Пошкоджений blob (немає passphrase)".to_string())
}

/// Minimal extraction of a string field from `JSON.stringify({...})` output.
fn json_string_field(json: &str, field: &str) -> Option<String> {
    let key = format!("\"{field}\"");
    let rest = &json[json.find(&key)? + key.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    let mut pending_hi: Option<u32> = None;
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let e = chars.next()?;
                let ch = match e {
                    '"' => '"',
                    '\\' => '\\',
                    '/' => '/',
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let v = u32::from_str_radix(&hex, 16).ok()?;
                        if (0xD800..0xDC00).contains(&v) {
                            pending_hi = Some(v);
                            continue;
                        }
                        if (0xDC00..0xE000).contains(&v) {
                            let hi = pending_hi.take()?;
                            char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (v - 0xDC00))?
                        } else {
                            char::from_u32(v)?
                        }
                    }
                    _ => return None,
                };
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    None
}

/// Checks that `pw` really unlocks the embedded secret key.
fn passphrase_ok(kr: &Keyring, pw: &str) -> bool {
    let Some(secret) = kr.secret.as_ref() else { return false };
    let pw = Password::from(pw);
    DetachedSignature::sign_binary_data(
        thread_rng(),
        &secret.primary_key,
        &pw,
        HashAlgorithm::Sha256,
        &b"pgpedit"[..],
    )
    .is_ok()
}

/// Without a PIN: the blob may be protected by an empty PIN.
pub fn try_unlock_without_pin() -> bool {
    if cached_passphrase().is_some() {
        return true;
    }
    let Ok(kr) = keyring() else { return false };
    if kr.blob.is_empty() || blob_has_pin(kr) {
        return false;
    }
    match decrypt_blob(kr, "") {
        Ok(p) if passphrase_ok(kr, &p) => {
            *PASSPHRASE.lock().unwrap() = Some(p);
            true
        }
        _ => false,
    }
}

/// `secret` is the gate PIN, or — when no blob is embedded — the key passphrase itself.
pub fn unlock(secret: &str) -> Result<()> {
    let kr = keyring()?;
    secret_key(kr)?;
    let pass = if kr.blob.is_empty() { secret.to_string() } else { decrypt_blob(kr, secret)? };
    if !passphrase_ok(kr, &pass) {
        return Err(if kr.blob.is_empty() {
            "Невірна пасфраза від ключа".into()
        } else {
            "PIN підійшов, але пасфраза з blob не відкриває ключ".into()
        });
    }
    *PASSPHRASE.lock().unwrap() = Some(pass);
    Ok(())
}

fn passphrase() -> Result<Password> {
    cached_passphrase().map(|p| Password::from(p.as_str())).ok_or_else(|| "Ключ заблоковано".into())
}

// ------------------------------------------------------------------ encrypt / decrypt

fn encryption_targets(key: &SignedPublicKey) -> Vec<&pgp::packet::PublicSubkey> {
    let mut out = Vec::new();
    for sub in &key.public_subkeys {
        let flagged = sub
            .signatures
            .iter()
            .any(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage());
        if sub.key.algorithm().can_encrypt() && flagged {
            out.push(&sub.key);
        }
    }
    if out.is_empty() {
        for sub in &key.public_subkeys {
            if sub.key.algorithm().can_encrypt() {
                out.push(&sub.key);
                break;
            }
        }
    }
    out
}

/// Encrypts `data` to the own key and all EXTRA_PUBLIC_KEYS.
/// `name` goes into the literal data packet (gpg restores it with --use-embedded-filename).
pub fn encrypt(data: &[u8], name: &str, armor: bool) -> Result<Vec<u8>> {
    let kr = keyring()?;
    let mut rng = thread_rng();
    let mut b = MessageBuilder::from_bytes(name.as_bytes().to_vec(), data.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    let mut n = 0;
    for key in std::iter::once(&kr.public).chain(kr.extra.iter()) {
        let targets = encryption_targets(key);
        if targets.is_empty() && key.primary_key.algorithm().can_encrypt() {
            b.encrypt_to_key(&mut rng, &key.primary_key).map_err(|e| e.to_string())?;
            n += 1;
        }
        for t in targets {
            b.encrypt_to_key(&mut rng, t).map_err(|e| e.to_string())?;
            n += 1;
        }
    }
    if n == 0 {
        return Err("Немає ключа, придатного для шифрування".into());
    }
    if armor {
        b.to_armored_string(&mut rng, Default::default()).map(String::into_bytes).map_err(|e| e.to_string())
    } else {
        b.to_vec(&mut rng).map_err(|e| e.to_string())
    }
}

pub fn encrypt_text(text: &str) -> Result<String> {
    let out = encrypt(text.as_bytes(), "", true)?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

pub struct Decrypted {
    pub data: Vec<u8>,
    pub file_name: String,
}

/// Decrypts an armored or binary OpenPGP message.
pub fn decrypt(input: &[u8]) -> Result<Decrypted> {
    let kr = keyring()?;
    let sk = secret_key(kr)?;
    let pw = passphrase()?;
    let (msg, _) = Message::from_reader(std::io::BufReader::new(Cursor::new(input.to_vec())))
        .map_err(|e| format!("Це не PGP-повідомлення: {e}"))?;
    if !msg.is_encrypted() {
        return Err("Повідомлення не зашифроване".into());
    }
    let ring = TheRing {
        secret_keys: vec![sk],
        key_passwords: vec![&pw],
        decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
        ..Default::default()
    };
    let (mut msg, _) = msg.decrypt_the_ring(ring, true).map_err(|e| match e {
        pgp::errors::Error::MissingKey => "Повідомлення зашифроване не для цього ключа".to_string(),
        e => format!("Не вдалося розшифрувати: {e}"),
    })?;
    if msg.is_compressed() {
        msg = msg.decompress().map_err(|e| e.to_string())?;
    }
    let file_name = msg
        .literal_data_header()
        .map(|h| String::from_utf8_lossy(h.file_name()).into_owned())
        .unwrap_or_default();
    let data = msg.as_data_vec().map_err(|e| format!("Не вдалося розшифрувати: {e}"))?;
    Ok(Decrypted { data, file_name })
}

// ------------------------------------------------------------------ signatures

pub fn clearsign(text: &str) -> Result<String> {
    let kr = keyring()?;
    let sk = secret_key(kr)?;
    let pw = passphrase()?;
    let msg = CleartextSignedMessage::sign(thread_rng(), text, &sk.primary_key, &pw)
        .map_err(|e| format!("Не вдалося підписати: {e}"))?;
    msg.to_armored_string(Default::default()).map_err(|e| e.to_string())
}

pub fn sign_detached(data: &[u8]) -> Result<String> {
    let kr = keyring()?;
    let sk = secret_key(kr)?;
    let pw = passphrase()?;
    let sig = DetachedSignature::sign_binary_data(
        thread_rng(),
        &sk.primary_key,
        &pw,
        HashAlgorithm::Sha256,
        data,
    )
    .map_err(|e| format!("Не вдалося підписати: {e}"))?;
    sig.to_armored_string(Default::default()).map_err(|e| e.to_string())
}

pub struct VerifyReport {
    pub ok: bool,
    pub signer: String,
    pub fingerprint: String,
    pub key_id: String,
    pub created: String,
}

fn all_keys(kr: &Keyring) -> Vec<&SignedPublicKey> {
    std::iter::once(&kr.public).chain(kr.extra.iter()).collect()
}

fn verify_with(kr: &Keyring, sig: &pgp::packet::Signature, data: &[u8]) -> VerifyReport {
    let key_id = sig
        .issuer_key_id()
        .first()
        .map(|k| hex_lower(k.as_ref()).to_uppercase())
        .or_else(|| sig.issuer_fingerprint().first().map(|f| hex_lower(f.as_bytes()).to_uppercase()))
        .unwrap_or_else(|| "?".into());
    let created = sig
        .created()
        .map(|t| {
            let secs = t.as_secs() as i64;
            fmt_utc(secs)
        })
        .unwrap_or_default();
    for key in all_keys(kr) {
        let uid = key.details.users.first().map(|u| String::from_utf8_lossy(u.id.id()).into_owned()).unwrap_or_default();
        let fp = fmt_fingerprint(&hex_lower(key.fingerprint().as_bytes()));
        if sig.verify(&key.primary_key, data).is_ok() {
            return VerifyReport { ok: true, signer: uid, fingerprint: fp, key_id, created };
        }
        for sub in &key.public_subkeys {
            if sig.verify(&sub.key, data).is_ok() {
                return VerifyReport { ok: true, signer: uid, fingerprint: fp, key_id, created };
            }
        }
    }
    VerifyReport { ok: false, signer: String::new(), fingerprint: String::new(), key_id, created }
}

/// Verifies a clearsigned text. Returns one report per signature.
pub fn verify_cleartext(text: &str) -> Result<(Vec<VerifyReport>, String)> {
    let kr = keyring()?;
    let (msg, _) = CleartextSignedMessage::from_string(text.trim())
        .map_err(|_| "Це не підписаний PGP-текст (CLEARSIGN)".to_string())?;
    let signed = msg.signed_text();
    let reports = msg
        .signatures()
        .iter()
        .map(|s| verify_with(kr, s, signed.as_bytes()))
        .collect();
    Ok((reports, msg.text().to_string()))
}

pub fn strip_cleartext(text: &str) -> Result<String> {
    let (msg, _) = CleartextSignedMessage::from_string(text.trim())
        .map_err(|_| "Це не підписаний PGP-текст (CLEARSIGN)".to_string())?;
    Ok(msg.text().to_string())
}

/// Verifies a detached signature (armored or binary) over `data`.
pub fn verify_detached(data: &[u8], sig: &[u8]) -> Result<VerifyReport> {
    let kr = keyring()?;
    let (sig, _) = DetachedSignature::from_reader_single(std::io::BufReader::new(Cursor::new(sig.to_vec())))
        .map_err(|e| format!("Не вдалося прочитати підпис: {e}"))?;
    let s = &sig.signature;
    Ok(verify_with(kr, s, data))
}

// ------------------------------------------------------------------ info

pub fn public_key_armored() -> Result<String> {
    keyring()?.public.to_armored_string(Default::default()).map_err(|e| e.to_string())
}

pub fn key_summary() -> Result<String> {
    let kr = keyring()?;
    let mut s = String::new();
    let line = |k: &SignedPublicKey| {
        let uid = k.details.users.first().map(|u| String::from_utf8_lossy(u.id.id()).into_owned()).unwrap_or_else(|| "—".into());
        format!("  {uid}\n  {}\n", fmt_fingerprint(&hex_lower(k.fingerprint().as_bytes())))
    };
    s.push_str(if kr.secret.is_none() { "Відкритий ключ (ДЕМО — закритого ключа немає):\n" } else { "Мій ключ:\n" });
    s.push_str(&line(&kr.public));
    if !kr.extra.is_empty() {
        s.push_str("Додаткові отримувачі:\n");
        for k in &kr.extra {
            s.push_str(&line(k));
        }
    }
    if kr.secret.is_none() {
        s.push_str("Режим: ДЕМО — лише шифрування і перевірка підпису\n");
        return Ok(s);
    }
    s.push_str(if kr.blob.is_empty() {
        "Gate: не налаштований (пасфраза вводиться вручну)\n"
    } else {
        if kr.blob.trim_start().starts_with(SB2_PREFIX) {
            "Gate: PIN → Argon2id → XSalsa20-Poly1305 (SB2, як у HTML v17.3)\n"
        } else {
            "Gate: PIN → PBKDF2 600k → AES-GCM (старий формат)\n"
        }
    });
    s.push_str(if cached_passphrase().is_some() { "Стан: розблоковано\n" } else { "Стан: заблоковано\n" });
    Ok(s)
}

// ------------------------------------------------------------------ helpers

/// Finds all `begin…end` blocks in `text` (byte ranges, end inclusive of the END line).
pub fn find_blocks(text: &str, begin: &str, end: &str) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut off = 0;
    while let Some(b) = text[off..].find(begin) {
        let b = off + b;
        let Some(e) = text[b..].find(end) else { break };
        let e = b + e + end.len();
        out.push(b..e);
        off = e;
    }
    out
}

pub fn is_whole_message(text: &str) -> bool {
    let t = text.trim();
    t.starts_with(MSG_BEGIN) && t.ends_with(MSG_END) && find_blocks(t, MSG_BEGIN, MSG_END).len() == 1
}

fn fmt_utc(secs: i64) -> String {
    // civil-from-days (Howard Hinnant), good enough for a timestamp line
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", rem / 3600, rem % 3600 / 60, rem % 60)
}
