use std::{ffi::c_void, io::{self, BufReader, Read, Write}, panic::{catch_unwind, AssertUnwindSafe}, ptr, slice};
use pgp::{
    composed::{Deserializable, DetachedSignature, EncryptionCaps, KeyType, Message, MessageBuilder,
        PublicOrSecret, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder},
    crypto::{aead::{AeadAlgorithm, ChunkSize}, hash::HashAlgorithm, public_key::PublicKeyAlgorithm as Alg,
        sym::SymmetricKeyAlgorithm as Sym},
    packet::{PacketTrait, Signature, SignatureType, SignatureVersion, Subpacket, SubpacketData},
    types::{CompressionAlgorithm, Duration, KeyDetails, KeyVersion, PacketLength, Password, S2kParams, SecretParams, StringToKey, Timestamp},
};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use smallvec::smallvec;
use zeroize::{Zeroize, Zeroizing};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_KEY_BYTES: usize = 1024 * 1024;
const MAX_JSON_BYTES: usize = 64 * 1024 * 1024;
fn error(message: &str) -> Box<dyn std::error::Error> { Box::new(io::Error::other(message)) }
macro_rules! bail { ($message:expr) => { return Err(error($message)) }; }
macro_rules! ensure { ($condition:expr,$message:expr) => { if !$condition { bail!($message); } }; }

struct SensitiveJson(Value);
fn erase_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(erase_json),
        Value::Object(values) => values.values_mut().for_each(erase_json),
        _ => {},
    }
}
impl Drop for SensitiveJson {
    fn drop(&mut self) { erase_json(&mut self.0); }
}

#[repr(C)]
pub struct Buffer { pub data: *mut u8, pub len: usize, pub capacity: usize }
impl Buffer {
    const EMPTY: Self = Self { data: ptr::null_mut(), len: 0, capacity: 0 };
    fn from_vec(mut bytes: Vec<u8>) -> Self {
        if bytes.is_empty() { return Self::EMPTY; }
        let buffer = Self { data: bytes.as_mut_ptr(), len: bytes.len(), capacity: bytes.capacity() };
        std::mem::forget(bytes);
        buffer
    }
}
type ReadFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> bool;
type WriteFn = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> bool;
#[derive(Clone, Copy, Debug)]
struct Stream { context: usize, read: Option<ReadFn>, write: Option<WriteFn> }
impl Read for Stream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() { return Ok(0); }
        let mut received = 0;
        match self.read {
            Some(read) if unsafe { read(self.context as *mut c_void, bytes.as_mut_ptr(), bytes.len(), &mut received) }
                && received <= bytes.len() => Ok(received),
            _ => Err(io::Error::other("input unavailable")),
        }
    }
}
impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.write {
            Some(write) if unsafe { write(self.context as *mut c_void, bytes.as_ptr(), bytes.len()) } => Ok(bytes.len()),
            _ => Err(io::Error::other("output unavailable")),
        }
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn field<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    request.get(name).and_then(Value::as_str).ok_or_else(|| error("missing field"))
}
fn algorithm(alg: Alg) -> Result<&'static str> {
    match alg {
        Alg::MlKem1024X448 => Ok("ML-KEM-1024+X448"),
        Alg::MlKem768X25519 => Ok("ML-KEM-768+X25519"),
        Alg::MlDsa87Ed448 => Ok("ML-DSA-87+Ed448"),
        Alg::MlDsa65Ed25519 => Ok("ML-DSA-65+Ed25519"),
        Alg::SlhDsaShake256s => Ok("SLH-DSA-SHAKE-256s"),
        Alg::Ed448 => Ok("Ed448"),
        Alg::Ed25519 => Ok("Ed25519"),
        Alg::X25519 => Ok("X25519"),
        Alg::X448 => Ok("X448"),
        _ => bail!("unsupported algorithm"),
    }
}
fn signing(alg: Alg) -> bool { matches!(alg, Alg::MlDsa87Ed448 | Alg::MlDsa65Ed25519 | Alg::SlhDsaShake256s | Alg::Ed448 | Alg::Ed25519) }
fn encrypting(alg: Alg) -> bool { matches!(alg, Alg::MlKem1024X448 | Alg::MlKem768X25519 | Alg::X25519 | Alg::X448) }
fn fingerprint(key: &impl KeyDetails) -> String { format!("{:X}", key.fingerprint()) }
fn time_valid(sig: &Signature, now: u32) -> bool {
    let Some(created) = sig.created().map(Timestamp::as_secs) else { return false; };
    created <= now && sig.signature_expiration_time().is_none_or(|d| d.as_secs() == 0 || u64::from(created)+u64::from(d.as_secs()) > u64::from(now))
}
fn latest<'a>(signatures: &'a [Signature], kind: SignatureType, now: u32) -> Option<&'a Signature> {
    signatures.iter().filter(|s| s.typ() == Some(kind) && time_valid(s,now))
        .max_by_key(|s| s.created().map(Timestamp::as_secs))
}
fn expiration(key: &impl KeyDetails, sig: &Signature) -> u64 {
    sig.key_expiration_time().filter(|d| d.as_secs() != 0)
        .map_or(0, |d| u64::from(key.created_at().as_secs())+u64::from(d.as_secs()))
}
fn active(key: &impl KeyDetails, sig: &Signature, now: u32) -> bool {
    key.created_at().as_secs() <= now && time_valid(sig,now)
        && (expiration(key,sig) == 0 || expiration(key,sig) > u64::from(now))
}
fn active_user(user: &pgp::types::SignedUser, now: u32) -> bool {
    user.signatures.iter().filter(|sig| sig.is_certification() && time_valid(sig,now))
        .max_by_key(|sig| (sig.created().map(Timestamp::as_secs),sig.typ() == Some(SignatureType::CertRevocation)))
        .is_some_and(|sig| sig.typ() != Some(SignatureType::CertRevocation))
}
fn key_policy(key: &SignedPublicKey) -> Result<Value> { key_policy_at(key,Timestamp::now().as_secs()) }
fn key_policy_at(key: &SignedPublicKey, now: u32) -> Result<Value> {
    ensure!(key.version() == KeyVersion::V6 && signing(key.algorithm()), "unsupported primary key");
    ensure!(key.public_subkeys.len() <= 32 && key.details.users.len() <= 32, "too many components");
    key.verify_bindings()?;
    let direct = latest(&key.details.direct_signatures,SignatureType::Key,now)
        .ok_or_else(|| error("missing direct key binding"))?;
    let user = key.details.users.iter().find(|user| active_user(user,now));
    let valid = key.details.revocation_signatures.is_empty() && active(key,direct,now) && user.is_some();
    let uid = match user {
        Some(user) => user.id.as_str().ok_or_else(|| error("invalid user id"))?.to_owned(),
        None => fingerprint(key),
    };
    ensure!(!uid.trim().is_empty() && uid.chars().count() <= 512 && !uid.chars().any(char::is_control), "invalid user id");
    let mut signers = Vec::new();
    let mut recipients = Vec::new();
    let mut decryption_recipients = Vec::new();
    let mut algorithms = vec![algorithm(key.algorithm())?];
    let mut active_encryption = None;
    if valid && direct.key_flags().sign() {
        signers.push(json!({"fingerprint":fingerprint(key),"algorithm":algorithm(key.algorithm())?}));
    }
    for sub in &key.public_subkeys {
        ensure!(sub.key.version() == KeyVersion::V6, "unsupported subkey version");
        let name = algorithm(sub.key.algorithm())?;
        if encrypting(sub.key.algorithm()) { decryption_recipients.push(fingerprint(&sub.key)); }
        if !algorithms.contains(&name) { algorithms.push(name); }
        if sub.signatures.iter().any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)) { continue; }
        let Some(binding) = latest(&sub.signatures,SignatureType::SubkeyBinding,now) else { continue; };
        if !valid || !active(&sub.key,binding,now) { continue; }
        if signing(sub.key.algorithm()) && binding.key_flags().sign() {
            let back = binding.embedded_signature().ok_or_else(|| error("missing back signature"))?;
            ensure!(time_valid(back,now),"invalid back signature time");
            signers.push(json!({"fingerprint":fingerprint(&sub.key),"algorithm":name}));
        }
        if encrypting(sub.key.algorithm())
            && (binding.key_flags().encrypt_comms() || binding.key_flags().encrypt_storage()) {
            if active_encryption.is_none() { active_encryption = Some(name); }
            recipients.push(fingerprint(&sub.key));
        }
    }
    if let Some(name) = active_encryption {
        if let Some(index) = algorithms.iter().position(|candidate| *candidate == name).filter(|index| *index > 1) {
            let name = algorithms.remove(index);
            algorithms.insert(1,name);
        }
    }
    Ok(json!({"fingerprint":fingerprint(key),"user":uid,"algorithm":algorithms.join(" / "),
        "created":key.created_at().as_secs(),"expires":expiration(key,direct),"valid":valid,
        "signers":signers,"recipients":recipients,"decrypt_recipients":decryption_recipients}))
}
fn supported_protection(params: &SecretParams) -> bool {
    match params {
        SecretParams::Plain(_) => true,
        SecretParams::Encrypted(p) => match p.string_to_key_params() {
            S2kParams::Aead { sym_alg: Sym::AES256, s2k: StringToKey::Argon2 { t,p,m_enc,.. }, .. }
                => (1..=16).contains(t) && (1..=16).contains(p) && (16..=18).contains(m_enc),
            _ => false,
        },
    }
}
fn supported_secret(key: &impl PacketTrait, params: &SecretParams) -> bool {
    supported_protection(params) && (params.is_encrypted()
        || matches!(key.packet_header().packet_length(), PacketLength::Fixed(size) if size as usize == key.write_len()))
}
fn check_plaintext_packets(source: &str) -> Result<()> {
    let options = pgp::armor::DearmorOptions::new().set_limit(MAX_KEY_BYTES);
    let decoder = pgp::armor::Dearmor::with_options(BufReader::new(source.as_bytes()),options);
    let mut binary = Zeroizing::new(Vec::new());
    decoder.take((MAX_KEY_BYTES+1) as u64).read_to_end(&mut *binary)?;
    ensure!(binary.len() <= MAX_KEY_BYTES,"invalid key size");
    let mut cursor = std::io::Cursor::new(binary.as_slice());
    let mut count = 0;
    while cursor.position() < binary.len() as u64 {
        count += 1; ensure!(count <= 4096,"too many packets");
        let header = pgp::packet::PacketHeader::try_from_reader(&mut cursor)?;
        let PacketLength::Fixed(size) = header.packet_length() else { bail!("invalid key packet length") };
        let start = cursor.position() as usize;
        let end = start.checked_add(size as usize).filter(|end| *end <= binary.len()).ok_or_else(|| error("truncated key packet"))?;
        cursor.set_position(end as u64);
        let body = &binary[start..end];
        if !matches!(header.tag(),pgp::types::Tag::SecretKey | pgp::types::Tag::SecretSubkey) || body.len()<10 || body[0]!=6 { continue; }
        let public_size = u32::from_be_bytes(body[6..10].try_into()?) as usize;
        if 10usize.checked_add(public_size).and_then(|index| body.get(index)) != Some(&0) { continue; }
        match header.tag() {
            pgp::types::Tag::SecretKey => {
                let key = pgp::packet::SecretKey::try_from_reader(header,body)?;
                ensure!(supported_secret(&key,key.secret_params()),"invalid plaintext private key");
            },
            pgp::types::Tag::SecretSubkey => {
                let key = pgp::packet::SecretSubkey::try_from_reader(header,body)?;
                ensure!(supported_secret(&key,key.secret_params()),"invalid plaintext private key");
            },
            _ => {},
        }
    }
    Ok(())
}
fn single_armor(source: &str, kind: &str) -> bool {
    let source = source.trim();
    let begin = format!("-----BEGIN PGP {kind}-----");
    let end = format!("-----END PGP {kind}-----");
    source.starts_with(&begin) && source.ends_with(&end)
        && source.matches("-----BEGIN PGP ").count() == 1 && source.matches("-----END PGP ").count() == 1
}
fn parse(source: &str) -> Result<PublicOrSecret> {
    ensure!(!source.is_empty() && source.len() <= MAX_KEY_BYTES, "invalid key size");
    ensure!(single_armor(source,"PUBLIC KEY BLOCK") || single_armor(source,"PRIVATE KEY BLOCK"),"invalid key armor");
    check_plaintext_packets(source)?;
    let (mut keys,_) = PublicOrSecret::from_reader_many(source.as_bytes())?;
    let key = keys.next().ok_or_else(|| error("missing key"))??;
    ensure!(keys.next().is_none(), "multiple keys");
    if let PublicOrSecret::Secret(k) = &key {
        ensure!(supported_secret(&k.primary_key,k.primary_key.secret_params())
            && k.secret_subkeys.iter().all(|s| supported_secret(&s.key,s.key.secret_params())), "unsupported private-key protection");
    }
    let public = match &key { PublicOrSecret::Public(k) => k.clone(), PublicOrSecret::Secret(k) => k.to_public_key() };
    key_policy(&public)?;
    Ok(key)
}
fn public(source: &str) -> Result<SignedPublicKey> {
    match parse(source)? { PublicOrSecret::Public(k) => Ok(k), _ => bail!("expected public key") }
}
fn secret(source: &str) -> Result<SignedSecretKey> {
    match parse(source)? { PublicOrSecret::Secret(k) => Ok(k), _ => bail!("expected private key") }
}
struct ArmorSize(usize);
impl Write for ArmorSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.checked_add(bytes.len()).filter(|size| *size <= MAX_KEY_BYTES)
            .ok_or_else(|| io::Error::other("private key armor is too large"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn private_armor(key: &SignedSecretKey) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = ArmorSize(0);
    key.to_armored_writer(&mut size, Default::default())?;
    let mut bytes = Zeroizing::new(vec![0u8; size.0]);
    let mut destination = bytes.as_mut_slice();
    key.to_armored_writer(&mut destination, Default::default())?;
    ensure!(destination.is_empty(), "inconsistent private key armor length");
    Ok(bytes)
}
fn describe_public(public: &SignedPublicKey) -> Result<Value> {
    let mut data = key_policy(public)?;
    data["public"] = Value::String(public.to_armored_string(Default::default())?);
    Ok(data)
}
fn describe(key: &PublicOrSecret, private: &mut Zeroizing<Vec<u8>>) -> Result<Value> {
    match key {
        PublicOrSecret::Public(key) => describe_public(key),
        PublicOrSecret::Secret(key) => {
            let mut metadata = describe_public(&key.to_public_key())?;
            metadata["protected"] = Value::Bool(key.primary_key.secret_params().is_encrypted()
                || key.secret_subkeys.iter().any(|s| s.key.secret_params().is_encrypted()));
            *private = private_armor(key)?;
            Ok(metadata)
        }
    }
}
fn union<T: PartialEq + Clone>(target: &mut Vec<T>, incoming: &[T]) {
    for item in incoming { if !target.contains(item) { target.push(item.clone()); } }
}
fn merge(request: &Value) -> Result<Value> {
    let mut stored = public(field(request,"public")?)?;
    let incoming = public(field(request,"incoming")?)?;
    ensure!(stored.primary_key == incoming.primary_key,"different primary keys");
    union(&mut stored.details.revocation_signatures,&incoming.details.revocation_signatures);
    union(&mut stored.details.direct_signatures,&incoming.details.direct_signatures);
    for user in incoming.details.users {
        if let Some(existing) = stored.details.users.iter_mut().find(|u| u.id == user.id) {
            union(&mut existing.signatures,&user.signatures);
        } else { stored.details.users.push(user); }
    }
    for attr in incoming.details.user_attributes {
        if let Some(existing) = stored.details.user_attributes.iter_mut().find(|a| a.attr == attr.attr) {
            union(&mut existing.signatures,&attr.signatures);
        } else { stored.details.user_attributes.push(attr); }
    }
    for sub in incoming.public_subkeys {
        if let Some(existing) = stored.public_subkeys.iter_mut().find(|s| s.key.fingerprint() == sub.key.fingerprint()) {
            ensure!(existing.key == sub.key,"different subkeys");
            union(&mut existing.signatures,&sub.signatures);
        } else { stored.public_subkeys.push(sub); }
    }
    describe_public(&stored)
}
fn protection() -> S2kParams {
    let mut nonce = vec![0u8;12]; OsRng.fill_bytes(&mut nonce);
    S2kParams::Aead { sym_alg:Sym::AES256,aead_mode:AeadAlgorithm::Gcm,
        s2k:StringToKey::new_argon2(OsRng,3,4,17),nonce:nonce.into() }
}
fn create(request: &Value, password: &Password, private: &mut Zeroizing<Vec<u8>>) -> Result<Value> {
    let uid = field(request,"user")?;
    ensure!(!uid.trim().is_empty() && uid.chars().count() <= 512 && !uid.chars().any(char::is_control), "invalid user id");
    let now = Timestamp::now().as_secs();
    let expires = request.get("expires").and_then(Value::as_u64).unwrap_or(0);
    ensure!(expires > u64::from(now) && expires <= u64::from(u32::MAX), "invalid expiry");
    let duration = Duration::from_secs((expires-u64::from(now)) as u32);
    let selection = match request.get("algorithm") {
        None => "ML-DSA-87+Ed448",
        Some(Value::String(name)) => name.as_str(),
        _ => bail!("unsupported creation algorithm"),
    };
    let (primary, default_encryption) = match selection {
        "ML-DSA-87+Ed448" | "ML-KEM-1024+X448" => (KeyType::MlDsa87Ed448,Some(KeyType::MlKem1024X448)),
        "ML-DSA-65+Ed25519" | "ML-KEM-768+X25519" => (KeyType::MlDsa65Ed25519,Some(KeyType::MlKem768X25519)),
        "SLH-DSA-SHAKE-256s" => (KeyType::SlhDsaShake256s,Some(KeyType::MlKem1024X448)),
        "Ed448" => (KeyType::Ed448,Some(KeyType::X448)),
        "Ed25519" => (KeyType::Ed25519,None),
        _ => bail!("unsupported creation algorithm"),
    };
    let encryption = match request.get("encryption") {
        None => default_encryption.clone(),
        Some(Value::String(name)) => match name.as_str() {
            "none" => None,
            "ML-KEM-1024+X448" => Some(KeyType::MlKem1024X448),
            "ML-KEM-768+X25519" => Some(KeyType::MlKem768X25519),
            "X25519" => Some(KeyType::X25519),
            "X448" => Some(KeyType::X448),
            _ => bail!("unsupported encryption algorithm"),
        },
        _ => bail!("unsupported encryption algorithm"),
    };
    ensure!(!matches!(selection,"ML-KEM-1024+X448" | "ML-KEM-768+X25519") || encryption == default_encryption,
        "conflicting encryption preset");
    let mut builder = SecretKeyParamsBuilder::default();
    builder.version(KeyVersion::V6).key_type(primary)
        .can_certify(true).can_sign(true).feature_seipd_v1(false).feature_seipd_v2(true)
        .primary_user_id(uid.to_owned()).preferred_hash_algorithms(smallvec![HashAlgorithm::Sha3_512,HashAlgorithm::Sha512])
        .preferred_symmetric_algorithms(smallvec![Sym::AES256])
        .preferred_aead_algorithms(smallvec![(Sym::AES256,AeadAlgorithm::Gcm)]);
    if let Some(encryption) = encryption {
        builder.subkey(SubkeyParamsBuilder::default().version(KeyVersion::V6).key_type(encryption)
            .can_encrypt(EncryptionCaps::All).build()?);
    }
    let mut key = builder.build()?.generate(OsRng)?;
    for sig in &mut key.details.direct_signatures {
        let mut config = sig.config().ok_or_else(|| error("invalid binding"))?.clone();
        config.hashed_subpackets.push(Subpacket::regular(SubpacketData::KeyExpirationTime(duration))?);
        *sig = config.sign_key(&key.primary_key,&Password::empty(),key.primary_key.public_key())?;
    }
    for sub in &mut key.secret_subkeys {
        for sig in &mut sub.signatures {
            let mut config = sig.config().ok_or_else(|| error("invalid subkey binding"))?.clone();
            config.hashed_subpackets.push(Subpacket::regular(SubpacketData::KeyExpirationTime(duration))?);
            *sig = config.sign_subkey_binding(&key.primary_key,key.primary_key.public_key(),&Password::empty(),sub.key.public_key())?;
        }
    }
    if !password.read().is_empty() {
        key.primary_key.set_password_with_s2k(password,protection())?;
        for sub in &mut key.secret_subkeys { sub.key.set_password_with_s2k(password,protection())?; }
    }
    describe(&PublicOrSecret::Secret(key), private)
}
fn has(metadata: &Value, name: &str, id: &str) -> bool {
    metadata[name].as_array().is_some_and(|items| items.iter().any(|item|
        if name == "signers" { item["fingerprint"].as_str() == Some(id) } else { item.as_str() == Some(id) }))
}
fn check_id(key: &impl KeyDetails, request: &Value) -> Result<()> {
    ensure!(fingerprint(key) == field(request,"expected")?, "key fingerprint mismatch"); Ok(())
}
fn sign(request: &Value, key: &str, password: &Password, source: Stream) -> Result<Value> {
    let key = secret(key)?;
    check_id(&key.primary_key,request)?;
    let metadata = key_policy(&key.to_public_key())?;
    let id = field(request,"signer")?;
    ensure!(has(&metadata,"signers",id), "signing key unavailable");
    let signature = if fingerprint(&key.primary_key) == id {
        DetachedSignature::sign_binary_data(OsRng,&key.primary_key,password,HashAlgorithm::Sha3_512,source)?
    } else {
        let sub = key.secret_subkeys.iter().find(|s| fingerprint(&s.key) == id)
            .ok_or_else(|| error("signing subkey unavailable"))?;
        DetachedSignature::sign_binary_data(OsRng,&sub.key,password,HashAlgorithm::Sha3_512,source)?
    };
    Ok(json!({"signature":signature.to_armored_string(Default::default())?,"fingerprint":id,"primary":fingerprint(&key.primary_key)}))
}
fn verify(request: &Value, source: Stream) -> Result<Value> {
    let signature = field(request,"signature")?;
    ensure!(signature.len() <= 128*1024 && single_armor(signature,"SIGNATURE"),"invalid signature armor");
    let (mut signatures,_) = DetachedSignature::from_reader_many(signature.as_bytes())?;
    let signature = signatures.next().ok_or_else(|| error("missing signature"))??;
    ensure!(signatures.next().is_none(),"multiple signatures");
    let sig = &signature.signature;
    ensure!(sig.version() == SignatureVersion::V6 && sig.typ() == Some(SignatureType::Binary)
        && time_valid(sig,Timestamp::now().as_secs()),"invalid signature");
    ensure!(matches!(sig.hash_alg(),Some(HashAlgorithm::Sha3_512 | HashAlgorithm::Sha512)),"unsupported hash");
    let issuers = sig.issuer_fingerprint();
    ensure!(!issuers.is_empty(),"missing signature issuer");
    let keys = request["keys"].as_array().ok_or_else(|| error("missing keys"))?;
    ensure!(!keys.is_empty() && keys.len() <= 64,"invalid key count");
    for source_key in keys {
        let key = public(source_key.as_str().ok_or_else(|| error("invalid public key"))?)?;
        if !issuers.contains(&&key.primary_key.fingerprint())
            && !key.public_subkeys.iter().any(|sub| issuers.contains(&&sub.key.fingerprint())) { continue; }
        let metadata = key_policy_at(&key,sig.created().ok_or_else(|| error("missing signature time"))?.as_secs())?;
        let id = fingerprint(&key.primary_key);
        if issuers.contains(&&key.primary_key.fingerprint()) && has(&metadata,"signers",&id) {
            sig.verify(&key.primary_key,source)?;
            return Ok(json!({"fingerprint":id,"primary":id}));
        }
        for sub in &key.public_subkeys {
            let id = fingerprint(&sub.key);
            if issuers.contains(&&sub.key.fingerprint()) && has(&metadata,"signers",&id) {
                sig.verify(&sub.key,source)?;
                return Ok(json!({"fingerprint":id,"primary":fingerprint(&key.primary_key)}));
            }
        }
    }
    bail!("signature does not match selected keys")
}
fn encrypt(request: &Value, mut source: Stream) -> Result<Value> {
    let key = public(field(request,"public")?)?;
    check_id(&key.primary_key,request)?;
    let metadata = key_policy(&key)?;
    let sub = key.public_subkeys.iter().find(|s| has(&metadata,"recipients",&fingerprint(&s.key)))
        .ok_or_else(|| error("encryption subkey unavailable"))?;
    let compression = match request.get("compression") {
        None => 0,
        Some(value) => value.as_u64().filter(|level| *level <= 9).ok_or_else(|| error("invalid compression"))?,
    };
    let mut builder = MessageBuilder::from_reader("",source).seipd_v2(OsRng,Sym::AES256,AeadAlgorithm::Gcm,ChunkSize::default());
    if compression > 0 { builder.compression(CompressionAlgorithm::ZLIB); }
    builder.encrypt_to_key(OsRng,&sub.key)?;
    builder.to_writer(OsRng,&mut source)?;
    Ok(json!({}))
}
fn decrypt(request: &Value, key: &str, password: &Password, mut source: Stream) -> Result<Value> {
    let key = secret(key)?;
    check_id(&key.primary_key,request)?;
    let metadata = key_policy(&key.to_public_key())?;
    ensure!(!metadata["decrypt_recipients"].as_array().is_none_or(Vec::is_empty),"invalid decryption key");
    let message = Message::from_reader(BufReader::with_capacity(64*1024,source))?.0;
    ensure!(message.is_encrypted(),"expected encrypted message");
    let mut decrypted = message.decrypt(password,&key)?;
    if decrypted.is_compressed() { decrypted = decrypted.decompress()?; }
    ensure!(decrypted.is_literal(),"expected literal data");
    let mut buffer = Zeroizing::new(vec![0u8;64*1024]);
    loop {
        let size = decrypted.read(&mut buffer)?;
        if size == 0 { break; }
        source.write_all(&buffer[..size])?;
        buffer[..size].zeroize();
    }
    Ok(json!({}))
}
fn key_text<'a>(key: &'a [u8], converted: &'a mut Zeroizing<Vec<u8>>) -> Result<&'a str> {
    if key.is_ascii() { return Ok(std::str::from_utf8(key)?); }
    let size = key.len() + key.iter().filter(|byte| !byte.is_ascii()).count();
    ensure!(size <= MAX_KEY_BYTES, "invalid key size");
    converted.reserve_exact(size);
    for &byte in key {
        if byte.is_ascii() {
            converted.push(byte);
        } else {
            converted.push(0xc0 | (byte >> 6));
            converted.push(0x80 | (byte & 0x3f));
        }
    }
    Ok(std::str::from_utf8(converted)?)
}
fn process(request: &Value, key: &[u8], password: &[u8], source: Stream, private: &mut Zeroizing<Vec<u8>>) -> Result<Value> {
    let operation = field(request,"operation")?;
    ensure!(password.len() <= 1024,"invalid password size");
    ensure!(request.get("private").is_none() && request.get("source").is_none(), "invalid key input");
    ensure!(key.is_empty() || matches!(operation, "import" | "sign" | "decrypt"), "unexpected key input");
    let mut converted = Zeroizing::new(Vec::new());
    let key = key_text(key, &mut converted)?;
    let pw = Password::from(password);
    match operation {
        "create" => {
            ensure!(password.is_empty() || (!password.contains(&0)
                && std::str::from_utf8(password)?.chars().count() >= 12),"invalid password");
            create(request,&pw,private)
        },
        "import" => describe(&parse(key)?,private),
        "merge" => merge(request),
        "sign" => sign(request,key,&pw,source),
        "verify" => verify(request,source),
        "encrypt" => encrypt(request,source),
        "decrypt" => decrypt(request,key,&pw,source),
        _ => bail!("unsupported operation"),
    }
}
#[no_mangle]
pub unsafe extern "C" fn nito_openpgp_v2(request: *const u8, length: usize, password: *const u8, password_length: usize,
    key: *const u8, key_length: usize, context: *mut c_void, read: Option<ReadFn>, write: Option<WriteFn>,
    response: *mut Buffer, private_response: *mut Buffer) -> i32 {
    if response.is_null() || private_response.is_null() || response == private_response { return -1; }
    ptr::write(response, Buffer::EMPTY);
    ptr::write(private_response, Buffer::EMPTY);
    if request.is_null() || length == 0 || length > MAX_JSON_BYTES || password_length > 1024
        || key_length > MAX_KEY_BYTES || (key.is_null() && key_length != 0)
        || (password.is_null() && password_length != 0) { return -1; }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let request = SensitiveJson(serde_json::from_slice(slice::from_raw_parts(request,length))
            .map_err(|_| error("invalid request"))?);
        let password = if password_length == 0 { &[] } else { slice::from_raw_parts(password,password_length) };
        let key = if key_length == 0 { &[] } else { slice::from_raw_parts(key,key_length) };
        let mut private = Zeroizing::new(Vec::new());
        let metadata = SensitiveJson(process(&request.0,key,password,Stream { context:context as usize,read,write },&mut private)?);
        let bytes = serde_json::to_vec(&metadata.0)?;
        ensure!(bytes.len() <= MAX_JSON_BYTES, "response is too large");
        Ok((bytes,private))
    }));
    match result {
        Ok(Ok((metadata,mut private))) => {
            ptr::write(response, Buffer::from_vec(metadata));
            if !private.is_empty() {
                ptr::write(private_response, Buffer::from_vec(std::mem::take(&mut *private)));
            }
            0
        },
        _ => -1,
    }
}
#[no_mangle]
pub unsafe extern "C" fn nito_openpgp_free(buffer: *mut Buffer) {
    if buffer.is_null() { return; }
    let value = &mut *buffer;
    if !value.data.is_null() { let mut bytes = Vec::from_raw_parts(value.data,value.len,value.capacity); bytes.zeroize(); }
    *value = Buffer::EMPTY;
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::ser::Serialize;
    #[test]
    fn standalone_creation_choices() -> Result<()> {
        let password = Password::from("Standalone creation test password");
        for (name,signer,recipient) in [
            ("ML-DSA-87+Ed448","ML-DSA-87+Ed448",Some("ML-KEM-1024+X448")),
            ("ML-KEM-1024+X448","ML-DSA-87+Ed448",Some("ML-KEM-1024+X448")),
            ("SLH-DSA-SHAKE-256s","SLH-DSA-SHAKE-256s",Some("ML-KEM-1024+X448")),
            ("ML-DSA-65+Ed25519","ML-DSA-65+Ed25519",Some("ML-KEM-768+X25519")),
            ("ML-KEM-768+X25519","ML-DSA-65+Ed25519",Some("ML-KEM-768+X25519")),
            ("Ed448","Ed448",Some("X448")),("Ed25519","Ed25519",None),
        ] {
            let mut private = Zeroizing::new(Vec::new());
            let key = create(&json!({"user":"Standalone signing","expires":u64::from(Timestamp::now().as_secs())+86400,"algorithm":name}),&password,&mut private)?;
            let private = std::str::from_utf8(&private)?;
            assert!(key.get("private").is_none());
            assert_eq!(key["signers"].as_array().unwrap().len(),1);
            assert_eq!(key["signers"][0]["algorithm"],signer);
            assert_eq!(key["recipients"].as_array().unwrap().len(),usize::from(recipient.is_some()));
            let parsed = secret(private)?;
            assert!(supported_protection(parsed.primary_key.secret_params()) && parsed.primary_key.secret_params().is_encrypted());
            assert_eq!(parsed.secret_subkeys.len(),usize::from(recipient.is_some()));
            assert!(parsed.secret_subkeys.iter().all(|sub| supported_protection(sub.key.secret_params()) && sub.key.secret_params().is_encrypted()));
            assert_eq!(describe(&parse(private)?,&mut Zeroizing::new(Vec::new()))?["fingerprint"],key["fingerprint"]);
            let signature = sign(&json!({"expected":key["fingerprint"],"signer":key["fingerprint"]}),private,&password,Memory::new(b"standalone test").stream())?;
            let request = json!({"signature":signature["signature"],"keys":[key["public"]]});
            assert_eq!(verify(&request,Memory::new(b"standalone test").stream())?["primary"],key["fingerprint"]);
            assert!(verify(&request,Memory::new(b"changed").stream()).is_err());
            assert!(sign(&json!({"expected":key["fingerprint"],"signer":key["fingerprint"]}),private,&Password::from("wrong"),Memory::new(b"standalone test").stream()).is_err());
            assert!(sign(&json!({"expected":key["fingerprint"],"signer":"0".repeat(64)}),private,&password,Memory::new(b"standalone test").stream()).is_err());
            let encryption = json!({"expected":key["fingerprint"],"public":key["public"]});
            if let Some(recipient) = recipient {
                assert_eq!(algorithm(parsed.secret_subkeys[0].key.algorithm())?,recipient);
                let mut encrypted = Memory::new(b"Encrypted creation choice");
                encrypt(&encryption,encrypted.stream())?;
                let mut decrypted = Memory::new(&encrypted.output);
                decrypt(&encryption,private,&password,decrypted.stream())?;
                assert_eq!(decrypted.output,b"Encrypted creation choice");
                assert!(decrypt(&encryption,private,&Password::from("wrong"),Memory::new(&encrypted.output).stream()).is_err());
                let last = encrypted.output.len()-1; encrypted.output[last] ^= 1;
                assert!(decrypt(&encryption,private,&password,Memory::new(&encrypted.output).stream()).is_err());
            } else { assert!(encrypt(&encryption,Memory::new(b"unsupported").stream()).is_err()); }
            let expires = key["expires"].as_u64().unwrap() as u32;
            let retired = key_policy_at(&parsed.to_public_key(),expires)?;
            assert_eq!(retired["valid"],false);
            assert!(retired["signers"].as_array().unwrap().is_empty());
            assert!(retired["recipients"].as_array().unwrap().is_empty());
            assert_eq!(retired["decrypt_recipients"],key["decrypt_recipients"]);
            let mut partial = parsed.to_public_key(); partial.public_subkeys.clear();
            let merged = merge(&json!({"public":partial.to_armored_string(Default::default())?,"incoming":key["public"]}))?;
            assert_eq!(merged["public"],key["public"]);
        }
        for value in [json!("RSA"),json!("ECDSA"),json!("unknown"),json!(42),Value::Null] {
            assert!(create(&json!({"user":"Invalid algorithm","expires":u64::from(Timestamp::now().as_secs())+86400,"algorithm":value}),&password,&mut Zeroizing::new(Vec::new())).is_err());
        }
        Ok(())
    }
    #[test]
    fn optional_password_roundtrips() -> Result<()> {
        let content = b"Optional password signing and encryption";
        for name in ["ML-DSA-87+Ed448","ML-KEM-1024+X448","SLH-DSA-SHAKE-256s",
            "ML-DSA-65+Ed25519","ML-KEM-768+X25519","Ed448","Ed25519"] {
            let mut private = Zeroizing::new(Vec::new());
            let request = json!({"operation":"create","user":"Optional password test","algorithm":name,
                "encryption":if name == "ML-KEM-768+X25519" { "ML-KEM-768+X25519" } else { "ML-KEM-1024+X448" },
                "expires":u64::from(Timestamp::now().as_secs())+86400});
            let key = process(&request,&[],&[],Memory::new(b"").stream(),&mut private)?;
            assert_eq!(key["protected"],false);
            let armored = std::str::from_utf8(&private)?;
            let parsed = secret(armored)?;
            assert!(!parsed.primary_key.secret_params().is_encrypted());
            assert!(parsed.secret_subkeys.iter().all(|sub| !sub.key.secret_params().is_encrypted()));
            assert_eq!(&*private_armor(&parsed)?,&*private);
            let signature = sign(&json!({"expected":key["fingerprint"],"signer":key["fingerprint"]}),
                armored,&Password::empty(),Memory::new(content).stream())?;
            assert_eq!(verify(&json!({"keys":[key["public"]],"signature":signature["signature"]}),
                Memory::new(content).stream())?["primary"],key["fingerprint"]);
            let encryption = json!({"expected":key["fingerprint"],"public":key["public"]});
            let mut encrypted = Memory::new(content); encrypt(&encryption,encrypted.stream())?;
            let mut decrypted = Memory::new(&encrypted.output);
            decrypt(&encryption,armored,&Password::empty(),decrypted.stream())?;
            assert_eq!(decrypted.output,content);
            for password in [&b"short"[..],&b"12345678901"[..],&b"123456789012\0"[..],&[0xff;12][..]] {
                assert!(process(&request,&[],password,Memory::new(b"").stream(),&mut Zeroizing::new(Vec::new())).is_err());
            }
        }
        Ok(())
    }
    #[test]
    fn plaintext_secret_packet_lengths() -> Result<()> {
        struct Raw<'a>(&'a [u8]);
        impl Serialize for Raw<'_> {
            fn to_writer<W: Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
                writer.write_all(self.0)?; Ok(())
            }
            fn write_len(&self) -> usize { self.0.len() }
        }
        let mut private = Zeroizing::new(Vec::new());
        let request = json!({"user":"Packet length test","algorithm":"Ed448","encryption":"X448",
            "expires":u64::from(Timestamp::now().as_secs())+86400});
        let metadata = create(&request,&Password::empty(),&mut private)?;
        let key = secret(std::str::from_utf8(&private)?)?;
        let mut binary = Zeroizing::new(Vec::new());
        key.to_writer(&mut *binary)?;
        let mut cursor = std::io::Cursor::new(binary.as_slice());
        let mut checked = 0;
        while cursor.position() < binary.len() as u64 {
            let start = cursor.position() as usize;
            let header = pgp::packet::PacketHeader::try_from_reader(&mut cursor)?;
            let PacketLength::Fixed(size) = header.packet_length() else { bail!("invalid test packet") };
            let body = cursor.position() as usize;
            let end = body+size as usize;
            cursor.set_position(end as u64);
            if !matches!(header.tag(),pgp::types::Tag::SecretKey | pgp::types::Tag::SecretSubkey) { continue; }
            checked += 1;
            for delta in [-1,0,1] {
                let mut changed = Zeroizing::new(Vec::new());
                changed.extend_from_slice(&binary[..start]);
                changed.extend_from_slice(&[0xc0|u8::from(header.tag()),255]);
                changed.extend_from_slice(&(size.wrapping_add_signed(delta)).to_be_bytes());
                changed.extend_from_slice(&binary[body..end-usize::from(delta<0)]);
                if delta>0 { changed.push(0); }
                changed.extend_from_slice(&binary[end..]);
                let mut armored = Zeroizing::new(Vec::new());
                pgp::armor::write(&Raw(&changed),pgp::armor::BlockType::PrivateKey,&mut *armored,None,false)?;
                let parsed = parse(std::str::from_utf8(&armored)?);
                if delta==0 {
                    assert_eq!(describe(&parsed?,&mut Zeroizing::new(Vec::new()))?["fingerprint"],metadata["fingerprint"]);
                } else { assert!(parsed.is_err(),"{:?} delta {delta}",header.tag()); }
            }
        }
        assert_eq!(checked,2);
        Ok(())
    }
    #[test]
    fn independent_encryption_choices() -> Result<()> {
        let password = Password::from("Independent encryption test password");
        for (name,expected) in [("none",None),("ML-KEM-1024+X448",Some(Alg::MlKem1024X448)),
            ("ML-KEM-768+X25519",Some(Alg::MlKem768X25519)),("X25519",Some(Alg::X25519)),("X448",Some(Alg::X448))] {
            let request = json!({"user":"Independent encryption","expires":u64::from(Timestamp::now().as_secs())+86400,
                "algorithm":"Ed25519","encryption":name});
            let mut private = Zeroizing::new(Vec::new());
            let key = create(&request,&password,&mut private)?;
            let private = std::str::from_utf8(&private)?;
            let parsed = secret(private)?;
            assert_eq!(parsed.primary_key.algorithm(),Alg::Ed25519);
            assert_eq!(parsed.secret_subkeys.first().map(|sub| sub.key.algorithm()),expected);
            assert_eq!(key["signers"][0]["algorithm"],"Ed25519");
            let mut encrypted = Memory::new(b"Independent encryption payload");
            let request = json!({"expected":key["fingerprint"],"public":key["public"]});
            if expected.is_some() {
                encrypt(&request,encrypted.stream())?;
                let mut decrypted = Memory::new(&encrypted.output);
                decrypt(&request,private,&password,decrypted.stream())?;
                assert_eq!(decrypted.output,b"Independent encryption payload");
            } else { assert!(encrypt(&request,encrypted.stream()).is_err()); }
        }
        for (algorithm,encryption) in [("ML-KEM-1024+X448",json!("none")),("ML-KEM-1024+X448",json!("ML-KEM-768+X25519")),
            ("ML-KEM-768+X25519",json!("X25519")),("ML-DSA-65+Ed25519",json!("unknown")),("Ed448",Value::Null),("Ed448",json!(42))] {
            assert!(create(&json!({"user":"Invalid encryption","expires":u64::from(Timestamp::now().as_secs())+86400,
                "algorithm":algorithm,"encryption":encryption}),&password,&mut Zeroizing::new(Vec::new())).is_err());
        }
        for algorithm in ["ML-DSA-87+Ed448","ML-DSA-65+Ed25519","SLH-DSA-SHAKE-256s","Ed448"] {
            let mut private = Zeroizing::new(Vec::new());
            let key = create(&json!({"user":"Signing only","expires":u64::from(Timestamp::now().as_secs())+86400,
                "algorithm":algorithm,"encryption":"none"}),&password,&mut private)?;
            assert_eq!(key["signers"].as_array().unwrap().len(),1);
            assert!(key["recipients"].as_array().unwrap().is_empty());
            assert!(secret(std::str::from_utf8(&private)?)?.secret_subkeys.is_empty());
        }
        Ok(())
    }
    #[test]
    fn mixed_encryption_labels_follow_active_recipient() -> Result<()> {
        for (retired,selected,revoke) in [(KeyType::MlKem768X25519,KeyType::X25519,false),
            (KeyType::X25519,KeyType::MlKem768X25519,false),
            (KeyType::MlKem1024X448,KeyType::X448,true),(KeyType::X448,KeyType::MlKem1024X448,true)] {
            let now = Timestamp::now().as_secs();
            let created = Timestamp::from_secs(now-60);
            let mut builder = SecretKeyParamsBuilder::default();
            builder.version(KeyVersion::V6).key_type(KeyType::Ed25519).created_at(created)
                .can_sign(true).can_certify(true).primary_user_id("Mixed encryption algorithms".to_owned())
                .subkey(SubkeyParamsBuilder::default().version(KeyVersion::V6).key_type(retired).created_at(created)
                    .can_encrypt(EncryptionCaps::All).build()?)
                .subkey(SubkeyParamsBuilder::default().version(KeyVersion::V6).key_type(selected).created_at(created)
                    .can_encrypt(EncryptionCaps::All).build()?);
            let mut key = builder.build()?.generate(OsRng)?;
            let first = &key.secret_subkeys[0];
            let mut config = if revoke { policy_config(&key,SignatureType::SubkeyRevocation,now)? }
                else { first.signatures[0].config().ok_or_else(|| error("missing test binding"))?.clone() };
            if revoke {
                config.hashed_subpackets.push(Subpacket::regular(SubpacketData::RevocationReason(
                    pgp::packet::RevocationCode::KeySuperseded,Default::default()))?);
            } else {
                config.hashed_subpackets.push(Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(1)))?);
            }
            let signature = config.sign_subkey_binding(&key.primary_key,key.primary_key.public_key(),&Password::empty(),first.key.public_key())?;
            if revoke { key.secret_subkeys[0].signatures.push(signature); }
            else { key.secret_subkeys[0].signatures = vec![signature]; }
            let public = key.to_public_key();
            let metadata = key_policy(&public)?;
            let first_id = fingerprint(&key.secret_subkeys[0].key);
            let selected_id = fingerprint(&key.secret_subkeys[1].key);
            let selected_algorithm = key.secret_subkeys[1].key.algorithm();
            let expected = format!("Ed25519 / {} / {}",algorithm(selected_algorithm)?,algorithm(key.secret_subkeys[0].key.algorithm())?);
            assert_eq!(metadata["algorithm"],expected);
            assert_eq!(metadata["recipients"],json!([selected_id]));
            assert_eq!(metadata["decrypt_recipients"],json!([first_id,selected_id]));
            assert_eq!(metadata["signers"][0]["fingerprint"],fingerprint(&key.primary_key));
            let content = b"Selected encryption algorithm must match the displayed algorithm";
            let mut encrypted = Memory::new(content);
            encrypt(&json!({"expected":metadata["fingerprint"],"public":public.to_armored_string(Default::default())?}),encrypted.stream())?;
            let message = Message::from_reader(std::io::Cursor::new(&encrypted.output))?.0;
            if let Message::Encrypted { esk, .. } = &message {
                assert_eq!(esk.len(),1);
                let pgp::composed::Esk::PublicKeyEncryptedSessionKey(packet) = &esk[0] else { bail!("unexpected test recipient"); };
                assert_eq!(packet.algorithm()?,selected_algorithm);
                assert_eq!(packet.fingerprint()?,Some(&key.secret_subkeys[1].key.fingerprint()));
            } else { bail!("expected encrypted test data"); }
            let mut decrypted = message.decrypt(&Password::empty(),&key)?;
            let mut recovered = Vec::new(); decrypted.read_to_end(&mut recovered)?;
            assert_eq!(recovered,content);
        }
        Ok(())
    }
    #[test]
    fn sensitive_json_clears_nested_values_and_unwinds() {
        let mut value = json!({"private":"protected armor","nested":["private material",{"password":"test credential"}],"number":7});
        erase_json(&mut value);
        assert_eq!(value,json!({"private":"","nested":["",{"password":""}],"number":7}));
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _request = SensitiveJson(json!({"private":"discarded on panic"}));
            panic!("test unwind");
        }));
        assert!(result.is_err());
    }
    struct Memory { input: Vec<u8>, position: usize, output: Vec<u8>, stop: Option<usize> }
    impl Memory {
        fn new(input: &[u8]) -> Self { Self { input:input.to_vec(),position:0,output:Vec::new(),stop:None } }
        fn stream(&mut self) -> Stream { Stream { context:self as *mut Self as usize,read:Some(read),write:Some(write) } }
    }
    unsafe extern "C" fn read(context: *mut c_void, data: *mut u8, length: usize, received: *mut usize) -> bool {
        let memory = &mut *context.cast::<Memory>();
        if memory.stop.is_some_and(|limit| memory.position >= limit) { return false; }
        let size = length.min(memory.input.len()-memory.position).min(65536);
        ptr::copy_nonoverlapping(memory.input.as_ptr().add(memory.position),data,size);
        memory.position += size; *received = size; true
    }
    unsafe extern "C" fn write(context: *mut c_void, data: *const u8, length: usize) -> bool {
        (&mut *context.cast::<Memory>()).output.extend_from_slice(slice::from_raw_parts(data,length)); true
    }
    fn fixture(name: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../third_party/openpgp/vendor/pgp-0.21.0/tests/pqc").join(name)).unwrap()
    }
    fn policy_config(key: &SignedSecretKey, kind: SignatureType, created: u32) -> Result<pgp::packet::SignatureConfig> {
        let mut config = pgp::packet::SignatureConfig::v6(OsRng,kind,key.primary_key.algorithm(),HashAlgorithm::Sha3_512)?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.primary_key.fingerprint()))?,
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(created)))?,
        ];
        Ok(config)
    }
    fn policy_key(name: &str, created: u32) -> Result<SignedSecretKey> {
        let timestamp = Timestamp::from_secs(created);
        let sub = SubkeyParamsBuilder::default().version(KeyVersion::V6).key_type(KeyType::MlKem1024X448)
            .created_at(timestamp).can_encrypt(EncryptionCaps::All).build()?;
        let mut key = SecretKeyParamsBuilder::default().version(KeyVersion::V6).key_type(KeyType::MlDsa87Ed448)
            .created_at(timestamp).can_sign(true).can_certify(true).primary_user_id(name.to_owned())
            .subkey(sub).build()?.generate(OsRng)?;
        let set_time = |config: &mut pgp::packet::SignatureConfig| -> Result<()> {
            config.hashed_subpackets.retain(|packet| !matches!(packet.data,SubpacketData::SignatureCreationTime(_)));
            config.hashed_subpackets.push(Subpacket::regular(SubpacketData::SignatureCreationTime(timestamp))?);
            Ok(())
        };
        for signature in &mut key.details.direct_signatures {
            let mut config = signature.config().ok_or_else(|| error("missing test configuration"))?.clone();
            set_time(&mut config)?;
            *signature = config.sign_key(&key.primary_key,&Password::empty(),key.primary_key.public_key())?;
        }
        for user in &mut key.details.users {
            for signature in &mut user.signatures {
                let mut config = signature.config().ok_or_else(|| error("missing test configuration"))?.clone();
                set_time(&mut config)?;
                *signature = config.sign_certification(&key.primary_key,key.primary_key.public_key(),&Password::empty(),pgp::types::Tag::UserId,&user.id)?;
            }
        }
        for sub in &mut key.secret_subkeys {
            for signature in &mut sub.signatures {
                let mut config = signature.config().ok_or_else(|| error("missing test configuration"))?.clone();
                set_time(&mut config)?;
                *signature = config.sign_subkey_binding(&key.primary_key,key.primary_key.public_key(),&Password::empty(),sub.key.public_key())?;
            }
        }
        Ok(key)
    }
    #[test]
    fn encryption_compression_shrinks_and_decrypts() -> Result<()> {
        let key = policy_key("Compression",Timestamp::now().as_secs()-1)?;
        let public = key.to_public_key().to_armored_string(Default::default())?;
        let fingerprint = key_policy(&key.to_public_key())?["fingerprint"].clone();
        let armored = key.to_armored_string(Default::default())?;
        let content = b"Nito compression ".repeat(4096);
        let mut sizes = Vec::new();
        for level in [json!(0),json!(9)] {
            let mut encrypted = Memory::new(&content);
            encrypt(&json!({"expected":fingerprint,"public":public,"compression":level}),encrypted.stream())?;
            sizes.push(encrypted.output.len());
            let mut decrypted = Memory::new(&encrypted.output);
            decrypt(&json!({"expected":fingerprint}),&armored,&Password::empty(),decrypted.stream())?;
            assert_eq!(decrypted.output,content);
        }
        assert!(sizes[0] > content.len() && sizes[1] < content.len()/10);
        for level in [json!(10),json!(-1),json!("9")] {
            let mut refused = Memory::new(&content);
            assert!(encrypt(&json!({"expected":fingerprint,"public":public,"compression":level}),refused.stream()).is_err());
        }
        Ok(())
    }
    #[test]
    fn user_id_metadata_preserves_utf8() -> Result<()> {
        let now = Timestamp::now().as_secs();
        for name in ["Johan", "Jöhn 王", "Johan \"quoted\" \\ backslash", "User ID: b\"literal\""] {
            let key = policy_key(name,now-1)?;
            let public = key.to_public_key();
            assert_eq!(key_policy(&public)?["user"],name);
            let armored = public.to_armored_string(Default::default())?;
            let imported = describe(&parse(&armored)?,&mut Zeroizing::new(Vec::new()))?;
            assert_eq!(imported["user"],name);
            assert_eq!(imported["public"],armored);
        }
        for name in ["Johan\nInjected", "Johan\0Hidden", "Johan\tHidden", "   "] {
            assert!(key_policy(&policy_key(name,now-1)?.to_public_key()).is_err());
        }
        let mut key = policy_key("Valid identity",now-1)?;
        let header = pgp::packet::PacketHeader::from_parts(pgp::types::PacketHeaderVersion::New,
            pgp::types::Tag::UserId,pgp::types::PacketLength::Fixed(1))?;
        key.details.users[0].id = pgp::packet::UserId::try_from_reader(header,&[0xff][..])?;
        key.details.users[0].signatures = vec![policy_config(&key,SignatureType::CertPositive,now-1)?
            .sign_certification(&key.primary_key,key.primary_key.public_key(),&Password::empty(),
                pgp::types::Tag::UserId,&key.details.users[0].id)?];
        key.to_public_key().verify_bindings()?;
        assert!(key_policy(&key.to_public_key()).is_err());
        Ok(())
    }
    #[test]
    fn automatic_verification_ignores_later_unrelated_key() -> Result<()> {
        let now = Timestamp::now().as_secs();
        let signer = policy_key("Original signer",now-20)?;
        let unrelated = policy_key("Later unrelated key",now-1)?;
        let data = b"Historical signature selection";
        let signature = DetachedSignature::new(policy_config(&signer,SignatureType::Binary,now-10)?
            .sign(&signer.primary_key,&Password::empty(),&data[..])?).to_armored_string(Default::default())?;
        let signer_public = signer.to_public_key().to_armored_string(Default::default())?;
        let unrelated_public = unrelated.to_public_key().to_armored_string(Default::default())?;
        let request = json!({"signature":signature,"keys":[unrelated_public,signer_public]});
        assert_eq!(verify(&request,Memory::new(data).stream())?["primary"],fingerprint(&signer.primary_key));
        let wrong = json!({"signature":signature,"keys":[unrelated_public]});
        assert!(verify(&wrong,Memory::new(data).stream()).is_err());
        Ok(())
    }
    #[test]
    fn revoked_and_expired_identities_preserve_decryption() -> Result<()> {
        let now = Timestamp::now().as_secs();
        let created = now-20;
        let mut key = policy_key("Retired identity",created)?;
        let original = key.to_public_key();
        let id = fingerprint(&key.primary_key);
        let content = b"Existing encrypted document";
        let original_armored = original.to_armored_string(Default::default())?;
        let request = json!({"expected":id,"public":original_armored});
        let mut encrypted = Memory::new(content);
        encrypt(&request,encrypted.stream())?;
        let old_signature = DetachedSignature::new(policy_config(&key,SignatureType::Binary,created+5)?
            .sign(&key.primary_key,&Password::empty(),&content[..])?).to_armored_string(Default::default())?;
        let mut config = policy_config(&key,SignatureType::CertRevocation,created+10)?;
        config.hashed_subpackets.push(Subpacket::regular(SubpacketData::RevocationReason(pgp::packet::RevocationCode::CertUserIdInvalid,Default::default()))?);
        let revocation = config.sign_certification(&key.primary_key,key.primary_key.public_key(),&Password::empty(),pgp::types::Tag::UserId,&key.details.users[0].id)?;
        key.details.users[0].signatures.push(revocation.clone());
        let revoked = key.to_public_key();
        let metadata = key_policy(&revoked)?;
        assert_eq!(metadata["valid"],false); assert_eq!(metadata["user"],id);
        assert!(metadata["signers"].as_array().unwrap().is_empty());
        assert!(metadata["recipients"].as_array().unwrap().is_empty());
        assert_eq!(metadata["decrypt_recipients"].as_array().unwrap().len(),1);
        let revoked_armored = revoked.to_armored_string(Default::default())?;
        assert!(parse(&revoked_armored).is_ok());
        assert_eq!(verify(&json!({"signature":old_signature,"keys":[revoked_armored]}),Memory::new(content).stream())?["primary"],id);
        let new_signature = DetachedSignature::new(policy_config(&key,SignatureType::Binary,created+15)?
            .sign(&key.primary_key,&Password::empty(),&content[..])?).to_armored_string(Default::default())?;
        assert!(verify(&json!({"signature":new_signature,"keys":[revoked_armored]}),Memory::new(content).stream()).is_err());
        assert!(encrypt(&json!({"expected":id,"public":revoked_armored}),Memory::new(content).stream()).is_err());
        let mut only_revocation = revoked.clone();
        only_revocation.details.users[0].signatures = vec![revocation];
        assert_eq!(key_policy(&only_revocation)?["valid"],false);
        assert_eq!(key_policy(&only_revocation)?["user"],id);
        let mut expired = original.clone();
        let mut config = policy_config(&key,SignatureType::CertPositive,created)?;
        config.hashed_subpackets.push(Subpacket::regular(SubpacketData::SignatureExpirationTime(Duration::from_secs(10)))?);
        expired.details.users[0].signatures = vec![config.sign_certification(&key.primary_key,key.primary_key.public_key(),&Password::empty(),pgp::types::Tag::UserId,&expired.details.users[0].id)?];
        assert_eq!(key_policy(&expired)?["valid"],false);
        assert_eq!(key_policy(&expired)?["user"],id);
        assert_eq!(key_policy_at(&expired,created+5)?["valid"],true);
        let mut key_expired = original;
        let mut config = key_expired.details.direct_signatures[0].config().ok_or_else(|| error("missing test configuration"))?.clone();
        config.hashed_subpackets.retain(|packet| !matches!(packet.data,SubpacketData::SignatureCreationTime(_)));
        config.hashed_subpackets.push(Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(created+10)))?);
        config.hashed_subpackets.push(Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(5)))?);
        key_expired.details.direct_signatures.push(config.sign_key(&key.primary_key,&Password::empty(),key.primary_key.public_key())?);
        assert_eq!(key_policy(&key_expired)?["valid"],false);
        assert_eq!(key_policy_at(&key_expired,created+4)?["valid"],true);
        let password = Password::from("Protected regression key password");
        key.primary_key.set_password_with_s2k(&password,protection())?;
        for sub in &mut key.secret_subkeys { sub.key.set_password_with_s2k(&password,protection())?; }
        for public in [revoked,expired,key_expired] {
            let mut protected_key = key.clone(); protected_key.details = public.details;
            let private = private_armor(&protected_key)?;
            let private = std::str::from_utf8(&private)?;
            let request = json!({"expected":id});
            let mut decrypted = Memory::new(&encrypted.output);
            decrypt(&request,private,&password,decrypted.stream())?;
            assert_eq!(decrypted.output,content);
            assert!(sign(&json!({"expected":id,"signer":id}),private,&password,Memory::new(content).stream()).is_err());
        }
        Ok(())
    }
    #[test]
    fn rfc9980_vectors() -> Result<()> {
        for (family, expected, recipient) in [("mldsa-87","0D7A8BE1410CD68EED4845AB487B4B4CFAECD8EBAD1A1166A84230499200EE20",Alg::MlKem1024X448),
            ("mldsa-65","A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F",Alg::MlKem768X25519),
            ("slhdsa-256s","72FFF84863AEBA67F0D1D7691173247DD427533B9D7EE76011C6F77F2CE9FA7A",Alg::MlKem1024X448)] {
            let key = fixture(&format!("v6-{family}-sample-pk.asc"));
            let public = public(&key)?;
            assert_eq!(fingerprint(&public),expected);
            assert_eq!(public.public_subkeys[0].key.algorithm(),recipient);
            let sig = fixture(&format!("v6-{family}-sample-signature.asc"));
            let diagnostic = DetachedSignature::from_reader_single(sig.as_bytes())?.0;
            diagnostic.signature.verify(&public.primary_key,&b"Testing\n"[..])?;
            assert!(diagnostic.signature.verify(&public.primary_key,&b"tampered\n"[..]).is_err());
            assert_eq!(diagnostic.signature.typ(),Some(SignatureType::Text));
            let request = json!({"signature":sig,"keys":[key]});
            assert!(verify(&request,Memory::new(b"Testing\n").stream()).is_err());
            let parsed = parse(&fixture(&format!("v6-{family}-sample-sk.asc")))?;
            assert_eq!(describe(&parsed,&mut Zeroizing::new(Vec::new()))?["protected"],false);
        }
        for family in ["mldsa-87","mldsa-65"] {
            let (key,_) = SignedSecretKey::from_reader_single(fixture(&format!("v6-{family}-sample-sk.asc")).as_bytes())?;
            let encrypted = fixture(&format!("v6-{family}-sample-message.asc"));
            let mut message = Message::from_reader(std::io::Cursor::new(encrypted.as_bytes()))?.0.decrypt(&Password::empty(),&key)?;
            let mut data = Vec::new(); message.read_to_end(&mut data)?;
            assert_eq!(data,b"Testing\n");
        }
        Ok(())
    }
    #[test]
    fn hybrid_roundtrip_and_failures() -> Result<()> {
        let password = b"Strong test password for OpenPGP";
        let user = "Jöhn 王 \"quoted\" \\ User ID: b\"literal\"";
        let mut private = Zeroizing::new(Vec::new());
        let key = create(&json!({"user":user,"expires":u64::from(Timestamp::now().as_secs())+86400}),&Password::from(&password[..]),&mut private)?;
        let private = std::str::from_utf8(&private)?;
        assert_eq!(key["user"],user);
        assert_eq!(describe(&parse(key["public"].as_str().unwrap())?,&mut Zeroizing::new(Vec::new()))?["user"],user);
        assert_eq!(describe(&parse(private)?,&mut Zeroizing::new(Vec::new()))?["user"],user);
        let primary = key["fingerprint"].as_str().unwrap();
        assert_eq!(primary.len(),64); assert_eq!(key["signers"].as_array().unwrap().len(),1);
        assert_eq!(key["recipients"].as_array().unwrap().len(),1);
        assert_eq!(key["algorithm"],"ML-DSA-87+Ed448 / ML-KEM-1024+X448");
        let secret_key = secret(private)?;
        assert!(supported_protection(secret_key.primary_key.secret_params()) && secret_key.primary_key.secret_params().is_encrypted());
        assert!(secret_key.secret_subkeys.iter().all(|s| supported_protection(s.key.secret_params()) && s.key.secret_params().is_encrypted()));
        let mut bad_public = secret_key.to_public_key();
        bad_public.public_subkeys[0].signatures.clear();
        assert!(key_policy(&bad_public).is_err());
        let mut partial = secret_key.to_public_key(); partial.public_subkeys.clear();
        let merged = merge(&json!({"public":partial.to_armored_string(Default::default())?,"incoming":key["public"]}))?;
        assert_eq!(merged["public"],key["public"]);
        let reversed = merge(&json!({"public":key["public"],"incoming":partial.to_armored_string(Default::default())?}))?;
        assert_eq!(reversed["public"],key["public"]);
        let data: Vec<u8> = (0..3*1024*1024).map(|n| (n%251) as u8).collect();
        for signer in key["signers"].as_array().unwrap() {
            let request = json!({"expected":primary,"signer":signer["fingerprint"]});
            let signature = sign(&request,private,&Password::from(&password[..]),Memory::new(&data).stream())?;
            let verify_request = json!({"signature":signature["signature"],"keys":[key["public"]]});
            assert_eq!(verify(&verify_request,Memory::new(&data).stream())?["fingerprint"],signer["fingerprint"]);
            assert!(verify(&verify_request,Memory::new(b"changed").stream()).is_err());
            assert!(sign(&request,private,&Password::from("wrong"),Memory::new(&data).stream()).is_err());
            let mut stopped = Memory::new(&data); stopped.stop = Some(65536);
            assert!(sign(&request,private,&Password::from(&password[..]),stopped.stream()).is_err());
        }
        let request = json!({"expected":primary,"public":key["public"]});
        let mut encrypted = Memory::new(&data); encrypt(&request,encrypted.stream())?;
        let mut decrypted = Memory::new(&encrypted.output); decrypt(&request,private,&Password::from(&password[..]),decrypted.stream())?;
        assert_eq!(decrypted.output,data);
        assert!(decrypt(&request,private,&Password::from("wrong"),Memory::new(&encrypted.output).stream()).is_err());
        for index in [encrypted.output.len()-1,encrypted.output.len()-20,encrypted.output.len()/2] {
            let mut changed = encrypted.output.clone(); changed[index] ^= 1;
            assert!(decrypt(&request,private,&Password::from(&password[..]),Memory::new(&changed).stream()).is_err());
        }
        let mut trailing = encrypted.output.clone(); trailing.extend_from_slice(b"garbage");
        assert!(decrypt(&request,private,&Password::from(&password[..]),Memory::new(&trailing).stream()).is_err());
        assert!(decrypt(&request,private,&Password::from(&password[..]),Memory::new(&encrypted.output[..encrypted.output.len()-1]).stream()).is_err());
        let mut stopped = Memory::new(&data); stopped.stop = Some(65536);
        assert!(encrypt(&request,stopped.stream()).is_err());
        let mut invalid = request.clone(); invalid["expected"] = json!("0".repeat(64));
        assert!(encrypt(&invalid,Memory::new(&data).stream()).is_err());
        assert!(parse(&(key["public"].as_str().unwrap().to_owned()+key["public"].as_str().unwrap())).is_err());
        Ok(())
    }
}
