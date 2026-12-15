//! Sealed datagrams between a client and its rendezvous server, one message per datagram and no
//! handshake to lose or reorder.
//!
//! A client with no session sends a hello: an HPKE (RFC 9180) base-mode single shot to the server's
//! X25519 key, which is its signing key converted (a joint use IACR ePrint 2021/509 analyses), so a
//! client that trusts the server key trusts this one. A hello says nothing of who sent it, and is
//! padded past the welcome that answers it: a hello is free to forge or replay from another's
//! address, so no answer to one is larger (RFC 9000 §8.1). The server answers with a welcome sealed
//! under a key exported from that HPKE context and a fresh nonce, the way Oblivious HTTP answers a
//! request (RFC 9458 §4.4), and the welcome hands the client a session key. The welcome also
//! carries a fresh server ephemeral whose DH with the hello's is mixed into its key, Noise NK's
//! `← e, ee`, so a server key taken later opens no recorded welcome, nor the session after it. The
//! server derives the session key from a process secret and the key id, the way PSP derives receive
//! keys from the SPI, so it stores no key per client. That secret lasts as long as the process, so
//! one who reads the server's memory opens every session since it started. Every later datagram in
//! either direction is data: the key id, a packet number and an AEAD under the session key's subkey
//! for that direction. A sender never repeats a packet number under a key (RFC 8439 §4), and a
//! receiver checks it against a window of the latest 1024 (RFC 4303 §3.4.3, kept as the bit ring of
//! RFC 6479).
//!
//! Data to the server may carry a proof: a signature, by the device key the server keeps on record
//! for the ID, of a value only the two ends of this session can compute (RFC 9266's tls-exporter).
//! That is how the server tells the device from anyone else sending under its ID. Data to the
//! client says whether the server holds the proof, and the client sends it until then. The identity
//! goes after the key exchange and under its keys, as in SIGMA-I and TLS 1.3's CertificateVerify
//! (RFC 8446 §4.4.3), so a recorded hello names no device to a server key taken later either.
//!
//! A server past its hello budget answers a hello with a cookie instead, a MAC of the client's
//! address, and takes that hello again with the cookie attached, which proves the address can
//! receive: WireGuard's cookie reply under load, QUIC's Retry (RFC 9000 §8.1.2). A flood from
//! forged addresses then cannot keep a client from its welcome, nor make it give up on sealing.
//!
//! Every datagram starts with `MAGIC`, whose zero byte is a protobuf field number no message
//! can have, so a build without this module fails to parse one and drops it: the first-byte split
//! RFC 9443 makes between QUIC, DTLS and STUN on one port.

use sodiumoxide::{
    crypto::{
        aead::chacha20poly1305_ietf as aead, auth::hmacsha256, generichash,
        scalarmult::curve25519 as x25519, sign,
    },
    randombytes::randombytes_into,
};
use std::{
    convert::TryFrom,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub const MAGIC: [u8; 3] = [0x00, b'R', b'Z'];
/// A capability level, not a format id: a sender never uses a higher one than its peer has
/// shown, and a receiver drops any version it does not know.
pub const VERSION: u8 = 1;
/// Server capability: every UDP push to this client is sealed, so a plaintext one is forged.
pub const CAP_PUSHES_SEALED: u8 = 1;

const KIND_HELLO: u8 = 1;
const KIND_WELCOME: u8 = 2;
const KIND_TO_SERVER: u8 = 3;
const KIND_TO_CLIENT: u8 = 4;
const KIND_COOKIE: u8 = 5;
const KIND_HELLO_COOKIE: u8 = 6;

// How data to the server says who sent it. A later version may add kinds, a post-quantum
// signature among them; this one drops data with a kind it does not know.
const AUTH_NONE: u8 = 0;
const AUTH_DEVICE: u8 = 1;
// What data to the client says of the session's proof. Only WANTED and HELD change what a client
// believes, so a push says neither and a later version may add values.
const PROOF_UNSAID: u8 = 0;
const PROOF_WANTED: u8 = 1;
const PROOF_HELD: u8 = 2;

const HDR: usize = 5;
const ENC: usize = 32;
const ID: usize = 8;
const PN: usize = 8;
const KEY: usize = 32;
const NONCE: usize = 32;
const SIG: usize = 64;
const COOKIE: usize = 16;
/// The part of a hello's `enc` a cookie reply echoes, so only one who saw the hello can forge it.
const ECHO: usize = 16;
/// The server keeps a cookie secret for two minutes and the one before it (WireGuard's).
const COOKIE_LIFE: Duration = Duration::from_secs(120);
/// The length of a hello's payload, ahead of it and its padding.
const LEN: usize = 2;
/// The shortest hello: the welcome to one with no payload, and room for a reply in it.
const MIN_HELLO: usize = HDR + ID + NONCE + ENC + 1 + KEY + aead::TAGBYTES + 32;

const KEM_SUITE: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
const HELLO_INFO: &[u8] = b"rustdesk udp seal\x00";
const WELCOME_EXPORT: &[u8] = b"rustdesk udp seal welcome";
const DEVICE_LABEL: &[u8] = b"rustdesk udp seal device";
const SESSION_LABEL: &[u8] = b"rustdesk udp seal session";
const BINDING_LABEL: &[u8] = b"rustdesk udp seal binding";
const DIRECTION_LABEL: &[u8] = b"rustdesk udp seal direction";

/// Whether a datagram is one of ours. One that is but does not open is dropped, never read as
/// plaintext.
pub fn is_sealed(datagram: &[u8]) -> bool {
    datagram.starts_with(&MAGIC)
}

/// Whether a datagram is a hello, the one kind that costs the server an X25519.
pub fn is_hello(datagram: &[u8]) -> bool {
    hello_body(datagram).is_some_and(|body| body.len() >= MIN_HELLO - HDR)
}

/// Whether a datagram is a server's cookie reply.
pub fn is_cookie(datagram: &[u8]) -> bool {
    kind(datagram) == Some(KIND_COOKIE) && datagram.len() == HDR + ECHO + COOKIE
}

/// A hello's `enc` and ciphertext, after the cookie if it carries one.
fn hello_body(datagram: &[u8]) -> Option<&[u8]> {
    match kind(datagram)? {
        KIND_HELLO => datagram.get(HDR..),
        KIND_HELLO_COOKIE => datagram.get(HDR + COOKIE..),
        _ => None,
    }
}

/// The cookie a hello carries, for the server to check against the address it came from.
pub fn hello_cookie(datagram: &[u8]) -> Option<[u8; COOKIE]> {
    if kind(datagram)? != KIND_HELLO_COOKIE {
        return None;
    }
    array(datagram.get(HDR..HDR + COOKIE)?)
}

/// The server's answer to a hello past its budget: shorter than any hello, so it amplifies
/// nothing.
pub fn cookie_reply(hello: &[u8], cookie: [u8; COOKIE]) -> Option<Vec<u8>> {
    if !is_hello(hello) {
        return None;
    }
    let echo = hello_body(hello)?.get(..ECHO)?;
    Some([&header(KIND_COOKIE)[..], echo, &cookie].concat())
}

fn with_cookie(cookie: &[u8; COOKIE], body: &[u8]) -> Vec<u8> {
    [&header(KIND_HELLO_COOKIE)[..], cookie, body].concat()
}

fn kind(datagram: &[u8]) -> Option<u8> {
    if datagram.len() < HDR || datagram[..3] != MAGIC || datagram[3] != VERSION {
        return None;
    }
    match datagram[4] {
        k @ KIND_HELLO..=KIND_HELLO_COOKIE => Some(k),
        _ => None,
    }
}

fn header(kind: u8) -> [u8; HDR] {
    [MAGIC[0], MAGIC[1], MAGIC[2], VERSION, kind]
}

fn array<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != N {
        return None;
    }
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    Some(a)
}

fn key_id_of(datagram: &[u8]) -> Option<u64> {
    array(datagram.get(HDR..HDR + ID)?).map(u64::from_be_bytes)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = hmacsha256::State::init(key);
    for part in parts {
        state.update(part);
    }
    state.finalize().0
}

fn labeled_extract(salt: &[u8], suite: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac(salt, &[b"HPKE-v1", suite, label, ikm])
}

// One HKDF-Expand block: nothing here asks for more than a SHA-256 output. The caller cuts the
// block to `len`, which only goes into the info as RFC 9180 says.
fn labeled_expand(prk: &[u8; 32], suite: &[u8], label: &[u8], info: &[u8], len: u16) -> [u8; 32] {
    hmac(
        prk,
        &[&len.to_be_bytes(), b"HPKE-v1", suite, label, info, &[1]],
    )
}

/// Keyed BLAKE2b (RFC 7693) as the PRF the session and direction keys come from.
fn blake(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 32]> {
    let mut state = generichash::State::new(Some(32), Some(key)).ok()?;
    for part in parts {
        state.update(part).ok()?;
    }
    array(state.finalize().ok()?.as_ref())
}

fn seal_aead(key: &[u8; 32], nonce: [u8; 12], ad: &[u8], plain: &[u8]) -> Vec<u8> {
    aead::seal(plain, Some(ad), &aead::Nonce(nonce), &aead::Key(*key))
}

fn open_aead(key: &[u8; 32], nonce: [u8; 12], ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    aead::open(sealed, Some(ad), &aead::Nonce(nonce), &aead::Key(*key)).ok()
}

fn dh(sk: &[u8; 32], pk: &[u8; 32]) -> Option<[u8; 32]> {
    // Fails on the all-zero output, the check RFC 9180 requires of X25519.
    x25519::scalarmult(&x25519::Scalar(*sk), &x25519::GroupElement(*pk))
        .ok()
        .map(|g| g.0)
}

/// An HPKE context after the key schedule, single shot: sequence number 0 only.
struct Hpke {
    key: [u8; 32],
    nonce: [u8; 12],
    exporter: [u8; 32],
}

impl Hpke {
    fn new(dh: &[u8; 32], enc: &[u8; 32], pk_r: &[u8; 32], info: &[u8]) -> Self {
        let eae_prk = labeled_extract(&[], KEM_SUITE, b"eae_prk", dh);
        let shared = labeled_expand(
            &eae_prk,
            KEM_SUITE,
            b"shared_secret",
            &[&enc[..], pk_r].concat(),
            32,
        );
        Self::schedule(&shared, info)
    }

    fn schedule(shared: &[u8; 32], info: &[u8]) -> Self {
        let mut context = [0u8; 65];
        context[1..33].copy_from_slice(&labeled_extract(&[], HPKE_SUITE, b"psk_id_hash", &[]));
        context[33..].copy_from_slice(&labeled_extract(&[], HPKE_SUITE, b"info_hash", info));
        let secret = labeled_extract(shared, HPKE_SUITE, b"secret", &[]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(
            &labeled_expand(&secret, HPKE_SUITE, b"base_nonce", &context, 12)[..12],
        );
        Self {
            key: labeled_expand(&secret, HPKE_SUITE, b"key", &context, 32),
            nonce,
            exporter: labeled_expand(&secret, HPKE_SUITE, b"exp", &context, 32),
        }
    }

    fn export(&self, context: &[u8]) -> [u8; 32] {
        labeled_expand(&self.exporter, HPKE_SUITE, b"sec", context, 32)
    }
}

fn hello_info() -> Vec<u8> {
    [HELLO_INFO, &header(KIND_HELLO)].concat()
}

// RFC 9266's tls-exporter: a value only the two ends of this session can compute, so a proof made
// for one session proves nothing in another.
fn proof_message(server: &[u8; 32], key_id: u64, session: &[u8; 32]) -> Option<Vec<u8>> {
    let binding = blake(session, &[BINDING_LABEL])?;
    Some([DEVICE_LABEL, server, &key_id.to_be_bytes(), &binding].concat())
}

// RFC 9458 4.4: the response key comes from the request's exported secret, its `enc` and a
// response nonce. The nonce is random per welcome rather than the key id, which a restart
// hands out again: two welcomes for one replayed hello must not share a keystream.
fn welcome_keys(secret: &[u8; 32], enc: &[u8; 32], nonce: &[u8]) -> ([u8; 32], [u8; 12]) {
    let prk = hmac(&[&enc[..], nonce].concat(), &[secret]);
    let mut aead_nonce = [0u8; 12];
    aead_nonce.copy_from_slice(&hmac(&prk, &[b"nonce", &[1]])[..12]);
    (hmac(&prk, &[b"key", &[1]]), aead_nonce)
}

// Noise's MixKey, an HKDF-Extract salted with the secret so far, folds in the DH of the two
// ephemerals.
fn mix(secret: &[u8; 32], dh: &[u8; 32]) -> [u8; 32] {
    hmac(secret, &[dh])
}

fn session_key(master: &[u8; 32], key_id: u64) -> Option<[u8; 32]> {
    blake(master, &[SESSION_LABEL, &key_id.to_be_bytes()])
}

fn pn_nonce(pn: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&pn.to_be_bytes());
    nonce
}

fn seal_data(
    session: &[u8; 32],
    kind: u8,
    key_id: u64,
    pn: u64,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let key = blake(session, &[DIRECTION_LABEL, &[kind]])?;
    let mut out = header(kind).to_vec();
    out.extend_from_slice(&key_id.to_be_bytes());
    out.extend_from_slice(&pn.to_be_bytes());
    let sealed = seal_aead(&key, pn_nonce(pn), &out, payload);
    out.extend_from_slice(&sealed);
    Some(out)
}

fn open_data(session: &[u8; 32], kind: u8, datagram: &[u8]) -> Option<(u64, Vec<u8>)> {
    let ad = datagram.get(..HDR + ID + PN)?;
    let pn = u64::from_be_bytes(array(&ad[HDR + ID..])?);
    let key = blake(session, &[DIRECTION_LABEL, &[kind]])?;
    open_aead(&key, pn_nonce(pn), ad, &datagram[HDR + ID + PN..]).map(|payload| (pn, payload))
}

/// The packet numbers a receiver has accepted under one key: the highest and those below it that
/// fit `WORDS` of 64, one bit each in a ring indexed by the number. 1024 numbers unless said.
#[derive(Clone, Copy, Debug)]
pub struct ReplayWindow<const WORDS: usize = 16> {
    top: u64,
    bits: [u64; WORDS],
}

impl<const WORDS: usize> Default for ReplayWindow<WORDS> {
    fn default() -> Self {
        Self {
            top: 0,
            bits: [0; WORDS],
        }
    }
}

impl<const WORDS: usize> ReplayWindow<WORDS> {
    const WINDOW: u64 = WORDS as u64 * 64;

    /// Whether `pn` is new, recording it if so.
    pub fn accept(&mut self, pn: u64) -> bool {
        let n = match pn.checked_add(1) {
            Some(n) => n,
            None => return false,
        };
        if n > self.top {
            if n - self.top >= Self::WINDOW {
                self.bits = [0; WORDS];
            } else {
                for m in self.top + 1..n {
                    self.set(m, false);
                }
            }
            self.top = n;
        } else if self.top - n >= Self::WINDOW || self.get(n) {
            return false;
        }
        self.set(n, true);
        true
    }

    fn get(&self, n: u64) -> bool {
        self.bits[(n % Self::WINDOW / 64) as usize] >> (n % 64) & 1 == 1
    }

    fn set(&mut self, n: u64, seen: bool) {
        let word = &mut self.bits[(n % Self::WINDOW / 64) as usize];
        if seen {
            *word |= 1 << (n % 64);
        } else {
            *word &= !(1 << (n % 64));
        }
    }
}

#[derive(Debug)]
struct Proof {
    sig: [u8; SIG],
    message: Vec<u8>,
}

/// What the server opened.
#[derive(Debug)]
pub struct Opened {
    pub key_id: u64,
    /// `None` for a hello, which carries no packet number.
    pub pn: Option<u64>,
    pub payload: Vec<u8>,
    proof: Option<Proof>,
}

impl Opened {
    /// Whether checking `proven_by` costs an Ed25519 verification.
    pub fn carries_proof(&self) -> bool {
        self.proof.is_some()
    }

    /// Whether `device`, the key on record for the ID this registers, proved this session.
    pub fn proven_by(&self, device: &[u8]) -> bool {
        let Some(proof) = self.proof.as_ref() else {
            return false;
        };
        let (Some(device), Ok(sig)) = (
            sign::PublicKey::from_slice(device),
            sign::Signature::from_bytes(&proof.sig),
        ) else {
            return false;
        };
        sign::verify_detached(&sig, &proof.message, &device)
    }
}

struct WelcomeSecret {
    secret: [u8; 32],
    enc: [u8; 32],
    /// The hello's length, which the welcome never exceeds.
    hello: usize,
}

/// How the server seals what it sends back: the welcome for the hello it answers, data after.
pub struct Reply {
    key_id: u64,
    welcome: Option<WelcomeSecret>,
    proven: Option<bool>,
}

impl Reply {
    /// For a push to a client whose session has `key_id`.
    pub fn push(key_id: u64) -> Self {
        Self {
            key_id,
            welcome: None,
            proven: None,
        }
    }

    /// Whether the device has proven this session: the client stops sending its proof once it
    /// has, which saves a signature in every registration.
    pub fn set_proven(&mut self, proven: bool) {
        self.proven = Some(proven);
    }
}

pub struct ServerKey {
    sk: [u8; 32],
    pk: [u8; 32],
    master: [u8; 32],
}

impl ServerKey {
    /// `master` derives every session key: random per process, so a restart retires them all.
    pub fn new(sign_sk: &sign::SecretKey, master: [u8; 32]) -> Option<Self> {
        let sign_pk = sign::PublicKey::from_slice(&sign_sk.0[32..])?;
        Some(Self {
            sk: sign::ed25519::to_curve25519_sk(sign_sk).ok()?.0,
            pk: sign::ed25519::to_curve25519_pk(&sign_pk).ok()?.0,
            master,
        })
    }

    /// Opens a hello or a data datagram. `new_key_id` is called once per hello that opens and
    /// must never repeat a value for the same `master`.
    pub fn open(
        &self,
        datagram: &[u8],
        new_key_id: impl FnOnce() -> u64,
    ) -> Option<(Opened, Reply)> {
        match kind(datagram)? {
            KIND_HELLO | KIND_HELLO_COOKIE if is_hello(datagram) => {
                let body = hello_body(datagram)?;
                let enc = array(&body[..ENC])?;
                let hpke = Hpke::new(&dh(&self.sk, &enc)?, &enc, &self.pk, &hello_info());
                let plain = open_aead(&hpke.key, hpke.nonce, &[], &body[ENC..])?;
                let len = u16::from_be_bytes(array(plain.get(..LEN)?)?) as usize;
                let payload = plain.get(LEN..LEN + len)?.to_vec();
                let key_id = new_key_id();
                let welcome = WelcomeSecret {
                    secret: hpke.export(WELCOME_EXPORT),
                    enc,
                    hello: datagram.len(),
                };
                Some((
                    Opened {
                        key_id,
                        pn: None,
                        payload,
                        proof: None,
                    },
                    Reply {
                        key_id,
                        welcome: Some(welcome),
                        proven: None,
                    },
                ))
            }
            KIND_TO_SERVER => {
                let key_id = key_id_of(datagram)?;
                let session = session_key(&self.master, key_id)?;
                let (pn, plain) = open_data(&session, KIND_TO_SERVER, datagram)?;
                let (proof, payload) = match plain.split_first()? {
                    (&AUTH_NONE, rest) => (None, rest),
                    (&AUTH_DEVICE, rest) if rest.len() >= SIG => {
                        let proof = Proof {
                            sig: array(&rest[..SIG])?,
                            message: proof_message(&self.pk, key_id, &session)?,
                        };
                        (Some(proof), &rest[SIG..])
                    }
                    _ => return None,
                };
                let opened = Opened {
                    key_id,
                    pn: Some(pn),
                    payload: payload.to_vec(),
                    proof,
                };
                Some((opened, Reply::push(key_id)))
            }
            _ => None,
        }
    }

    /// Seals one datagram to the client: the welcome first if `reply` still holds it. `pn` is
    /// called for data only and must never repeat a value for the same `master`.
    pub fn seal(
        &self,
        reply: &mut Reply,
        caps: u8,
        payload: &[u8],
        pn: impl FnOnce() -> u64,
    ) -> Option<Vec<u8>> {
        let session = session_key(&self.master, reply.key_id)?;
        match reply.welcome.take() {
            Some(welcome) => {
                let mut nonce = [0u8; NONCE];
                randombytes_into(&mut nonce);
                let mut ephemeral = [0u8; 32];
                randombytes_into(&mut ephemeral);
                let secret = mix(&welcome.secret, &dh(&ephemeral, &welcome.enc)?);
                let mut out = header(KIND_WELCOME).to_vec();
                out.extend_from_slice(&reply.key_id.to_be_bytes());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&x25519::scalarmult_base(&x25519::Scalar(ephemeral)).0);
                let (key, aead_nonce) = welcome_keys(&secret, &welcome.enc, &nonce);
                let plain = [&[caps][..], &session, payload].concat();
                let sealed = seal_aead(&key, aead_nonce, &out, &plain);
                out.extend_from_slice(&sealed);
                (out.len() <= welcome.hello).then_some(out)
            }
            None => {
                let proof = match reply.proven {
                    None => PROOF_UNSAID,
                    Some(false) => PROOF_WANTED,
                    Some(true) => PROOF_HELD,
                };
                let plain = [&[proof][..], payload].concat();
                seal_data(&session, KIND_TO_CLIENT, reply.key_id, pn(), &plain)
            }
        }
    }
}

struct Hello {
    /// The ephemeral behind `enc`, kept for the welcome's DH.
    sk: [u8; 32],
    enc: [u8; 32],
    hpke: Hpke,
    /// `enc` and the ciphertext, to send again with a cookie.
    body: Vec<u8>,
    retried: bool,
}

/// A server's cookie for this client's address, not its socket.
#[derive(Clone, Copy)]
struct Cookie {
    bytes: [u8; COOKIE],
    at: Instant,
}

/// A server numbers what it sends every client from one counter, so two datagrams to one client
/// that swap places are apart by all that went to the others between them: 65,536 numbers fit.
const PUSH_WORDS: usize = 1024;

struct Session {
    key_id: u64,
    key: [u8; 32],
    caps: u8,
    /// Shared with the one-shots sealed under this session: one counter per key (RFC 8439 §4).
    next_pn: Arc<AtomicU64>,
    window: Box<ReplayWindow<PUSH_WORDS>>,
    /// The server said it holds the device's proof of this session.
    proven: bool,
}

/// Seals one-off datagrams, from another socket, under a client's session; they carry no proof.
#[derive(Clone)]
pub struct OneShot {
    key_id: u64,
    key: [u8; 32],
    next_pn: Arc<AtomicU64>,
}

impl OneShot {
    pub fn seal(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let pn = self.next_pn.fetch_add(1, Ordering::Relaxed);
        let plain = [&[AUTH_NONE][..], payload].concat();
        seal_data(&self.key, KIND_TO_SERVER, self.key_id, pn, &plain)
    }
}

/// One client socket's side: the hello in flight, then the session it got.
pub struct ClientSeal {
    pk: [u8; 32],
    device: Option<sign::SecretKey>,
    hello: Option<Hello>,
    session: Option<Session>,
    /// The session a welcome replaced, still opened until the new one is: the server pushes
    /// under it until it sees the new one used (key confirmation, as WireGuard's `next_keypair`).
    previous: Option<Session>,
    cookie: Option<Cookie>,
}

impl ClientSeal {
    /// `device` proves this device inside each session, so the server can tell it from others
    /// using its ID.
    pub fn new(server: &sign::PublicKey, device: Option<sign::SecretKey>) -> Option<Self> {
        Some(Self {
            pk: sign::ed25519::to_curve25519_pk(server).ok()?.0,
            device,
            hello: None,
            session: None,
            previous: None,
            cookie: None,
        })
    }

    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    pub fn pushes_sealed(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.caps & CAP_PUSHES_SEALED != 0)
    }

    /// The session, for one-off datagrams from another socket to the same server.
    pub fn one_shot(&self) -> Option<OneShot> {
        self.session.as_ref().map(|s| OneShot {
            key_id: s.key_id,
            key: s.key,
            next_pn: s.next_pn.clone(),
        })
    }

    /// Whether data is proven by the device key whose public half is `pk`.
    pub fn signs_as(&self, pk: &[u8]) -> bool {
        self.device.as_ref().is_some_and(|sk| sk.0[32..] == *pk)
    }

    /// The device key changed: a proof sent after this is signed by `device`. The session stays.
    pub fn set_device(&mut self, device: Option<sign::SecretKey>) {
        self.device = device;
    }

    /// The cookie later hellos carry.
    fn cookie(&self) -> Option<Cookie> {
        self.cookie.filter(|c| c.at.elapsed() < COOKIE_LIFE)
    }

    /// A cookie reply to the latest hello: the hello to send again with it, once per hello. The
    /// cookie is kept for the hellos after it either way.
    pub fn on_cookie(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        if !is_cookie(datagram) {
            return None;
        }
        let hello = self.hello.as_mut()?;
        if hello.enc[..ECHO] != datagram[HDR..HDR + ECHO] {
            return None;
        }
        let bytes = array(&datagram[HDR + ECHO..])?;
        self.cookie = Some(Cookie {
            bytes,
            at: Instant::now(),
        });
        if hello.retried {
            return None;
        }
        hello.retried = true;
        Some(with_cookie(&bytes, &hello.body))
    }

    /// Forgets the session, so the next datagram is a hello.
    pub fn reset(&mut self) {
        self.hello = None;
        self.session = None;
        self.previous = None;
    }

    /// Data under the session, proven by the device key until the server holds the proof, or else
    /// a fresh hello, which replaces any hello still unanswered.
    pub fn seal(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if let Some(s) = self.session.as_ref() {
            let pn = s.next_pn.fetch_add(1, Ordering::Relaxed);
            let mut plain = Vec::with_capacity(1 + SIG + payload.len());
            match self.device.as_ref().filter(|_| !s.proven) {
                Some(device) => {
                    plain.push(AUTH_DEVICE);
                    let message = proof_message(&self.pk, s.key_id, &s.key)?;
                    plain.extend_from_slice(sign::sign_detached(&message, device).as_ref());
                }
                None => plain.push(AUTH_NONE),
            }
            plain.extend_from_slice(payload);
            return seal_data(&s.key, KIND_TO_SERVER, s.key_id, pn, &plain);
        }
        self.hello(payload)
    }

    /// A fresh hello even under a session, which stays in use until the welcome replaces it.
    pub fn hello(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        let mut sk = [0u8; 32];
        randombytes_into(&mut sk);
        let enc = x25519::scalarmult_base(&x25519::Scalar(sk)).0;
        let hpke = Hpke::new(&dh(&sk, &self.pk)?, &enc, &self.pk, &hello_info());
        let len = u16::try_from(payload.len()).ok()?.to_be_bytes();
        let pad = MIN_HELLO.saturating_sub(HDR + ENC + LEN + payload.len() + aead::TAGBYTES);
        let plain = [&len[..], payload, &vec![0; pad]].concat();
        let body = [&enc[..], &seal_aead(&hpke.key, hpke.nonce, &[], &plain)].concat();
        let out = match self.cookie() {
            Some(cookie) => with_cookie(&cookie.bytes, &body),
            None => [&header(KIND_HELLO)[..], &body].concat(),
        };
        self.hello = Some(Hello {
            sk,
            enc,
            hpke,
            body,
            retried: false,
        });
        Some(out)
    }

    /// Opens the welcome to the latest hello, which starts the session, or data under it.
    pub fn open(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        match kind(datagram)? {
            KIND_WELCOME => {
                let hello = self.hello.as_ref()?;
                let ad = datagram.get(..HDR + ID + NONCE + ENC)?;
                let ephemeral = array(&ad[HDR + ID + NONCE..])?;
                let secret = mix(
                    &hello.hpke.export(WELCOME_EXPORT),
                    &dh(&hello.sk, &ephemeral)?,
                );
                let (key, nonce) =
                    welcome_keys(&secret, &hello.enc, &ad[HDR + ID..HDR + ID + NONCE]);
                let plain = open_aead(&key, nonce, ad, &datagram[HDR + ID + NONCE + ENC..])?;
                if plain.len() < 1 + KEY {
                    return None;
                }
                self.previous = self.session.take();
                self.session = Some(Session {
                    key_id: key_id_of(datagram)?,
                    key: array(&plain[1..1 + KEY])?,
                    caps: plain[0],
                    next_pn: Arc::new(AtomicU64::new(0)),
                    window: Box::default(),
                    proven: false,
                });
                self.hello = None;
                Some(plain[1 + KEY..].to_vec())
            }
            KIND_TO_CLIENT => {
                let key_id = key_id_of(datagram)?;
                let current = self.session.as_ref()?.key_id == key_id;
                let s = if current {
                    self.session.as_mut()?
                } else {
                    self.previous.as_mut().filter(|p| p.key_id == key_id)?
                };
                let (pn, plain) = open_data(&s.key, KIND_TO_CLIENT, datagram)?;
                let (proof, payload) = plain.split_first()?;
                if !s.window.accept(pn) {
                    return None;
                }
                if current {
                    match *proof {
                        PROOF_WANTED => s.proven = false,
                        PROOF_HELD => s.proven = true,
                        _ => {}
                    }
                    self.previous = None;
                }
                Some(payload.to_vec())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex32(s: &str) -> [u8; 32] {
        array(&hex(s)).unwrap()
    }

    fn pair() -> (ClientSeal, ServerKey) {
        let (pk, sk) = sign::gen_keypair();
        let device = sign::gen_keypair().1;
        (
            ClientSeal::new(&pk, Some(device)).unwrap(),
            ServerKey::new(&sk, [7u8; 32]).unwrap(),
        )
    }

    // Hello, then welcome; returns the key id the session got.
    fn established() -> (ClientSeal, ServerKey, u64) {
        let (mut client, server) = pair();
        let hello = client.seal(b"register").unwrap();
        let (opened, mut reply) = server.open(&hello, || 42).unwrap();
        assert_eq!(
            (opened.key_id, opened.pn, &opened.payload[..]),
            (42, None, &b"register"[..])
        );
        let welcome = server
            .seal(
                &mut reply,
                CAP_PUSHES_SEALED,
                b"registered",
                || unreachable!(),
            )
            .unwrap();
        assert_eq!(client.open(&welcome).unwrap(), b"registered");
        assert!(client.has_session() && client.pushes_sealed());
        (client, server, 42)
    }

    // RFC 9180 A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode.
    #[test]
    fn hpke_matches_rfc_9180_test_vectors() {
        let sk_e = hex32("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
        let pk_e = hex32("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        let sk_r = hex32("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        let pk_r = hex32("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        assert_eq!(x25519::scalarmult_base(&x25519::Scalar(sk_e)).0, pk_e);
        let sender = Hpke::new(&dh(&sk_e, &pk_r).unwrap(), &pk_e, &pk_r, &info);
        let receiver = Hpke::new(&dh(&sk_r, &pk_e).unwrap(), &pk_e, &pk_r, &info);
        for h in [&sender, &receiver] {
            assert_eq!(
                h.key,
                hex32("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91")
            );
            assert_eq!(h.nonce[..], hex("5c4d98150661b848853b547f")[..]);
            assert_eq!(
                h.exporter,
                hex32("a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922")
            );
        }
        let pt = hex("4265617574792069732074727574682c20747275746820626561757479");
        let ct = seal_aead(&sender.key, sender.nonce, &hex("436f756e742d30"), &pt);
        assert_eq!(
            ct,
            hex("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db 21993c62ce81883d2dd1b51a28")
        );
        assert_eq!(
            sender.export(&[]),
            hex32("4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e")
        );
        assert_eq!(
            sender.export(&[0]),
            hex32("8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69")
        );
        assert_eq!(
            sender.export(b"TestContext"),
            hex32("5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53")
        );
    }

    #[test]
    fn a_session_carries_data_both_ways_and_refuses_replays() {
        let (mut client, server, key_id) = established();
        for i in 0..3u64 {
            let up = client.seal(b"heartbeat").unwrap();
            let (opened, _) = server.open(&up, || unreachable!()).unwrap();
            assert_eq!(
                (opened.key_id, opened.pn, &opened.payload[..]),
                (key_id, Some(i), &b"heartbeat"[..])
            );
        }
        let mut push = Reply::push(key_id);
        let down = server.seal(&mut push, 0, b"punch hole", || 9).unwrap();
        assert_eq!(client.open(&down).unwrap(), b"punch hole");
        assert!(client.open(&down).is_none(), "a replayed push is refused");
        let older = server.seal(&mut push, 0, b"late", || 3).unwrap();
        assert_eq!(
            client.open(&older).unwrap(),
            b"late",
            "a reordered push within the window is kept"
        );
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let (mut client, server) = pair();
        let hello = client.seal(b"register").unwrap();
        let (_, mut reply) = server.open(&hello, || 1).unwrap();
        let welcome = server
            .seal(&mut reply, 0, b"ok", || unreachable!())
            .unwrap();
        for i in 0..hello.len() {
            let mut bad = hello.clone();
            bad[i] ^= 0x01;
            assert!(server.open(&bad, || 2).is_none(), "hello byte {}", i);
        }
        for i in 0..welcome.len() {
            let mut bad = welcome.clone();
            bad[i] ^= 0x01;
            assert!(client.open(&bad).is_none(), "welcome byte {}", i);
        }
        client.open(&welcome).unwrap();
        let up = client.seal(b"heartbeat").unwrap();
        for i in 0..up.len() {
            let mut bad = up.clone();
            bad[i] ^= 0x01;
            assert!(server.open(&bad, || 3).is_none(), "data byte {}", i);
        }
    }

    #[test]
    fn unknown_versions_kinds_and_short_input_are_dropped() {
        let (mut client, server, key_id) = established();
        let up = client.seal(b"heartbeat").unwrap();
        let mut down = server
            .seal(&mut Reply::push(key_id), 0, b"x", || 0)
            .unwrap();
        for (i, v) in [(3, 2u8), (4, 0), (4, 5), (4, 0x83)] {
            let mut bad = up.clone();
            bad[i] = v;
            assert!(server.open(&bad, || 9).is_none());
            let saved = down[i];
            down[i] = v;
            assert!(client.open(&down).is_none());
            down[i] = saved;
        }
        for n in 0..up.len() {
            assert!(server.open(&up[..n], || 9).is_none());
        }
        for n in 0..down.len() {
            assert!(client.open(&down[..n]).is_none());
        }
    }

    #[test]
    fn a_datagram_does_not_open_in_the_other_direction_or_for_another_server() {
        let (mut client, server, key_id) = established();
        let up = client.seal(b"heartbeat").unwrap();
        assert!(client.open(&up).is_none());
        let down = server
            .seal(&mut Reply::push(key_id), 0, b"x", || 0)
            .unwrap();
        assert!(server.open(&down, || 9).is_none());
        let other = ServerKey::new(&sign::gen_keypair().1, [8u8; 32]).unwrap();
        let hello = ClientSeal::new(&sign::gen_keypair().0, None)
            .unwrap()
            .seal(b"r")
            .unwrap();
        assert!(other.open(&up, || 9).is_none());
        assert!(server.open(&hello, || 9).is_none());
    }

    #[test]
    fn an_old_build_cannot_parse_any_sealed_datagram() {
        use protobuf::Message as _;
        let (mut client, server) = pair();
        let hello = client.seal(b"\x0a\x03abc").unwrap();
        let (_, mut reply) = server.open(&hello, || 1).unwrap();
        let welcome = server.seal(&mut reply, 0, b"", || unreachable!()).unwrap();
        client.open(&welcome).unwrap();
        let up = client.seal(b"").unwrap();
        let down = server.seal(&mut Reply::push(1), 0, b"", || 0).unwrap();
        for d in [hello, welcome, up, down] {
            assert!(crate::rendezvous_proto::RendezvousMessage::parse_from_bytes(&d).is_err());
        }
    }

    #[test]
    fn a_datagram_shorter_than_any_hello_is_not_taken_for_one() {
        let (pk, sk) = sign::gen_keypair();
        let server = ServerKey::new(&sk, [7u8; 32]).unwrap();
        let shortest = ClientSeal::new(&pk, None).unwrap().seal(b"").unwrap();
        assert!(is_hello(&shortest) && server.open(&shortest, || 1).is_some());
        let short = &shortest[..shortest.len() - 1];
        assert!(
            !is_hello(short),
            "the server would charge its hello budget for it"
        );
        assert!(server.open(short, || unreachable!()).is_none());
    }

    #[test]
    fn a_welcome_is_never_larger_than_its_hello() {
        let (mut client, server) = pair();
        let hello = client.seal(b"").unwrap();
        let (_, mut reply) = server.open(&hello, || 1).unwrap();
        let welcome = server.seal(&mut reply, 0, b"", || unreachable!()).unwrap();
        assert!(
            welcome.len() <= hello.len(),
            "{} > {}",
            welcome.len(),
            hello.len()
        );
        let (_, mut reply) = server.open(&hello, || 2).unwrap();
        assert!(
            server
                .seal(&mut reply, 0, &[0; 64], || unreachable!())
                .is_none(),
            "a forged source would get more than it sent"
        );
    }

    #[test]
    fn only_the_latest_hello_is_welcomed_and_only_once() {
        let (mut client, server) = pair();
        let first = client.seal(b"a").unwrap();
        let second = client.seal(b"b").unwrap();
        let (_, mut late) = server.open(&first, || 1).unwrap();
        let (_, mut current) = server.open(&second, || 2).unwrap();
        let late = server.seal(&mut late, 0, b"", || unreachable!()).unwrap();
        let current = server
            .seal(&mut current, 0, b"", || unreachable!())
            .unwrap();
        assert!(client.open(&late).is_none());
        assert!(client.open(&current).is_some());
        assert!(
            client.open(&current).is_none(),
            "a duplicate welcome does not restart the session"
        );
    }

    #[test]
    fn a_push_under_the_session_a_welcome_replaced_still_opens() {
        let (pk, sk) = sign::gen_keypair();
        let server = ServerKey::new(&sk, [7u8; 32]).unwrap();
        let mut client = ClientSeal::new(&pk, None).unwrap();
        for key_id in [1, 2] {
            let hello = client.hello(b"").unwrap();
            let (_, mut reply) = server.open(&hello, || key_id).unwrap();
            let welcome = server
                .seal(&mut reply, CAP_PUSHES_SEALED, b"", || 0)
                .unwrap();
            assert!(client.open(&welcome).is_some());
        }
        let push = |key_id, pn| {
            let payload = [key_id as u8, pn as u8];
            server.seal(&mut Reply::push(key_id), CAP_PUSHES_SEALED, &payload, || pn)
        };
        assert!(
            client.open(&push(1, 5).unwrap()).is_some(),
            "the server pushes under the old key until it sees the new one used"
        );
        assert!(client.open(&push(2, 6).unwrap()).is_some());
        assert!(
            client.open(&push(1, 7).unwrap()).is_none(),
            "the new session opened, so the old one is gone"
        );
    }

    // The server numbers its pushes to every client from one counter.
    #[test]
    fn a_push_that_thousands_to_other_clients_overtook_still_opens() {
        let (mut client, server, key_id) = established();
        let push = |pn| {
            server
                .seal(&mut Reply::push(key_id), 0, b"punch hole", || pn)
                .unwrap()
        };
        assert!(client.open(&push(50_000)).is_some());
        assert!(client.open(&push(10_000)).is_some());
        assert!(client.open(&push(10_000)).is_none());
    }

    #[test]
    fn a_datagram_shorter_than_a_hello_gets_no_cookie() {
        let hello = pair().0.hello(b"").unwrap();
        assert!(cookie_reply(&hello, [9; COOKIE]).is_some());
        assert!(cookie_reply(&hello[..HDR + ECHO], [9; COOKIE]).is_none());
    }

    #[test]
    fn the_replay_window_keeps_1024_numbers() {
        let mut w = <ReplayWindow>::default();
        assert!(w.accept(0) && !w.accept(0));
        assert!(w.accept(2000) && w.accept(977) && !w.accept(977) && !w.accept(976));
        assert!(w.accept(1999) && !w.accept(2000) && !w.accept(u64::MAX));
        assert!(
            w.accept(3000) && w.accept(2001) && !w.accept(2001),
            "a number the window moved past does not shadow one 1024 above it"
        );
    }

    // A restart starts the key ids over, so a hello replayed into the same slot gets the same
    // key id under a new master: its welcome must still use a new keystream.
    #[test]
    fn a_replayed_hello_after_a_restart_gets_a_new_keystream() {
        let (pk, sk) = sign::gen_keypair();
        let hello = ClientSeal::new(&pk, None).unwrap().seal(b"r").unwrap();
        let welcome = |master: [u8; 32]| {
            let server = ServerKey::new(&sk, master).unwrap();
            let (_, mut reply) = server.open(&hello, || 1).unwrap();
            server.seal(&mut reply, 0, b"", || unreachable!()).unwrap()
        };
        let (a, b) = (welcome([1u8; 32]), welcome([2u8; 32]));
        let keys: Vec<u8> = session_key(&[1u8; 32], 1)
            .unwrap()
            .iter()
            .zip(&session_key(&[2u8; 32], 1).unwrap())
            .map(|(x, y)| x ^ y)
            .collect();
        let start = HDR + ID + NONCE + ENC + 1;
        let sealed: Vec<u8> = a[start..start + KEY]
            .iter()
            .zip(&b[start..start + KEY])
            .map(|(x, y)| x ^ y)
            .collect();
        assert_ne!(sealed, keys);
    }

    // Whoever later takes the server's key redoes a recorded hello's HPKE, as the server did, but
    // the welcome also needs a secret both ephemerals made and then dropped.
    #[test]
    fn a_recorded_welcome_does_not_open_with_the_server_key_alone() {
        let (pk, sk) = sign::gen_keypair();
        let server = ServerKey::new(&sk, [7u8; 32]).unwrap();
        let mut client = ClientSeal::new(&pk, None).unwrap();
        let hello = client.seal(b"r").unwrap();
        let (_, mut reply) = server.open(&hello, || 1).unwrap();
        let welcome = server.seal(&mut reply, 0, b"", || unreachable!()).unwrap();
        let enc: [u8; 32] = array(&hello[HDR..HDR + ENC]).unwrap();
        let hpke = Hpke::new(
            &dh(&server.sk, &enc).unwrap(),
            &enc,
            &server.pk,
            &hello_info(),
        );
        let nonce = &welcome[HDR + ID..HDR + ID + NONCE];
        let (key, aead_nonce) = welcome_keys(&hpke.export(WELCOME_EXPORT), &enc, nonce);
        let head = welcome.len() - (1 + KEY + aead::TAGBYTES);
        assert!(open_aead(&key, aead_nonce, &welcome[..head], &welcome[head..]).is_none());
        assert!(client.open(&welcome).is_some());
    }

    #[test]
    fn a_hello_past_the_budget_goes_again_with_its_cookie_once() {
        let (mut client, server) = pair();
        let hello = client.seal(b"register").unwrap();
        let cookie = [9u8; 16];
        let again = client
            .on_cookie(&cookie_reply(&hello, cookie).unwrap())
            .unwrap();
        assert!(is_hello(&again) && hello_cookie(&again) == Some(cookie));
        assert!(client
            .on_cookie(&cookie_reply(&hello, cookie).unwrap())
            .is_none());
        let (opened, mut reply) = server.open(&again, || 1).unwrap();
        assert_eq!(opened.payload, b"register");
        let welcome = server.seal(&mut reply, 0, b"", || 0).unwrap();
        assert!(client.open(&welcome).is_some());
        assert_eq!(hello_cookie(&client.hello(b"r").unwrap()), Some(cookie));
        assert_eq!(hello_cookie(&hello), None);
    }

    #[test]
    fn a_cookie_for_another_hello_is_ignored() {
        let (mut client, _) = pair();
        let other = ClientSeal::new(&sign::gen_keypair().0, None)
            .unwrap()
            .seal(b"")
            .unwrap();
        client.seal(b"register").unwrap();
        assert!(client
            .on_cookie(&cookie_reply(&other, [9u8; 16]).unwrap())
            .is_none());
        assert_eq!(hello_cookie(&client.hello(b"r").unwrap()), None);
    }

    #[test]
    fn a_new_device_key_proves_the_data_after_it() {
        let (pk, sk) = sign::gen_keypair();
        let server = ServerKey::new(&sk, [7u8; 32]).unwrap();
        let (old_pk, old_sk) = sign::gen_keypair();
        let (new_pk, new_sk) = sign::gen_keypair();
        let mut client = ClientSeal::new(&pk, Some(old_sk)).unwrap();
        assert!(client.signs_as(old_pk.as_ref()) && !client.signs_as(new_pk.as_ref()));
        let (_, mut reply) = server.open(&client.seal(b"").unwrap(), || 1).unwrap();
        client
            .open(&server.seal(&mut reply, 0, b"", || 0).unwrap())
            .unwrap();
        client.set_device(Some(new_sk));
        let data = client.seal(b"r").unwrap();
        let (opened, _) = server.open(&data, || unreachable!()).unwrap();
        assert!(opened.proven_by(new_pk.as_ref()));
        assert!(!opened.proven_by(old_pk.as_ref()));
    }

    #[test]
    fn a_hello_carries_nothing_but_its_payload() {
        let (mut client, server) = pair();
        let hello = client.seal(b"").unwrap();
        assert_eq!(hello.len(), MIN_HELLO, "no device key, signature or time");
        let (opened, _) = server.open(&hello, || 1).unwrap();
        assert!(opened.payload.is_empty() && !opened.carries_proof());
    }

    #[test]
    fn a_proof_holds_for_its_own_session_only() {
        let (pk, sk) = sign::gen_keypair();
        let (device_pk, device_sk) = sign::gen_keypair();
        let server = ServerKey::new(&sk, [7u8; 32]).unwrap();
        let mut client = ClientSeal::new(&pk, Some(device_sk.clone())).unwrap();
        let (_, mut reply) = server.open(&client.seal(b"").unwrap(), || 1).unwrap();
        client
            .open(&server.seal(&mut reply, 0, b"", || 0).unwrap())
            .unwrap();
        let data = client.seal(b"r").unwrap();
        let (opened, _) = server.open(&data, || unreachable!()).unwrap();
        assert_eq!(opened.payload, b"r");
        assert!(opened.proven_by(device_pk.as_ref()));
        assert!(!opened.proven_by(sign::gen_keypair().0.as_ref()));
        let first = session_key(&[7u8; 32], 1).unwrap();
        let sig = sign::sign_detached(&proof_message(&server.pk, 1, &first).unwrap(), &device_sk);
        let plain = [&[AUTH_DEVICE][..], sig.as_ref(), b"r"].concat();
        let second = session_key(&[7u8; 32], 2).unwrap();
        let moved = seal_data(&second, KIND_TO_SERVER, 2, 0, &plain).unwrap();
        let (opened, _) = server.open(&moved, || unreachable!()).unwrap();
        assert!(opened.carries_proof() && !opened.proven_by(device_pk.as_ref()));
    }

    #[test]
    fn a_client_proves_until_the_server_says_the_session_is_proven() {
        let (mut client, server, key_id) = established();
        let proves = |client: &mut ClientSeal| {
            let data = client.seal(b"r").unwrap();
            let (opened, _) = server.open(&data, || unreachable!()).unwrap();
            assert_eq!(opened.payload, b"r");
            opened.carries_proof()
        };
        let mut pn = 0;
        let mut answer = |client: &mut ClientSeal, proven: Option<bool>| {
            let mut reply = Reply::push(key_id);
            if let Some(proven) = proven {
                reply.set_proven(proven);
            }
            pn += 1;
            let down = server.seal(&mut reply, 0, b"ok", || pn).unwrap();
            assert_eq!(client.open(&down).unwrap(), b"ok");
        };
        assert!(proves(&mut client));
        answer(&mut client, Some(false));
        assert!(proves(&mut client));
        answer(&mut client, Some(true));
        assert!(!proves(&mut client));
        answer(&mut client, None);
        assert!(!proves(&mut client), "a push says nothing of the proof");
        answer(&mut client, Some(false));
        assert!(proves(&mut client), "the server lost the proof");
        let push = server
            .seal(&mut Reply::push(key_id), 0, b"ok", || 100)
            .unwrap();
        assert_eq!(client.open(&push).unwrap(), b"ok");
        let mut overtaken = Reply::push(key_id);
        overtaken.set_proven(true);
        let down = server.seal(&mut overtaken, 0, b"ok", || 50).unwrap();
        assert_eq!(client.open(&down).unwrap(), b"ok");
        assert!(
            !proves(&mut client),
            "an answer a push overtook still counts"
        );
        answer(&mut client, Some(true));
        let session = session_key(&server.master, key_id).unwrap();
        let later = seal_data(&session, KIND_TO_CLIENT, key_id, pn + 1, &[9, b'o', b'k']).unwrap();
        assert_eq!(client.open(&later).unwrap(), b"ok");
        assert!(
            !proves(&mut client),
            "a value from a later version says nothing"
        );
        let (_, mut reply) = server
            .open(&client.hello(b"").unwrap(), || key_id + 1)
            .unwrap();
        let welcome = server.seal(&mut reply, 0, b"", || unreachable!()).unwrap();
        client.open(&welcome).unwrap();
        assert!(proves(&mut client), "a new session is proven anew");
    }

    #[test]
    fn a_one_shot_shares_the_session_counter() {
        assert!(pair().0.one_shot().is_none());
        let (mut client, server, key_id) = established();
        let one_shot = client.one_shot().unwrap();
        let sent = [
            client.seal(b"r"),
            one_shot.seal(b"p"),
            client.seal(b"r"),
            one_shot.seal(b"p"),
        ];
        let opened: Vec<_> = sent
            .iter()
            .map(|d| {
                server
                    .open(d.as_ref().unwrap(), || unreachable!())
                    .unwrap()
                    .0
            })
            .collect();
        assert!(opened.iter().all(|o| o.key_id == key_id));
        let pns: Vec<_> = opened.iter().map(|o| o.pn.unwrap()).collect();
        assert_eq!(pns, [0, 1, 2, 3]);
        assert!(!opened[1].carries_proof() && opened[1].payload == b"p");
    }

    // Datagrams recorded with these keys. The tests above still pass when both ends change
    // together, and a build already released would then drop every hello and stay in plaintext.
    #[test]
    fn recorded_datagrams_still_open_and_seal_the_same() {
        let (server_pk, server_sk) = sign::keypair_from_seed(&sign::Seed([1; 32]));
        let (device_pk, device) = sign::keypair_from_seed(&sign::Seed([3; 32]));
        let server = ServerKey::new(&server_sk, [2; 32]).unwrap();
        let mut client = ClientSeal::new(&server_pk, Some(device)).unwrap();
        let hello = hex(
            "00525a0101ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369\
             617fecf10b2a7d8cb9f4427ef4dfd810be4774cd4829ab0798d7a743311d8e24\
             e5d9373992a7870c787b6ffdba913c079373a77c5fb81d51e83c404b3dfd62b8\
             23953a06d7b396c5b4df528dc0e7af2bde04d915d814749186d786e7a0650d60\
             a70be26261d0bb4cfd3ee9b3a2a0b6bb9a8222aff7363a3c69f895fe739c",
        );
        assert_eq!(server.open(&hello, || 7).unwrap().0.payload, b"hi");
        let cookie = cookie_reply(&hello, [9; COOKIE]).unwrap();
        assert_eq!(
            cookie,
            hex("00525a0105ac01b2209e86354fb853237b5de0f4fa09090909090909090909090909090909")
        );

        // `hello()` draws its own ephemeral, so the client that sent this one is put together.
        let sk = [4u8; 32];
        let enc: [u8; ENC] = array(&hello[HDR..HDR + ENC]).unwrap();
        client.hello = Some(Hello {
            sk,
            enc,
            hpke: Hpke::new(
                &dh(&sk, &client.pk).unwrap(),
                &enc,
                &client.pk,
                &hello_info(),
            ),
            body: hello[HDR..].to_vec(),
            retried: false,
        });
        assert_eq!(
            client.on_cookie(&cookie).unwrap(),
            [&hex("00525a0106")[..], &[9; COOKIE], &hello[HDR..]].concat()
        );
        let welcome = hex(
            "00525a010200000000000000070d0a5ee649268ce4bcaf4f9e18f0348a65e8c8\
             9824ef75c530c96f0f586a3accc91a7125a46b9bf9eff43832735d68506bd3c5\
             61cb2c7fc3007474e6554f354036fa368a1562c77746335167fb41af7ffa05ff\
             44b0890000d19da52606afd3dee93f3dbf219c86e95d13f20fe0cad874a252da",
        );
        assert_eq!(client.open(&welcome).unwrap(), b"ok");
        assert!(client.pushes_sealed());

        let data = client.seal(b"reg").unwrap();
        assert_eq!(
            data,
            hex(
                "00525a01030000000000000007000000000000000027b111b6121a5c8a90d6b5\
                 89ace65f01372717f19aef97a93f51b21dc1a635dcefee335c89dbfcc9d051fd\
                 9a2e8993d8895b561c9dffc0f0553c42e429735d4497eeb95f446ed875b11a25\
                 50b817b89fd8e0187f",
            )
        );
        let (opened, _) = server.open(&data, || unreachable!()).unwrap();
        assert!(opened.proven_by(device_pk.as_ref()) && opened.payload == b"reg");
        assert_eq!(
            client.one_shot().unwrap().seal(b"p").unwrap(),
            hex(
                "00525a010300000000000000070000000000000001d16cfd8e3c7138ae6f4ee7\
                 6c3c487a20b55a",
            )
        );

        let mut push = Reply::push(7);
        push.set_proven(true);
        let down = server.seal(&mut push, 0, b"ok", || 5).unwrap();
        assert_eq!(
            down,
            hex(
                "00525a010400000000000000070000000000000005e05c30e6d7b82cdeeedf47\
                 a8f0b70a7f9864fc",
            )
        );
        assert_eq!(client.open(&down).unwrap(), b"ok");
    }
}
