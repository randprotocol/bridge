//! The guardian's signature API, and the relayer's client for it.
//!
//! Guardians do not talk to each other and do not assemble anything: each
//! serves its own signature per `(emitter chain, sequence)`, and whoever
//! wants a transfer completed collects a quorum. The API gives away nothing
//! that is not about to be public on a destination chain.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, RawSignature};
use crate::message::Observed;
use crate::store::Store;

pub const SIGNED: &str = "signed";

/// One guardian's signature over one message, as stored and as served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMessage {
    pub message: Observed,
    /// The signer's 20-byte guardian address, hex.
    pub guardian: String,
    pub signature: RawSignature,
    /// The Dilithium2 co-signature (hex, 2,420 bytes) for a message addressed
    /// to Rand, when this guardian holds a PQ key (`spec/PQ-COSIGNATURE.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
    /// The genesis-bound Dilithium2 co-signature (hex, 2,420 bytes) over `M3`
    /// (`spec/PQ-COSIGNATURE.md` §9), once the Rand node schedules the switch to it.
    /// Absent from older records and older guardians, and while no switch is scheduled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_bound: Option<String>,
}

/// What a guardian returned for one message, after the ECDSA signature has
/// been checked. The co-signature is checked by whoever knows the PQ set.
pub struct Collected {
    pub address: [u8; 20],
    pub signature: RawSignature,
    pub pq_signature: Option<Vec<u8>>,
    /// The genesis-bound co-signature (over `M3`), when the guardian served one.
    pub pq_signature_bound: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Health {
    pub guardian: String,
    /// Why an operator paused signing; absent while it is not paused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<String>,
    /// Transfers withheld over the per-transfer cap (BRG-1), `chain/sequence`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<String>,
    /// Transfers waiting for room in their window, or for the peer check, `chain/sequence`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred: Vec<String>,
    /// The sha256 (hex) of the Dilithium2 public key this guardian co-signs mints with;
    /// absent when it holds none, and from a build before BR-402's headroom check. Public:
    /// the key itself is in `rand_getBridgeState`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_key_sha256: Option<String>,
}

struct ApiState {
    store: Store,
    guardian: String,
    pq_key_sha256: Option<String>,
}

pub fn router(store: Store, guardian: [u8; 20]) -> Router {
    router_with_pq(store, guardian, None)
}

/// [`router`], naming in `/v1/health` the PQ public key the guardian co-signs with.
pub fn router_with_pq(store: Store, guardian: [u8; 20], pq_public_key: Option<&[u8]>) -> Router {
    let state = Arc::new(ApiState {
        store,
        guardian: hex::encode(guardian),
        pq_key_sha256: pq_public_key.map(crate::headroom::pq_key_id),
    });
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/signature/:chain/:sequence", get(signature))
        .with_state(state)
}

async fn health(State(state): State<Arc<ApiState>>) -> Json<Health> {
    let paused = match crate::limits::paused(&state.store) {
        Ok(p) => p.map(|p| format!("since {}: {}", p.at, p.reason)),
        Err(e) => Some(format!("the pause record is unreadable: {e:#}")),
    };
    let held = match crate::limits::held(&state.store) {
        Ok(h) => h.iter().map(|(c, s)| format!("{c}/{s}")).collect(),
        Err(e) => vec![format!("the held records are unreadable: {e:#}")],
    };
    let deferred = match crate::limits::listed(&state.store, crate::limits::DEFERRED) {
        Ok(d) => d.iter().map(|(c, s)| format!("{c}/{s}")).collect(),
        Err(e) => vec![format!("the deferred records are unreadable: {e:#}")],
    };
    Json(Health {
        guardian: state.guardian.clone(),
        paused,
        held,
        deferred,
        pq_key_sha256: state.pq_key_sha256.clone(),
    })
}

async fn signature(
    State(state): State<Arc<ApiState>>,
    Path((chain, sequence)): Path<(u16, u64)>,
) -> Result<Json<SignedMessage>, StatusCode> {
    match state
        .store
        .read_message::<SignedMessage>(SIGNED, chain, sequence)
    {
        Ok(Some(signed)) => Ok(Json(signed)),
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(e) => {
            tracing::error!("reading signature {chain}/{sequence}: {e:#}");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// The relayer's view of one guardian.
#[derive(Clone)]
pub struct GuardianClient {
    origin: String,
    http: reqwest::Client,
}

impl GuardianClient {
    pub fn new(origin: &str) -> GuardianClient {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        GuardianClient {
            origin: origin.trim_end_matches('/').to_string(),
            http,
        }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// `GET /v1/health`.
    pub async fn health(&self) -> Result<Health> {
        let url = format!("{}/v1/health", self.origin);
        self.http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url}"))?
            .json()
            .await
            .with_context(|| format!("GET {url}: not a health record"))
    }

    /// Whatever record this guardian serves for `(chain, sequence)`, unchecked:
    /// the caller decides what it proves (BR-502).
    pub async fn record(&self, chain: u16, sequence: u64) -> Result<Option<SignedMessage>> {
        let url = format!("{}/v1/signature/{chain}/{sequence}", self.origin);
        let response = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(
            response
                .error_for_status()?
                .json()
                .await
                .with_context(|| format!("GET {url}"))?,
        ))
    }

    /// This guardian's signature over `expected`, if it has one yet.
    ///
    /// Nothing the guardian says is taken on trust: the signature must
    /// recover, over the digest of the body the *relayer* observed, to the
    /// address it is returned with.
    pub async fn signature(&self, expected: &Observed) -> Result<Option<Collected>> {
        let url = format!(
            "{}/v1/signature/{}/{}",
            self.origin, expected.emitter_chain, expected.sequence
        );
        let response = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let signed: SignedMessage = response
            .error_for_status()?
            .json()
            .await
            .with_context(|| format!("GET {url}"))?;
        if signed.message.body != expected.body {
            bail!(
                "{}: signed a different body for {}/{}",
                self.origin,
                expected.emitter_chain,
                expected.sequence
            );
        }
        let address = crypto::recover(&expected.digest, &signed.signature)?;
        let unhex = |s: Option<&str>| s.and_then(|s| hex::decode(s).ok());
        Ok(Some(Collected {
            address,
            signature: signed.signature,
            pq_signature: unhex(signed.pq_signature.as_deref()),
            pq_signature_bound: unhex(signed.pq_signature_bound.as_deref()),
        }))
    }
}
