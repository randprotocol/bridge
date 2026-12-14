//! The relayer: observe a message, collect a quorum of guardian signatures
//! over it, assemble the attestation, submit it where it is addressed.
//!
//! A relayer holds no authority. Everything it submits is verified on the
//! destination chain, so the worst a faulty relayer can do is fail to relay —
//! and anyone else may run another.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use bridge_codec::{quorum, Attestation, Payload, CHAIN_RAND, CHAIN_SOLANA};

use crate::api::{Collected, GuardianClient};
use crate::config::Floors;
use crate::crypto::RawSignature;
use crate::message::Observed;
use crate::pq::{self, CosignSchedule, Form, PqSignature};
use crate::sources::Source;
use crate::store::Store;
use crate::submit::evm::EvmSubmitter;
use crate::submit::process::{RandSubmitter, SolanaSubmitter};
use crate::submit::tron::TronSubmitter;
use crate::submit::Outcome;

pub const OBSERVED: &str = "observed";
pub const DONE: &str = "done";
pub const RECIPIENTS: &str = "recipients";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Done {
    pub digest: String,
    pub to_chain: u16,
    pub outcome: Outcome,
}

/// The guardian set attestations are assembled under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianSet {
    pub index: u32,
    pub keys: Vec<[u8; 20]>,
    /// Dilithium2 keys, index-aligned with `keys`, and the Rand chain id the
    /// co-signatures name. Empty / `None` when Rand does not require them.
    pub pq_keys: Vec<Vec<u8>>,
    pub rand_chain_id: Option<u64>,
    /// The node's switch to the genesis-bound co-signature (`spec/PQ-COSIGNATURE.md` §9):
    /// its genesis hash, `pq_cosign_genesis_bound_from` and head. `None` when the set did not
    /// come from a Rand node: then the quorum is over `M1`, as before.
    pub cosign: Option<CosignSchedule>,
}

impl GuardianSet {
    /// The form a mint submitted now is judged under (spec §9.4): `M3` once the next block,
    /// `head + 1`, is at or past the node's switch height; `M1` otherwise.
    pub fn pq_form(&self) -> Form {
        self.cosign
            .as_ref()
            .map_or(Form::ChainId, CosignSchedule::relayer_form)
    }

    /// The form to try when the node refuses the first one with `PqBadSignature`: only around a
    /// scheduled switch, where the relayer's view of the head may be a block off.
    pub fn pq_fallback(&self) -> Option<Form> {
        self.cosign
            .as_ref()
            .filter(|s| s.bound_from.is_some())
            .map(|_| self.pq_form().other())
    }
}

/// Builds the attestation for `message` from whatever signatures are in
/// hand, or `None` short of a quorum.
///
/// Exactly a quorum is used, lowest indices first: every extra signature is
/// 66 bytes and one more recovery the submitter pays for, and on Solana the
/// transaction size leaves no slack. Indices come out strictly increasing,
/// each signer counted once, as every verifier requires.
pub fn assemble(
    message: &Observed,
    set: &GuardianSet,
    signatures: &[([u8; 20], RawSignature)],
) -> Option<Attestation> {
    assemble_inner(message, set, signatures)
}

/// The Dilithium2 quorum for a message addressed to Rand: each guardian's
/// co-signature is filed under the index its ECDSA address has in the set,
/// verified, and exactly a quorum kept (`spec/PQ-COSIGNATURE.md` §6), in the
/// form the node takes now ([`GuardianSet::pq_form`]).
pub fn assemble_pq(
    message: &Observed,
    set: &GuardianSet,
    collected: &[Collected],
) -> Option<Vec<PqSignature>> {
    assemble_pq_as(message, set, collected, set.pq_form())
}

/// [`assemble_pq`] in a given form: `M1` from each guardian's `pq_signature`, `M3` from its
/// `pq_signature_bound`. `M3` needs the set's genesis hash, so a set without a schedule has no
/// `M3` quorum.
pub fn assemble_pq_as(
    message: &Observed,
    set: &GuardianSet,
    collected: &[Collected],
    form: Form,
) -> Option<Vec<PqSignature>> {
    let chain_id = set.rand_chain_id?;
    let genesis = match form {
        Form::ChainId => [0u8; 32], // not part of M1
        Form::GenesisBound => set.cosign.as_ref()?.genesis,
    };
    let m = form.message(&genesis, chain_id, &message.digest);
    let found: Vec<(u8, Vec<u8>)> = collected
        .iter()
        .filter_map(|c| {
            let signature = match form {
                Form::ChainId => c.pq_signature.clone(),
                Form::GenesisBound => c.pq_signature_bound.clone(),
            }?;
            // Normally a guardian's PQ key sits at the index of its ECDSA
            // key. It need not: the PQ set does not move with an ECDSA
            // rotation (spec §5), and chain 14 starts with `guardians` at set
            // 0 while `pq_guardians` belongs to set 1's operators. So the
            // index is whichever PQ key the co-signature verifies under,
            // trying the aligned one first.
            let aligned = set.keys.iter().position(|k| *k == c.address);
            let index = aligned.into_iter().chain(0..set.pq_keys.len()).find(|&i| {
                set.pq_keys
                    .get(i)
                    .is_some_and(|key| pq::verify_raw(key, &m, &signature))
            })?;
            Some((index as u8, signature))
        })
        .collect();
    pq::assemble_raw(&found, &set.pq_keys, &m)
}

/// Whether a submission was refused because a co-signature did not verify (`PqBadSignature`,
/// shown by the node as "PQ co-signature <i> does not verify"): around the switch, the sign
/// that the other form is the one the block was judged under.
pub fn is_pq_bad_signature(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}");
    text.contains("PqBadSignature")
        || (text.contains("PQ co-signature") && text.contains("does not verify"))
}

fn assemble_inner(
    message: &Observed,
    set: &GuardianSet,
    signatures: &[([u8; 20], RawSignature)],
) -> Option<Attestation> {
    let mut by_index: BTreeMap<u8, &RawSignature> = BTreeMap::new();
    for (address, signature) in signatures {
        if let Some(index) = set.keys.iter().position(|k| k == address) {
            by_index.entry(index as u8).or_insert(signature);
        }
    }
    let need = quorum(set.keys.len());
    if by_index.len() < need {
        return None;
    }
    Some(Attestation {
        guardian_set_index: set.index,
        signatures: by_index
            .into_iter()
            .take(need)
            .map(|(i, s)| s.indexed(i))
            .collect(),
        body: message.decoded(),
    })
}

pub enum EndpointSubmitter {
    Evm(EvmSubmitter),
    Tron(TronSubmitter),
}

pub struct Destinations {
    /// Keyed by bridge chain id (2, 3, 4).
    pub endpoints: BTreeMap<u16, EndpointSubmitter>,
    pub solana: Option<SolanaSubmitter>,
    pub rand: Option<RandSubmitter>,
    /// What is not worth delivering: the relayer-fee floor per destination
    /// and the smallest lock and release amounts (monorepo #96). The default
    /// relays everything.
    pub floors: Floors,
}

/// Records everything final a source has to offer. Returns how many new
/// messages were seen.
pub async fn observe<S: Source>(source: &S, store: &Store) -> Result<usize> {
    let cursor = match store.cursor(source.name())? {
        Some(c) => c,
        None => source.start(),
    };
    let (messages, next) = source.poll(&cursor).await?;
    for message in &messages {
        store.write_message(OBSERVED, message.emitter_chain, message.sequence, message)?;
    }
    if next != cursor {
        store.set_cursor(source.name(), &next)?;
    }
    Ok(messages.len())
}

/// Every observed message not yet done, oldest first per chain.
pub fn pending(store: &Store) -> Result<Vec<Observed>> {
    let mut out = Vec::new();
    for chain in 1..=5u16 {
        let done = store.sequences(DONE, chain)?;
        for sequence in store.sequences(OBSERVED, chain)? {
            if done.binary_search(&sequence).is_err() {
                if let Some(message) = store.read_message::<Observed>(OBSERVED, chain, sequence)? {
                    out.push(message);
                }
            }
        }
    }
    Ok(out)
}

pub fn recipient_address(store: &Store, recipient_hash: &[u8; 32]) -> Result<Option<String>> {
    store.read(&[RECIPIENTS, &format!("{}.json", hex::encode(recipient_hash))])
}

pub fn register_recipient(store: &Store, recipient_hash: &[u8; 32], address: &str) -> Result<()> {
    store.write(
        &[RECIPIENTS, &format!("{}.json", hex::encode(recipient_hash))],
        &address.to_string(),
    )
}

/// The domain of a Rand recipient hash: a lock names
/// `blake3("rand-shielded-recipient" || pk || kem_ek)` of the shielded
/// address (fullnode `ShieldedAddress::recipient_hash`).
const RECIPIENT_DOMAIN: &[u8] = b"rand-shielded-recipient";
/// `rand1` + base58(pk[32] || kem_ek[1184]).
const ADDRESS_PREFIX: &str = "rand1";
const ADDRESS_RAW_LEN: usize = 32 + 1184;
/// The real text form is 1665–1666 characters; the node refuses anything
/// over 2000.
const ADDRESS_MAX_CHARS: usize = 2000;

/// The recipient hash a lock names for `address`.
pub fn recipient_hash(address: &str) -> Result<[u8; 32]> {
    if address.len() > ADDRESS_MAX_CHARS {
        return Err(anyhow!("address is too long"));
    }
    let rest = address
        .strip_prefix(ADDRESS_PREFIX)
        .ok_or_else(|| anyhow!("address must start with {ADDRESS_PREFIX}"))?;
    let raw = bs58::decode(rest)
        .into_vec()
        .map_err(|_| anyhow!("address is not base58"))?;
    if raw.len() != ADDRESS_RAW_LEN {
        return Err(anyhow!(
            "address decodes to {} bytes, expected {ADDRESS_RAW_LEN}",
            raw.len()
        ));
    }
    let mut h = blake3::Hasher::new();
    h.update(RECIPIENT_DOMAIN);
    h.update(&raw);
    Ok(*h.finalize().as_bytes())
}

/// Why `POST /v1/recipients` refused a registration.
#[derive(Debug)]
pub enum RegistrationError {
    /// Malformed hash or address: the caller's mistake.
    BadRequest(String),
    /// The address is well-formed but is not the one the hash names.
    HashMismatch,
    /// The hash already maps to a different address; only the operator
    /// (the store, or `recipients_file`) can change it.
    AlreadyRegistered,
    /// The store failed.
    Store(anyhow::Error),
}

/// One registration as the relayer's HTTP API receives it.
///
/// The request carries its own authorization: the hash is a commitment to
/// the address, so an address is accepted only for the hash it hashes to,
/// and nobody but the depositor (who chose the address) can name a second
/// preimage. Anyone may register, as randbridge.org's status service does
/// for its users; nobody can point a depositor's hash at another address,
/// and an existing entry is never replaced through the API.
pub fn register_request(
    store: &Store,
    recipient_hash_hex: &str,
    address: &str,
) -> std::result::Result<(), RegistrationError> {
    let hash = crate::config::hex32(recipient_hash_hex)
        .map_err(|e| RegistrationError::BadRequest(format!("recipient_hash: {e}")))?;
    let derived =
        recipient_hash(address).map_err(|e| RegistrationError::BadRequest(e.to_string()))?;
    if derived != hash {
        return Err(RegistrationError::HashMismatch);
    }
    match recipient_address(store, &hash).map_err(RegistrationError::Store)? {
        Some(held) if held == address => Ok(()),
        Some(_) => Err(RegistrationError::AlreadyRegistered),
        None => register_recipient(store, &hash, address).map_err(RegistrationError::Store),
    }
}

/// What happened to one pending message this round.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    Done(Outcome),
    /// Fewer than a quorum of guardians have signed yet.
    AwaitingQuorum {
        have: usize,
        need: usize,
    },
    /// A deposit whose recipient has not registered a Rand address.
    AwaitingRecipient,
    /// Not ours to relay: no submitter for the destination, or the amount
    /// or the relayer fee is below this relayer's floor.
    Skipped(String),
}

pub async fn relay_one(
    message: &Observed,
    store: &Store,
    guardians: &[GuardianClient],
    set: &GuardianSet,
    destinations: &Destinations,
) -> Result<Progress> {
    let body = message.decoded();
    let Ok(Payload::Transfer(transfer)) = Payload::decode(&body.payload) else {
        return Ok(Progress::Skipped("not a transfer".into()));
    };
    let to_chain = transfer.to_chain;

    // Routing first: there is no point collecting signatures for a message
    // this relayer has nowhere to send.
    if to_chain == CHAIN_RAND {
        if destinations.rand.is_none() {
            return Ok(Progress::Skipped("no Rand wallet configured".into()));
        }
        if recipient_address(store, &transfer.to)?.is_none() {
            return Ok(Progress::AwaitingRecipient);
        }
    } else if to_chain == CHAIN_SOLANA {
        if destinations.solana.is_none() {
            return Ok(Progress::Skipped("no Solana submitter configured".into()));
        }
    } else if !destinations.endpoints.contains_key(&to_chain) {
        return Ok(Progress::Skipped(format!(
            "no submitter for chain {to_chain}"
        )));
    }
    // Then the floors, still before any guardian is asked: delivering costs
    // this relayer gas (a release) or a proof and a Rand fee (a mint) whatever
    // the amount, so a transfer under them is left pending. Nothing is lost:
    // the message stays in the store and its attestation stays valid.
    let floors = &destinations.floors;
    let amount = transfer.amount_u128().unwrap_or(0);
    let amount_floor = floors.amount(to_chain);
    if amount < u128::from(amount_floor) {
        return Ok(Progress::Skipped(format!(
            "amount {amount} below the floor {amount_floor} for chain {to_chain}"
        )));
    }
    if to_chain != CHAIN_RAND {
        let fee = transfer.fee_u128().unwrap_or(0);
        let fee_floor = floors.relayer_fee(to_chain);
        if fee < u128::from(fee_floor) {
            return Ok(Progress::Skipped(format!(
                "relayer fee {fee} below the floor {fee_floor}"
            )));
        }
    }

    let mut signatures = Vec::new();
    for guardian in guardians {
        match guardian.signature(message).await {
            Ok(Some(found)) => signatures.push(found),
            Ok(None) => {}
            Err(e) => tracing::warn!("{}: {e:#}", guardian.origin()),
        }
    }
    let ecdsa: Vec<([u8; 20], RawSignature)> = signatures
        .iter()
        .map(|c| (c.address, c.signature.clone()))
        .collect();
    let Some(attestation) = assemble(message, set, &ecdsa) else {
        return Ok(Progress::AwaitingQuorum {
            have: signatures.len(),
            need: quorum(set.keys.len()),
        });
    };
    // A Rand chain that lists PQ guardians refuses a mint without their
    // quorum, so there is no point submitting one.
    let pq_quorum = if to_chain == CHAIN_RAND && !set.pq_keys.is_empty() {
        match assemble_pq(message, set, &signatures) {
            Some(list) => Some(list),
            None => {
                let form = set.pq_form();
                return Ok(Progress::AwaitingQuorum {
                    have: signatures
                        .iter()
                        .filter(|c| match form {
                            Form::ChainId => c.pq_signature.is_some(),
                            Form::GenesisBound => c.pq_signature_bound.is_some(),
                        })
                        .count(),
                    need: pq::quorum(set.pq_keys.len()),
                })
            }
        }
    } else {
        None
    };

    let outcome = if to_chain == CHAIN_RAND {
        let to =
            recipient_address(store, &transfer.to)?.ok_or_else(|| anyhow!("recipient vanished"))?;
        let rand = destinations.rand.as_ref().expect("checked above");
        match rand
            .mint(&attestation, &message.digest, &to, pq_quorum.as_deref())
            .await
        {
            Ok(outcome) => outcome,
            // Around the switch (spec §9.4) the block may be judged under the other form than
            // the relayer's view of the head says: one more try with it, when it has a quorum.
            Err(e) if pq_quorum.is_some() && is_pq_bad_signature(&e) => {
                let Some(other) = set
                    .pq_fallback()
                    .and_then(|form| assemble_pq_as(message, set, &signatures, form).map(|q| (form, q)))
                else {
                    return Err(e);
                };
                tracing::warn!(
                    chain = message.emitter_chain,
                    sequence = message.sequence,
                    "mint refused with a PQ signature error ({e:#}); retrying once with the {:?} \
                     co-signatures",
                    other.0
                );
                rand.mint(&attestation, &message.digest, &to, Some(&other.1))
                    .await?
            }
            Err(e) => return Err(e),
        }
    } else if to_chain == CHAIN_SOLANA {
        destinations
            .solana
            .as_ref()
            .expect("checked above")
            .release(&attestation, &message.digest)
            .await?
    } else {
        match &destinations.endpoints[&to_chain] {
            EndpointSubmitter::Evm(s) => s.release(&attestation, &message.digest).await?,
            EndpointSubmitter::Tron(s) => s.release(&attestation, &message.digest).await?,
        }
    };
    store.write_message(
        DONE,
        message.emitter_chain,
        message.sequence,
        &Done {
            digest: hex::encode(message.digest),
            to_chain,
            outcome: outcome.clone(),
        },
    )?;
    Ok(Progress::Done(outcome))
}
