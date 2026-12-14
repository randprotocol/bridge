//! The Dilithium2 co-signature on Rand mints (`spec/PQ-COSIGNATURE.md`): a
//! second, post-quantum quorum by the same guardians, carried beside the
//! attestation and verified by the Rand ledger only.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};
use crystals_dilithium::dilithium2;
use serde::{Deserialize, Serialize};

pub const DOMAIN: &[u8] = b"rand-bridge-pq-cosign-1";
/// The genesis-bound co-signature's tag (spec §9, monorepo #97). `-2` is the custody-hybrid
/// scheme's tag and `-4` its genesis-bound form; the daemons sign Dilithium2 only.
pub const DOMAIN_BOUND: &[u8] = b"rand-bridge-pq-cosign-3";
/// `M3`'s length: 23-byte tag, 32-byte genesis hash, u64 chain id, 32-byte `mu`.
pub const MESSAGE_BOUND_LEN: usize = 23 + 32 + 8 + 32;
pub const PUBLIC_KEY_LEN: usize = dilithium2::PUBLICKEYBYTES;
pub const SIGNATURE_LEN: usize = dilithium2::SIGNBYTES;

/// `M = domain ‖ rand_chain_id (u64 BE) ‖ mu`: what a co-signature is over.
/// The chain id is what an attestation alone lacks — a testnet co-signature
/// does not verify on a mainnet Rand chain, whatever keys were reused.
pub fn message(rand_chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 8 + 32);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(&rand_chain_id.to_be_bytes());
    m.extend_from_slice(mu);
    m
}

/// `M3 = "rand-bridge-pq-cosign-3" ‖ genesis_hash ‖ rand_chain_id (u64 BE) ‖ mu`, 95 bytes
/// (spec §9): the co-signature a Rand node verifies from its `pq_cosign_genesis_bound_from`
/// height on. The genesis hash is what the chain id alone does not pin: a re-cut chain that
/// keeps its chain id and its guardians accepts no co-signature made for the chain before it.
pub fn message_bound(genesis: &[u8; 32], rand_chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(MESSAGE_BOUND_LEN);
    m.extend_from_slice(DOMAIN_BOUND);
    m.extend_from_slice(genesis);
    m.extend_from_slice(&rand_chain_id.to_be_bytes());
    m.extend_from_slice(mu);
    m
}

/// Which message a co-signature is over: `M1` ([`message`]) or `M3` ([`message_bound`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `M1`: the chain id only. What every Rand node verifies below its switch height.
    ChainId,
    /// `M3`: the genesis hash and the chain id. What a node verifies from its switch height on.
    GenesisBound,
}

impl Form {
    pub fn other(self) -> Form {
        match self {
            Form::ChainId => Form::GenesisBound,
            Form::GenesisBound => Form::ChainId,
        }
    }

    /// The message of this form.
    pub fn message(self, genesis: &[u8; 32], rand_chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
        match self {
            Form::ChainId => message(rand_chain_id, mu),
            Form::GenesisBound => message_bound(genesis, rand_chain_id, mu),
        }
    }
}

/// How long past the switch height a guardian keeps signing `M1` beside `M3` (spec §9.3).
///
/// A deposit signed just before the switch may be relayed just after it, and one signed just
/// after may meet a relayer whose view of the head lags; signing both forms over the window
/// leaves no gap in which a signed deposit has no form the node accepts. 50 000 blocks is about
/// 16 hours at the chain's ~0.87 blocks per second: long enough for every relayer to see the
/// switch and for a guardian restarted around it to catch up, short enough that `M1` stops
/// being produced the same day. The cost of the window is one extra 2,420-byte signature per
/// deposit.
pub const GENESIS_BOUND_GRACE: u64 = 50_000;

/// What a Rand node says about the switch to `M3` (`rand_getBridgeState`,
/// `rand_getHead`), as a daemon last saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CosignSchedule {
    /// The chain's genesis hash: what `M3` binds.
    pub genesis: [u8; 32],
    /// `pq_cosign_genesis_bound_from`: the first height judged under `M3`; `None` when the
    /// node serves `null` or (an older node) no such field.
    pub bound_from: Option<u64>,
    /// The node's head height when it was asked.
    pub head: u64,
    /// `false` once a refresh has failed: the values are the last ones the node gave.
    pub fresh: bool,
}

/// Which forms a guardian signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forms {
    pub chain_id: bool,
    pub genesis_bound: bool,
}

impl CosignSchedule {
    /// The guardian's rule (spec §9.3): no switch scheduled, `M1` only; a switch at `H` and a
    /// head below `H + GRACE`, both; from `H + GRACE`, `M3` only. A schedule that could not be
    /// refreshed signs both once a switch is known: a guardian never stops co-signing because
    /// its Rand RPC is down.
    pub fn guardian_forms(&self) -> Forms {
        match self.bound_from {
            None => Forms {
                chain_id: true,
                genesis_bound: false,
            },
            Some(h) if !self.fresh || self.head < h.saturating_add(GENESIS_BOUND_GRACE) => Forms {
                chain_id: true,
                genesis_bound: true,
            },
            Some(_) => Forms {
                chain_id: false,
                genesis_bound: true,
            },
        }
    }

    /// The relayer's choice (spec §9.4): the next block, `head + 1`, is the earliest a
    /// submission can land in, so from `head + 1 >= H` the quorum is `M3`.
    pub fn relayer_form(&self) -> Form {
        match self.bound_from {
            Some(h) if self.head.saturating_add(1) >= h => Form::GenesisBound,
            _ => Form::ChainId,
        }
    }
}

/// A guardian's post-quantum key, derived from its 32-byte seed exactly as
/// the Rand node derives a validator key. Never printed, never serialised.
pub struct PqKey {
    keypair: dilithium2::Keypair,
}

impl PqKey {
    /// `0x` + 64 hex, or 64 hex: the seed.
    pub fn from_seed_hex(seed: &str) -> Result<PqKey> {
        let bytes = hex::decode(seed.trim().trim_start_matches("0x"))
            .map_err(|_| anyhow!("PQ seed is not hex"))?;
        if bytes.len() != 32 {
            bail!("PQ seed must be 32 bytes");
        }
        let keypair = dilithium2::Keypair::generate(Some(&bytes))
            .map_err(|e| anyhow!("PQ key generation: {e:?}"))?;
        Ok(PqKey { keypair })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.keypair.public.to_bytes().to_vec()
    }

    /// Deterministic, so the vectors reproduce byte for byte.
    pub fn sign(&self, rand_chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
        self.sign_raw(&message(rand_chain_id, mu))
    }

    /// The genesis-bound co-signature, over [`message_bound`].
    pub fn sign_bound(&self, genesis: &[u8; 32], rand_chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
        self.sign_raw(&message_bound(genesis, rand_chain_id, mu))
    }

    /// Signs `message` as it stands: for the governance layouts of `pq_gov`.
    pub fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        self.keypair.sign(message).to_vec()
    }
}

pub fn verify(public_key: &[u8], rand_chain_id: u64, mu: &[u8; 32], signature: &[u8]) -> bool {
    verify_raw(public_key, &message(rand_chain_id, mu), signature)
}

pub fn verify_bound(
    public_key: &[u8],
    genesis: &[u8; 32],
    rand_chain_id: u64,
    mu: &[u8; 32],
    signature: &[u8],
) -> bool {
    verify_raw(public_key, &message_bound(genesis, rand_chain_id, mu), signature)
}

pub fn verify_raw(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_LEN {
        return false;
    }
    match dilithium2::PublicKey::from_bytes(public_key) {
        Ok(pk) => pk.verify(message, signature),
        Err(_) => false,
    }
}

/// One entry of `BridgeAttest::pq_signatures`, as `rand bridge-mint --pq` reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    pub index: u8,
    /// Hex, exactly 2,420 bytes.
    pub signature: String,
}

/// Why the ledger would refuse a `pq_signatures` list (spec §4).
#[derive(Debug, PartialEq, Eq)]
pub enum PqError {
    PqNoQuorum,
    PqIndexOrder,
    PqIndexOutOfRange,
    PqBadSignatureLength,
    PqBadSignature,
}

pub fn quorum(n: usize) -> usize {
    n * 2 / 3 + 1
}

/// The ledger's rules, mirrored: the relayer checks what it is about to
/// submit, and the vectors pin this function to the fullnode's.
pub fn check(
    list: &[PqSignature],
    pq_guardians: &[Vec<u8>],
    rand_chain_id: u64,
    mu: &[u8; 32],
) -> Result<(), PqError> {
    check_raw(list, pq_guardians, &message(rand_chain_id, mu))
}

/// [`check`] over the genesis-bound message `M3`.
pub fn check_bound(
    list: &[PqSignature],
    pq_guardians: &[Vec<u8>],
    genesis: &[u8; 32],
    rand_chain_id: u64,
    mu: &[u8; 32],
) -> Result<(), PqError> {
    check_raw(list, pq_guardians, &message_bound(genesis, rand_chain_id, mu))
}

/// The five rules over an arbitrary message.
pub fn check_raw(
    list: &[PqSignature],
    pq_guardians: &[Vec<u8>],
    message: &[u8],
) -> Result<(), PqError> {
    let n = pq_guardians.len();
    if list.len() < quorum(n) || list.len() > n {
        return Err(PqError::PqNoQuorum);
    }
    for pair in list.windows(2) {
        if pair[1].index <= pair[0].index {
            return Err(PqError::PqIndexOrder);
        }
    }
    if list.iter().any(|s| usize::from(s.index) >= n) {
        return Err(PqError::PqIndexOutOfRange);
    }
    let mut decoded = Vec::with_capacity(list.len());
    for s in list {
        match hex::decode(&s.signature) {
            Ok(bytes) if bytes.len() == SIGNATURE_LEN => decoded.push(bytes),
            _ => return Err(PqError::PqBadSignatureLength),
        }
    }
    for (s, bytes) in list.iter().zip(&decoded) {
        if !verify_raw(&pq_guardians[usize::from(s.index)], message, bytes) {
            return Err(PqError::PqBadSignature);
        }
    }
    Ok(())
}

/// Exactly a quorum, lowest indices first, out of co-signatures that each
/// verify under the key at their index. `None` short of a quorum.
pub fn assemble(
    found: &[(u8, Vec<u8>)],
    pq_guardians: &[Vec<u8>],
    rand_chain_id: u64,
    mu: &[u8; 32],
) -> Option<Vec<PqSignature>> {
    assemble_raw(found, pq_guardians, &message(rand_chain_id, mu))
}

/// [`assemble`] over the genesis-bound message `M3`.
pub fn assemble_bound(
    found: &[(u8, Vec<u8>)],
    pq_guardians: &[Vec<u8>],
    genesis: &[u8; 32],
    rand_chain_id: u64,
    mu: &[u8; 32],
) -> Option<Vec<PqSignature>> {
    assemble_raw(found, pq_guardians, &message_bound(genesis, rand_chain_id, mu))
}

pub fn assemble_raw(
    found: &[(u8, Vec<u8>)],
    pq_guardians: &[Vec<u8>],
    message: &[u8],
) -> Option<Vec<PqSignature>> {
    let mut by_index: BTreeMap<u8, &Vec<u8>> = BTreeMap::new();
    for (index, signature) in found {
        let Some(key) = pq_guardians.get(usize::from(*index)) else {
            continue;
        };
        if verify_raw(key, message, signature) {
            by_index.entry(*index).or_insert(signature);
        }
    }
    let need = quorum(pq_guardians.len());
    if by_index.len() < need {
        return None;
    }
    Some(
        by_index
            .into_iter()
            .take(need)
            .map(|(index, s)| PqSignature {
                index,
                signature: hex::encode(s),
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [0x22; 32];
    const MU: [u8; 32] = [0x5a; 32];

    #[test]
    fn genesis_bound_message_layout() {
        let m = message_bound(&GENESIS, 0x0102_0304_0506_0708, &MU);
        assert_eq!(m.len(), 95);
        assert_eq!(m.len(), MESSAGE_BOUND_LEN);
        assert_eq!(&m[..23], b"rand-bridge-pq-cosign-3");
        assert_eq!(&m[23..55], &GENESIS);
        assert_eq!(&m[55..63], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&m[63..95], &MU);
        // M1 is untouched: 63 bytes, the `-1` tag, no genesis.
        let m1 = message(0x0102_0304_0506_0708, &MU);
        assert_eq!(m1.len(), 63);
        assert_eq!(&m1[..23], b"rand-bridge-pq-cosign-1");
        assert_eq!(&m1[23..31], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&m1[31..], &MU);
        assert_eq!(Form::ChainId.message(&GENESIS, 9, &MU), message(9, &MU));
        assert_eq!(Form::GenesisBound.message(&GENESIS, 9, &MU), message_bound(&GENESIS, 9, &MU));
    }

    #[test]
    fn a_signature_of_one_form_does_not_verify_under_the_other() {
        let key = PqKey::from_seed_hex(&"11".repeat(32)).unwrap();
        let pk = key.public_key();
        let m1 = key.sign(99, &MU);
        let m3 = key.sign_bound(&GENESIS, 99, &MU);
        assert!(verify(&pk, 99, &MU, &m1));
        assert!(verify_bound(&pk, &GENESIS, 99, &MU, &m3));
        assert!(!verify_bound(&pk, &GENESIS, 99, &MU, &m1));
        assert!(!verify(&pk, 99, &MU, &m3));
        // Another genesis under the same chain id: a re-cut chain.
        assert!(!verify_bound(&pk, &[0x23; 32], 99, &MU, &m3));
    }

    fn schedule(bound_from: Option<u64>, head: u64, fresh: bool) -> CosignSchedule {
        CosignSchedule {
            genesis: GENESIS,
            bound_from,
            head,
            fresh,
        }
    }

    const M1_ONLY: Forms = Forms { chain_id: true, genesis_bound: false };
    const BOTH: Forms = Forms { chain_id: true, genesis_bound: true };
    const M3_ONLY: Forms = Forms { chain_id: false, genesis_bound: true };

    #[test]
    fn guardian_signs_m1_while_no_switch_is_scheduled() {
        assert_eq!(schedule(None, 0, true).guardian_forms(), M1_ONLY);
        assert_eq!(schedule(None, u64::MAX, true).guardian_forms(), M1_ONLY);
        assert_eq!(schedule(None, 5, false).guardian_forms(), M1_ONLY);
    }

    #[test]
    fn guardian_signs_both_until_the_switch_plus_grace() {
        let h = 1_200_000;
        for head in [0, h - 1, h, h + GENESIS_BOUND_GRACE - 1] {
            assert_eq!(schedule(Some(h), head, true).guardian_forms(), BOTH, "head {head}");
        }
        // Near u64::MAX the window saturates instead of wrapping.
        assert_eq!(schedule(Some(u64::MAX - 1), u64::MAX - 1, true).guardian_forms(), BOTH);
    }

    #[test]
    fn guardian_signs_m3_only_from_the_switch_plus_grace() {
        let h = 1_200_000;
        for head in [h + GENESIS_BOUND_GRACE, h + GENESIS_BOUND_GRACE + 1, u64::MAX] {
            assert_eq!(schedule(Some(h), head, true).guardian_forms(), M3_ONLY, "head {head}");
        }
        // A stale view (the RPC is down) keeps both, whatever the last head was.
        assert_eq!(schedule(Some(h), h + 10 * GENESIS_BOUND_GRACE, false).guardian_forms(), BOTH);
    }

    #[test]
    fn relayer_switches_when_the_next_block_is_the_switch_height() {
        let h = 1_200_000;
        // head + 1 = H - 1: the next block is still judged under M1.
        assert_eq!(schedule(Some(h), h - 2, true).relayer_form(), Form::ChainId);
        // head + 1 = H: the next block is judged under M3.
        assert_eq!(schedule(Some(h), h - 1, true).relayer_form(), Form::GenesisBound);
        assert_eq!(schedule(Some(h), h + 5, true).relayer_form(), Form::GenesisBound);
        assert_eq!(schedule(None, h, true).relayer_form(), Form::ChainId);
        assert_eq!(schedule(Some(0), 0, true).relayer_form(), Form::GenesisBound);
        assert_eq!(Form::ChainId.other(), Form::GenesisBound);
        assert_eq!(Form::GenesisBound.other(), Form::ChainId);
    }
}
