//! The genesis-bound co-signature `M3` (`spec/PQ-COSIGNATURE.md` §9, monorepo #97):
//! `vectors/pq-cosignatures-genesis.json` re-derived byte for byte, the guardian's signing rule
//! at its three regimes, the record's backward compatibility, and the relayer's choice of form.
//!
//! This file is also the generator: it renders the vectors from the six test seeds and the
//! `mu`s of `vectors/pq-cosignatures.json` (read, never written) with its own hand-written
//! byte layout, and
//!
//!     RAND_WRITE_PQ_GENESIS_VECTORS=1 cargo test --release --test pq_genesis_vectors
//!
//! writes the file. Without the variable the test asserts the file on disk is exactly that.

mod common;

use bridge_codec::Attestation;
use bridge_daemons::api::{Collected, SignedMessage, SIGNED};
use bridge_daemons::crypto::GuardianKey;
use bridge_daemons::guardian::{sign_one, PqSigner};
use bridge_daemons::message::{Emitters, Observed};
use bridge_daemons::pq::{self, CosignSchedule, Form, PqError, PqKey, PqSignature, GENESIS_BOUND_GRACE};
use bridge_daemons::relayer::{assemble_pq, assemble_pq_as, is_pq_bad_signature, GuardianSet};
use bridge_daemons::store::Store;
use serde_json::{json, Value};

/// The fake genesis hash the vectors bind: 32 bytes of 0x22.
const GENESIS: [u8; 32] = [0x22; 32];
/// Another chain's genesis under the same chain id: a re-cut.
const OTHER_GENESIS: [u8; 32] = [0x23; 32];
const CHAIN_ID: u64 = 99;
/// The bodies of `vectors/pq-cosignatures.json` the M3 vectors are made for: the four
/// deposits from the source chains and the rotation (every `BridgeAttest` is co-signed).
const BODIES: &[&str] = &[
    "transfer_eth_usdt_6dp_ok",
    "transfer_bsc_usdt_18dp_ok",
    "transfer_tron_usdt_ok",
    "transfer_sol_usdc_ok",
    "upgrade_set1_ok",
];
const OUT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/pq-cosignatures-genesis.json");

fn read(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect(path)).expect("json")
}

fn m1_file() -> Value {
    read(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/pq-cosignatures.json"))
}

fn word(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

/// `M1`, written out by hand: the `-1` tag, the chain id, `mu`.
fn hand_m1(chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
    let mut m = b"rand-bridge-pq-cosign-1".to_vec();
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(mu);
    m
}

/// `M3`, written out by hand: the `-3` tag, the genesis hash, the chain id, `mu`.
fn hand_m3(genesis: &[u8; 32], chain_id: u64, mu: &[u8; 32]) -> Vec<u8> {
    let mut m = b"rand-bridge-pq-cosign-3".to_vec();
    m.extend_from_slice(genesis);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(mu);
    m
}

fn keys(f: &Value) -> Vec<PqKey> {
    f["pq_guardians"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| PqKey::from_seed_hex(g["seed"].as_str().unwrap()).unwrap())
        .collect()
}

fn sigs(keys: &[PqKey], indices: &[u8], m: &[u8]) -> Vec<Value> {
    indices
        .iter()
        .map(|&i| json!({ "index": i, "signature": hex::encode(keys[usize::from(i)].sign_raw(m)) }))
        .collect()
}

fn render() -> String {
    let base = m1_file();
    let keys = keys(&base);
    let all: Vec<u8> = (0..6).collect();
    let mu_of = |name: &str| -> [u8; 32] {
        let b = base["bodies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["attestation_vector"] == name)
            .unwrap_or_else(|| panic!("{name} is not a body of pq-cosignatures.json"));
        word(&b["mu"])
    };
    let bodies: Vec<Value> = BODIES
        .iter()
        .map(|name| {
            let mu = mu_of(name);
            let m = hand_m3(&GENESIS, CHAIN_ID, &mu);
            json!({
                "attestation_vector": name,
                "mu": hex::encode(mu),
                "message": hex::encode(&m),
                "message_chain_id_form": hex::encode(hand_m1(CHAIN_ID, &mu)),
                "pq_signatures": sigs(&keys, &all, &m),
            })
        })
        .collect();
    let mu = mu_of(BODIES[0]);
    let m3 = hand_m3(&GENESIS, CHAIN_ID, &mu);
    let m1 = hand_m1(CHAIN_ID, &mu);
    let case = |name: &str, form: &str, genesis: &[u8; 32], chain_id: u64, expect: &str, list: Vec<Value>| {
        json!({
            "name": name,
            "form": form,
            "genesis": hex::encode(genesis),
            "rand_chain_id": chain_id,
            "mu": hex::encode(mu),
            "expect": expect,
            "pq_signatures": list,
        })
    };
    let cases = vec![
        case("bound_all_six_ok", "genesis_bound", &GENESIS, CHAIN_ID, "ok", sigs(&keys, &all, &m3)),
        case("bound_lowest_five_ok", "genesis_bound", &GENESIS, CHAIN_ID, "ok", sigs(&keys, &[0, 1, 2, 3, 4], &m3)),
        case("bound_four_of_six", "genesis_bound", &GENESIS, CHAIN_ID, "PqNoQuorum", sigs(&keys, &[0, 1, 2, 3], &m3)),
        case(
            "chain_id_signatures_judged_as_bound",
            "genesis_bound",
            &GENESIS,
            CHAIN_ID,
            "PqBadSignature",
            sigs(&keys, &[0, 1, 2, 3, 4], &m1),
        ),
        case(
            "bound_signatures_judged_as_chain_id",
            "chain_id",
            &GENESIS,
            CHAIN_ID,
            "PqBadSignature",
            sigs(&keys, &[0, 1, 2, 3, 4], &m3),
        ),
        case(
            "bound_signatures_under_another_genesis",
            "genesis_bound",
            &OTHER_GENESIS,
            CHAIN_ID,
            "PqBadSignature",
            sigs(&keys, &[0, 1, 2, 3, 4], &m3),
        ),
        case(
            "bound_signatures_under_another_chain_id",
            "genesis_bound",
            &GENESIS,
            CHAIN_ID + 1,
            "PqBadSignature",
            sigs(&keys, &[0, 1, 2, 3, 4], &m3),
        ),
    ];
    let file = json!({
        "spec": "spec/PQ-COSIGNATURE.md §9",
        "domain": "rand-bridge-pq-cosign-3",
        "layout": "domain (23 bytes ASCII) ‖ genesis (32) ‖ rand_chain_id (u64 BE) ‖ mu (32): 95 bytes",
        "scheme": base["scheme"],
        "genesis": hex::encode(GENESIS),
        "genesis_note": "a fixed fake genesis hash: 32 bytes of 0x22",
        "rand_chain_id": CHAIN_ID,
        "quorum": base["quorum"],
        "pq_guardians": base["pq_guardians"],
        "bodies": bodies,
        "cases": cases,
    });
    serde_json::to_string_pretty(&file).unwrap() + "\n"
}

#[test]
fn genesis_vectors_file_rederives_byte_for_byte() {
    let rendered = render();
    if std::env::var_os("RAND_WRITE_PQ_GENESIS_VECTORS").is_some() {
        std::fs::write(OUT, &rendered).unwrap();
    }
    let on_disk = std::fs::read_to_string(OUT).expect("vectors/pq-cosignatures-genesis.json");
    assert!(
        on_disk == rendered,
        "vectors/pq-cosignatures-genesis.json is not what this test renders; regenerate with \
         RAND_WRITE_PQ_GENESIS_VECTORS=1 and review the diff"
    );
}

fn list(v: &Value) -> Vec<PqSignature> {
    serde_json::from_value(v.clone()).unwrap()
}

/// The daemons' own builders and checks against the file's hand-written bytes.
#[test]
fn library_matches_the_genesis_vectors() {
    let f = read(OUT);
    let keys = keys(&f);
    let guardians: Vec<Vec<u8>> = keys.iter().map(PqKey::public_key).collect();
    for (g, k) in f["pq_guardians"].as_array().unwrap().iter().zip(&guardians) {
        assert_eq!(g["public_key"].as_str().unwrap(), hex::encode(k));
    }
    let genesis = word(&f["genesis"]);
    assert_eq!(genesis, GENESIS);
    let chain_id = f["rand_chain_id"].as_u64().unwrap();
    for body in f["bodies"].as_array().unwrap() {
        let mu = word(&body["mu"]);
        let m = pq::message_bound(&genesis, chain_id, &mu);
        assert_eq!(m.len(), 95);
        assert_eq!(hex::encode(&m), body["message"].as_str().unwrap());
        assert_eq!(hex::encode(pq::message(chain_id, &mu)), body["message_chain_id_form"].as_str().unwrap());
        for s in list(&body["pq_signatures"]) {
            assert_eq!(hex::encode(keys[usize::from(s.index)].sign_bound(&genesis, chain_id, &mu)), s.signature);
        }
        assert_eq!(pq::check_bound(&list(&body["pq_signatures"]), &guardians, &genesis, chain_id, &mu), Ok(()));
    }
    for case in f["cases"].as_array().unwrap() {
        let mu = word(&case["mu"]);
        let genesis = word(&case["genesis"]);
        let chain_id = case["rand_chain_id"].as_u64().unwrap();
        let l = list(&case["pq_signatures"]);
        let verdict = match case["form"].as_str().unwrap() {
            "genesis_bound" => pq::check_bound(&l, &guardians, &genesis, chain_id, &mu),
            "chain_id" => pq::check(&l, &guardians, chain_id, &mu),
            other => panic!("unknown form {other}"),
        };
        let expected = match case["expect"].as_str().unwrap() {
            "ok" => Ok(()),
            "PqNoQuorum" => Err(PqError::PqNoQuorum),
            "PqBadSignature" => Err(PqError::PqBadSignature),
            other => panic!("unknown verdict {other}"),
        };
        assert_eq!(verdict, expected, "{}", case["name"]);
    }
}

// ---- the guardian's rule, end to end through sign_one -----------------------

struct Fixture {
    emitters: Emitters,
    deposit: Observed,
    guardian_keys: Vec<GuardianKey>,
    pq_seeds: Vec<String>,
}

fn fixture() -> Fixture {
    let att = read(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/attestations.json"));
    let unhex = |v: &Value| hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let emitters = Emitters {
        rand: unhex(&att["rand_emitter"]).try_into().unwrap(),
        endpoints: att["emitters"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(c, e)| (c.parse().unwrap(), unhex(e).try_into().unwrap()))
            .collect(),
    };
    let v = att["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "transfer_eth_usdt_6dp_ok")
        .unwrap();
    let deposit = Observed::new(Attestation::body_bytes(&unhex(&v["attestation"])).unwrap().to_vec()).unwrap();
    let base = m1_file();
    Fixture {
        emitters,
        deposit,
        guardian_keys: att["guardians"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| GuardianKey::from_hex(g["secret"].as_str().unwrap()).unwrap())
            .collect(),
        pq_seeds: base["pq_guardians"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["seed"].as_str().unwrap().to_string())
            .collect(),
    }
}

fn schedule(bound_from: Option<u64>, head: u64) -> CosignSchedule {
    CosignSchedule {
        genesis: GENESIS,
        bound_from,
        head,
        fresh: true,
    }
}

/// Signs the fixture's deposit as guardian `i` under `schedule`; returns the stored record.
fn sign_as(fx: &Fixture, i: usize, schedule: Option<CosignSchedule>) -> (SignedMessage, String) {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let mut pq = PqSigner::new(PqKey::from_seed_hex(&fx.pq_seeds[i]).unwrap(), CHAIN_ID);
    pq.schedule = schedule;
    assert!(sign_one(&store, &fx.guardian_keys[i], Some(&pq), &fx.emitters, &fx.deposit).unwrap());
    let record: SignedMessage = store
        .read_message(SIGNED, fx.deposit.emitter_chain, fx.deposit.sequence)
        .unwrap()
        .unwrap();
    let file = std::fs::read_dir(tmp.path().join(SIGNED).join(fx.deposit.emitter_chain.to_string()))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    (record, std::fs::read_to_string(file).unwrap())
}

#[test]
fn guardian_with_no_switch_scheduled_signs_m1_only_and_byte_identically() {
    let fx = fixture();
    let pk = PqKey::from_seed_hex(&fx.pq_seeds[0]).unwrap().public_key();
    let (never_read, text_never) = sign_as(&fx, 0, None);
    let (unscheduled, text_unscheduled) = sign_as(&fx, 0, Some(schedule(None, 123)));
    assert_eq!(never_read, unscheduled);
    assert_eq!(text_never, text_unscheduled, "the stored record is byte-identical");
    assert!(unscheduled.pq_signature_bound.is_none());
    assert!(!text_unscheduled.contains("pq_signature_bound"), "the new field is not written");
    let m1 = hex::decode(unscheduled.pq_signature.unwrap()).unwrap();
    assert!(pq::verify(&pk, CHAIN_ID, &fx.deposit.digest, &m1));

    // The record as a build before this one wrote it, field for field.
    let old = json!({
        "message": serde_json::to_value(&fx.deposit).unwrap(),
        "guardian": hex::encode(fx.guardian_keys[0].address()),
        "signature": serde_json::to_value(&never_read.signature).unwrap(),
        "pq_signature": hex::encode(&m1),
    });
    let parsed: SignedMessage = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(parsed.pq_signature_bound, None);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), old, "re-serialised without the new field");
}

#[test]
fn guardian_signs_both_forms_from_the_schedule_until_the_switch_plus_grace() {
    let fx = fixture();
    let pk = PqKey::from_seed_hex(&fx.pq_seeds[1]).unwrap().public_key();
    let h = 2_000_000;
    for head in [0, h - 1, h, h + GENESIS_BOUND_GRACE - 1] {
        let (r, text) = sign_as(&fx, 1, Some(schedule(Some(h), head)));
        let m1 = hex::decode(r.pq_signature.expect("M1 in the window")).unwrap();
        let m3 = hex::decode(r.pq_signature_bound.expect("M3 in the window")).unwrap();
        assert!(pq::verify(&pk, CHAIN_ID, &fx.deposit.digest, &m1), "head {head}");
        assert!(pq::verify_bound(&pk, &GENESIS, CHAIN_ID, &fx.deposit.digest, &m3), "head {head}");
        assert!(!pq::verify(&pk, CHAIN_ID, &fx.deposit.digest, &m3));
        assert!(text.contains("\"pq_signature_bound\""));
    }
    // A stale reading (the RPC went down) with a switch known: both, whatever the last head.
    let mut stale = schedule(Some(h), h + 3 * GENESIS_BOUND_GRACE);
    stale.fresh = false;
    let (r, _) = sign_as(&fx, 1, Some(stale));
    assert!(r.pq_signature.is_some() && r.pq_signature_bound.is_some());
}

#[test]
fn guardian_signs_m3_only_from_the_switch_plus_grace() {
    let fx = fixture();
    let pk = PqKey::from_seed_hex(&fx.pq_seeds[2]).unwrap().public_key();
    let h = 2_000_000;
    let (r, _) = sign_as(&fx, 2, Some(schedule(Some(h), h + GENESIS_BOUND_GRACE)));
    assert!(r.pq_signature.is_none(), "M1 is no longer produced");
    let m3 = hex::decode(r.pq_signature_bound.unwrap()).unwrap();
    assert!(pq::verify_bound(&pk, &GENESIS, CHAIN_ID, &fx.deposit.digest, &m3));
}

#[test]
fn update_schedule_keeps_the_last_reading_stale_when_the_node_is_down() {
    let mut pq = PqSigner::new(PqKey::from_seed_hex(&"01".repeat(32)).unwrap(), CHAIN_ID);
    pq.update_schedule(Err(anyhow::anyhow!("down")));
    assert_eq!(pq.schedule, None, "nothing known: M1 only");
    assert_eq!(pq.forms(), pq::Forms { chain_id: true, genesis_bound: false });
    pq.update_schedule(Ok(schedule(Some(10), 10 + GENESIS_BOUND_GRACE)));
    assert_eq!(pq.forms(), pq::Forms { chain_id: false, genesis_bound: true });
    pq.update_schedule(Err(anyhow::anyhow!("down")));
    assert_eq!(pq.schedule.map(|s| s.fresh), Some(false));
    assert_eq!(pq.forms(), pq::Forms { chain_id: true, genesis_bound: true });
    pq.update_schedule(Ok(schedule(Some(10), 10 + GENESIS_BOUND_GRACE)));
    assert_eq!(pq.forms(), pq::Forms { chain_id: false, genesis_bound: true });
}

// ---- the relayer's choice ---------------------------------------------------

#[test]
fn relayer_assembles_m1_below_the_switch_and_m3_from_it() {
    let fx = fixture();
    let h = 2_000_000;
    // Six guardians in the both-forms window.
    let collected: Vec<Collected> = (0..6)
        .map(|i| {
            let (r, _) = sign_as(&fx, i, Some(schedule(Some(h), h - 10)));
            Collected {
                address: fx.guardian_keys[i].address(),
                signature: r.signature,
                pq_signature: r.pq_signature.map(|s| hex::decode(s).unwrap()),
                pq_signature_bound: r.pq_signature_bound.map(|s| hex::decode(s).unwrap()),
            }
        })
        .collect();
    let pq_keys: Vec<Vec<u8>> = fx
        .pq_seeds
        .iter()
        .map(|s| PqKey::from_seed_hex(s).unwrap().public_key())
        .collect();
    let set_at = |head: u64| GuardianSet {
        index: 0,
        keys: fx.guardian_keys.iter().map(GuardianKey::address).collect(),
        pq_keys: pq_keys.clone(),
        rand_chain_id: Some(CHAIN_ID),
        cosign: Some(schedule(Some(h), head)),
    };
    let mu = &fx.deposit.digest;

    // head + 1 = H - 1: the next block is judged under M1.
    let below = set_at(h - 2);
    assert_eq!(below.pq_form(), Form::ChainId);
    let q = assemble_pq(&fx.deposit, &below, &collected).unwrap();
    assert_eq!(pq::check(&q, &pq_keys, CHAIN_ID, mu), Ok(()));
    assert_eq!(pq::check_bound(&q, &pq_keys, &GENESIS, CHAIN_ID, mu), Err(PqError::PqBadSignature));
    assert_eq!(below.pq_fallback(), Some(Form::GenesisBound));

    // head + 1 = H: the next block is judged under M3.
    let at = set_at(h - 1);
    assert_eq!(at.pq_form(), Form::GenesisBound);
    let q = assemble_pq(&fx.deposit, &at, &collected).unwrap();
    assert_eq!(pq::check_bound(&q, &pq_keys, &GENESIS, CHAIN_ID, mu), Ok(()));
    assert_eq!(pq::check(&q, &pq_keys, CHAIN_ID, mu), Err(PqError::PqBadSignature));
    assert_eq!(at.pq_fallback(), Some(Form::ChainId));
    // The fallback quorum is there for the retry.
    let other = assemble_pq_as(&fx.deposit, &at, &collected, Form::ChainId).unwrap();
    assert_eq!(pq::check(&other, &pq_keys, CHAIN_ID, mu), Ok(()));

    // Guardians that have not upgraded serve M1 only: no M3 quorum, so no submission of one.
    let old: Vec<Collected> = collected
        .iter()
        .map(|c| Collected {
            pq_signature_bound: None,
            address: c.address,
            signature: c.signature.clone(),
            pq_signature: c.pq_signature.clone(),
        })
        .collect();
    assert!(assemble_pq(&fx.deposit, &at, &old).is_none());

    // No switch scheduled (or a set not read from a node): M1, and no fallback.
    let unscheduled = GuardianSet { cosign: Some(schedule(None, h)), ..set_at(h) };
    assert_eq!(unscheduled.pq_form(), Form::ChainId);
    assert_eq!(unscheduled.pq_fallback(), None);
    let unread = GuardianSet { cosign: None, ..set_at(h) };
    assert_eq!(unread.pq_form(), Form::ChainId);
    assert!(assemble_pq_as(&fx.deposit, &unread, &collected, Form::GenesisBound).is_none());
}

#[test]
fn the_nodes_pq_signature_refusal_is_recognised() {
    assert!(is_pq_bad_signature(&anyhow::anyhow!(
        "rand bridge-mint failed: Error: bridge: PQ co-signature 0 does not verify"
    )));
    assert!(is_pq_bad_signature(&anyhow::anyhow!("rejected: PqBadSignature {{ index: 3 }}")));
    assert!(!is_pq_bad_signature(&anyhow::anyhow!("rand bridge-mint failed: PqNoQuorum")));
    assert!(!is_pq_bad_signature(&anyhow::anyhow!("rand bridge-mint failed: insufficient fee")));
}

// ---- what the node serves ---------------------------------------------------

/// A Rand node serving `bridge_state` (merged into an enabled bridge) and head `head`.
fn node(extra: Value, head: u64) -> common::Fake {
    common::rpc(move |method, _| match method {
        "rand_chainId" => Some(Ok(json!(CHAIN_ID))),
        "rand_getGenesisHash" => Some(Ok(json!(hex::encode(GENESIS)))),
        "rand_getHead" => Some(Ok(json!({ "height": head, "hash": "00", "view": 1 }))),
        "rand_getBridgeState" => {
            let mut v = json!({
                "enabled": true,
                "guardian_set_index": 0,
                "guardians": [],
                "burn_sequence": 0,
                "pq_guardians": [],
            });
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            Some(Ok(v))
        }
        _ => None,
    })
}

#[tokio::test]
async fn the_schedule_is_read_from_rand_get_bridge_state_and_rand_get_head() {
    use bridge_daemons::rpc::JsonRpc;
    use bridge_daemons::sources::rand::{bridge_state, cosign_schedule};
    let g = hex::encode(GENESIS);

    // An older node: neither field. Not scheduled; the genesis is the configured one.
    let old = node(json!({}), 7);
    let rpc = JsonRpc::new(&old.url);
    let state = bridge_state(&rpc).await.unwrap().unwrap();
    assert_eq!((state.genesis_hash, state.pq_cosign_genesis_bound_from), (None, None));
    assert_eq!(
        cosign_schedule(&rpc, Some(CHAIN_ID), Some(GENESIS)).await.unwrap(),
        schedule(None, 7)
    );
    // Nothing configured: the node's rand_getGenesisHash.
    assert_eq!(cosign_schedule(&rpc, None, None).await.unwrap().genesis, GENESIS);

    // Not scheduled on this chain: null.
    let unscheduled = node(json!({ "genesis_hash": g, "pq_cosign_genesis_bound_from": null }), 8);
    let rpc = JsonRpc::new(&unscheduled.url);
    assert_eq!(
        cosign_schedule(&rpc, Some(CHAIN_ID), Some(GENESIS)).await.unwrap(),
        schedule(None, 8)
    );

    // Scheduled.
    let scheduled = node(json!({ "genesis_hash": g, "pq_cosign_genesis_bound_from": 1_500_000 }), 9);
    let rpc = JsonRpc::new(&scheduled.url);
    let state = bridge_state(&rpc).await.unwrap().unwrap();
    assert_eq!(state.genesis_hash, Some(GENESIS));
    assert_eq!(state.pq_cosign_genesis_bound_from, Some(1_500_000));
    assert_eq!(
        cosign_schedule(&rpc, Some(CHAIN_ID), Some(GENESIS)).await.unwrap(),
        schedule(Some(1_500_000), 9)
    );

    // Another chain id or another genesis than configured: refused, never used.
    let e = cosign_schedule(&rpc, Some(CHAIN_ID + 1), Some(GENESIS)).await.unwrap_err();
    assert!(format!("{e:#}").contains("serves chain 99"), "{e:#}");
    let e = cosign_schedule(&rpc, Some(CHAIN_ID), Some(OTHER_GENESIS)).await.unwrap_err();
    assert!(format!("{e:#}").contains("serves genesis_hash"), "{e:#}");

    // A height that is not a number is an error, not "not scheduled".
    let garbled = node(json!({ "genesis_hash": g, "pq_cosign_genesis_bound_from": "soon" }), 9);
    assert!(bridge_state(&JsonRpc::new(&garbled.url)).await.is_err());
    assert!(cosign_schedule(&JsonRpc::new(&garbled.url), Some(CHAIN_ID), Some(GENESIS)).await.is_err());
}
