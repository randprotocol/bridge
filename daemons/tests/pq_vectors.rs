//! `vectors/pq-cosignatures.json` against the daemons' PQ code: the same file
//! the fullnode tests its ledger rules against (`spec/PQ-COSIGNATURE.md` §7).

use bridge_daemons::pq::{self, PqError, PqKey, PqSignature};
use serde_json::Value;

fn file() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/pq-cosignatures.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("pq vectors")).expect("json")
}

fn mu(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn list(v: &Value) -> Vec<PqSignature> {
    serde_json::from_value(v.clone()).expect("pq_signatures")
}

fn guardians(f: &Value) -> Vec<Vec<u8>> {
    f["pq_guardians"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| hex::decode(g["public_key"].as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn keys_and_signatures_reproduce_byte_for_byte() {
    let f = file();
    let chain_id = f["rand_chain_id"].as_u64().unwrap();
    let keys: Vec<PqKey> = f["pq_guardians"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| PqKey::from_seed_hex(g["seed"].as_str().unwrap()).unwrap())
        .collect();
    for (key, g) in keys.iter().zip(f["pq_guardians"].as_array().unwrap()) {
        assert_eq!(
            hex::encode(key.public_key()),
            g["public_key"].as_str().unwrap()
        );
        assert_eq!(key.public_key().len(), pq::PUBLIC_KEY_LEN);
    }
    for body in f["bodies"].as_array().unwrap() {
        let mu = mu(&body["mu"]);
        assert_eq!(
            hex::encode(pq::message(chain_id, &mu)),
            body["message"].as_str().unwrap()
        );
        for s in list(&body["pq_signatures"]) {
            let signed = keys[usize::from(s.index)].sign(chain_id, &mu);
            assert_eq!(
                hex::encode(&signed),
                s.signature,
                "{} index {}",
                body["attestation_vector"],
                s.index
            );
        }
    }
}

#[test]
fn every_case_gets_the_ledgers_verdict() {
    let f = file();
    let guardians = guardians(&f);
    for case in f["cases"].as_array().unwrap() {
        let verdict = pq::check(
            &list(&case["pq_signatures"]),
            &guardians,
            case["rand_chain_id"].as_u64().unwrap(),
            &mu(&case["mu"]),
        );
        let expected = match case["expect"].as_str().unwrap() {
            "ok" => Ok(()),
            "PqNoQuorum" => Err(PqError::PqNoQuorum),
            "PqIndexOrder" => Err(PqError::PqIndexOrder),
            "PqIndexOutOfRange" => Err(PqError::PqIndexOutOfRange),
            "PqBadSignatureLength" => Err(PqError::PqBadSignatureLength),
            "PqBadSignature" => Err(PqError::PqBadSignature),
            other => panic!("unknown verdict {other}"),
        };
        assert_eq!(verdict, expected, "{}", case["name"]);
    }
}

#[test]
fn assembly_keeps_exactly_a_verified_quorum() {
    let f = file();
    let guardians = guardians(&f);
    let chain_id = f["rand_chain_id"].as_u64().unwrap();
    let body = &f["bodies"][0];
    let mu = mu(&body["mu"]);
    let all: Vec<(u8, Vec<u8>)> = list(&body["pq_signatures"])
        .into_iter()
        .map(|s| (s.index, hex::decode(s.signature).unwrap()))
        .collect();

    let quorum = pq::assemble(&all, &guardians, chain_id, &mu).expect("six make a quorum");
    assert_eq!(
        quorum.iter().map(|s| s.index).collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4]
    );
    assert_eq!(pq::check(&quorum, &guardians, chain_id, &mu), Ok(()));

    // A co-signature that does not verify is dropped, not submitted.
    let mut tampered = all.clone();
    tampered[1].1[10] ^= 1;
    let quorum = pq::assemble(&tampered, &guardians, chain_id, &mu).expect("five good ones remain");
    assert_eq!(
        quorum.iter().map(|s| s.index).collect::<Vec<_>>(),
        vec![0, 2, 3, 4, 5]
    );
    assert!(pq::assemble(&all[..4], &guardians, chain_id, &mu).is_none());
    // Under another chain id nothing verifies.
    assert!(pq::assemble(&all, &guardians, chain_id + 1, &mu).is_none());
}

/// Guardian to relayer, end to end: six guardians sign a deposit and a burn;
/// the deposit carries co-signatures, the burn does not; the relayer files
/// each co-signature under its guardian's ECDSA index and keeps a quorum.
#[test]
fn guardians_cosign_deposits_only_and_the_relayer_assembles_the_pq_quorum() {
    use bridge_codec::Attestation;
    use bridge_daemons::api::{Collected, SignedMessage, SIGNED};
    use bridge_daemons::crypto::GuardianKey;
    use bridge_daemons::guardian::{sign_one, PqSigner};
    use bridge_daemons::message::{Emitters, Observed};
    use bridge_daemons::relayer::{assemble_pq, GuardianSet};
    use bridge_daemons::store::Store;

    let f = file();
    let chain_id = f["rand_chain_id"].as_u64().unwrap();
    let att: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vectors/attestations.json"
        ))
        .unwrap(),
    )
    .unwrap();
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
    let body_of = |name: &str| {
        let v = att["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap();
        Observed::new(
            Attestation::body_bytes(&unhex(&v["attestation"]))
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    };
    let deposit = body_of("transfer_eth_usdt_6dp_ok");
    let burn = body_of("release_to_eth_ok");

    let tmp = tempfile::tempdir().unwrap();
    let mut collected = Vec::new();
    let mut keys = Vec::new();
    for (i, g) in att["guardians"].as_array().unwrap().iter().enumerate() {
        let key = GuardianKey::from_hex(g["secret"].as_str().unwrap()).unwrap();
        let pq = PqSigner {
            key: PqKey::from_seed_hex(f["pq_guardians"][i]["seed"].as_str().unwrap()).unwrap(),
            rand_chain_id: chain_id,
            schedule: None,
        };
        let store = Store::open(&tmp.path().join(i.to_string())).unwrap();
        assert!(sign_one(&store, &key, Some(&pq), &emitters, &deposit).unwrap());
        assert!(sign_one(&store, &key, Some(&pq), &emitters, &burn).unwrap());

        let d: SignedMessage = store
            .read_message(SIGNED, deposit.emitter_chain, deposit.sequence)
            .unwrap()
            .unwrap();
        let b: SignedMessage = store
            .read_message(SIGNED, burn.emitter_chain, burn.sequence)
            .unwrap()
            .unwrap();
        assert!(b.pq_signature.is_none(), "a release stays classical");
        let pq_signature = hex::decode(d.pq_signature.expect("a deposit is co-signed")).unwrap();
        assert_eq!(pq_signature.len(), pq::SIGNATURE_LEN);
        collected.push(Collected {
            address: key.address(),
            signature: d.signature,
            pq_signature: Some(pq_signature),
            pq_signature_bound: None,
        });
        keys.push(key.address());
    }

    let set = GuardianSet {
        index: 0,
        keys,
        pq_keys: guardians(&f),
        rand_chain_id: Some(chain_id),
        cosign: None,
    };
    let quorum = assemble_pq(&deposit, &set, &collected).expect("a PQ quorum");
    assert_eq!(quorum.len(), 5);
    assert_eq!(
        pq::check(&quorum, &set.pq_keys, chain_id, &deposit.digest),
        Ok(())
    );
    // What the wallet will read from `--pq @file`.
    let json = serde_json::to_string(&quorum).unwrap();
    assert!(json.starts_with("[{\"index\":0,\"signature\":\""));
    // The PQ set need not be aligned with the ECDSA set (chain 14 starts with
    // `guardians` at set 0 and `pq_guardians` owned by set 1's operators):
    // each co-signature is filed under the PQ key it verifies with.
    let mut misaligned = GuardianSet {
        index: 0,
        keys: set.keys.clone(),
        pq_keys: set.pq_keys.clone(),
        rand_chain_id: Some(chain_id),
        cosign: None,
    };
    misaligned.keys.reverse();
    let quorum = assemble_pq(&deposit, &misaligned, &collected).expect("still a PQ quorum");
    assert_eq!(
        pq::check(&quorum, &misaligned.pq_keys, chain_id, &deposit.digest),
        Ok(())
    );
    let strangers = GuardianSet {
        index: 0,
        keys: vec![[9u8; 20]; 6],
        pq_keys: set.pq_keys.clone(),
        rand_chain_id: Some(chain_id),
        cosign: None,
    };
    assert!(
        assemble_pq(&deposit, &strangers, &collected).is_some(),
        "ECDSA membership is the attestation's business, not the PQ quorum's"
    );

    // One guardian short of five co-signatures: no quorum, nothing submitted.
    assert!(assemble_pq(&deposit, &set, &collected[..4]).is_none());
}

/// The governance layouts, against the generator's hand-written bytes.
#[test]
fn governance_messages_and_quorums_match_the_vectors() {
    use bridge_daemons::pq_gov::{self, Backing};
    let f = file();
    let chain_id = f["rand_chain_id"].as_u64().unwrap();
    let guardians = guardians(&f);
    let keys: Vec<PqKey> = f["pq_guardians"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| PqKey::from_seed_hex(g["seed"].as_str().unwrap()).unwrap())
        .collect();
    let g = &f["governance"];
    let word = |v: &Value| -> [u8; 32] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let backing = |v: &Value| Backing {
        chain: v["chain"].as_u64().unwrap() as u16,
        token: word(&v["token"]),
        decimals: v["decimals"].as_u64().unwrap() as u8,
    };

    let r = &g["register"];
    let register = pq_gov::register_message(
        chain_id,
        r["list_nonce"].as_u64().unwrap(),
        r["name"].as_str().unwrap(),
        r["symbol"].as_str().unwrap(),
        &word(&r["salt"]),
        &backing(r),
    )
    .unwrap();
    let l = &g["list"];
    let list = pq_gov::list_message(
        chain_id,
        l["list_nonce"].as_u64().unwrap(),
        l["token_index"].as_u64().unwrap() as u32,
        &backing(l),
    );
    let unpause = pq_gov::unpause_message(chain_id, g["unpause"]["pause_nonce"].as_u64().unwrap());
    let pause = pq_gov::pause_message(chain_id, g["pause"]["pause_nonce"].as_u64().unwrap());

    for (name, message) in [
        ("register", &register),
        ("list", &list),
        ("unpause", &unpause),
        ("pause", &pause),
    ] {
        assert_eq!(
            hex::encode(message),
            g[name]["message"].as_str().unwrap(),
            "{name} layout"
        );
    }
    assert_eq!(list.len(), 21 + 8 + 8 + 39, "the list tail is 39 bytes");

    for (name, message) in [
        ("register", &register),
        ("list", &list),
        ("unpause", &unpause),
    ] {
        let quorum = pq_gov::sign_quorum(message, &guardians, &keys).unwrap();
        assert_eq!(
            quorum,
            super_list(&g[name]["pq_signatures"]),
            "{name} quorum"
        );
        assert_eq!(pq::check_raw(&quorum, &guardians, message), Ok(()));
        // A quorum for one message authorises no other.
        assert_eq!(
            pq::check_raw(&quorum, &guardians, &pause),
            Err(PqError::PqBadSignature)
        );
    }
    // Four of six is refused; so is a stranger's seed.
    assert!(pq_gov::sign_quorum(&list, &guardians, &keys[..4]).is_err());
    assert!(pq_gov::sign_quorum(
        &list,
        &guardians,
        &[PqKey::from_seed_hex(&"77".repeat(32)).unwrap()]
    )
    .is_err());

    // The pause key signs the pause message, and only that.
    let pause_key = PqKey::from_seed_hex(g["pause"]["pause_key_seed"].as_str().unwrap()).unwrap();
    assert_eq!(
        hex::encode(pause_key.public_key()),
        g["pause"]["pause_key"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(pause_key.sign_raw(&pause)),
        g["pause"]["signature"].as_str().unwrap()
    );
    assert!(
        !pq::verify_raw(
            &pause_key.public_key(),
            &unpause,
            &pause_key.sign_raw(&pause)
        ),
        "a pause signature cannot unpause"
    );
}

/// The genesis-bound governance layouts (spec §8, BRG-901) for chain 21 at its real genesis
/// hash, against the generator's hand-written bytes: the `_in` builders under
/// `BindingDomain::Genesis`, and the quorums and the pause signature over them.
#[test]
fn genesis_bound_governance_messages_match_the_chain_21_vectors() {
    use bridge_daemons::pq_gov::{self, Backing, BindingDomain};
    let f = file();
    let guardians = guardians(&f);
    let keys: Vec<PqKey> = f["pq_guardians"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| PqKey::from_seed_hex(g["seed"].as_str().unwrap()).unwrap())
        .collect();
    let g = &f["governance_v2"];
    let chain_id = g["rand_chain_id"].as_u64().unwrap();
    assert_eq!(chain_id, 21);
    assert_eq!(g["binding_domain"], 1);
    let word = |v: &Value| -> [u8; 32] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let genesis = word(&g["genesis"]);
    assert_eq!(
        hex::encode(genesis),
        "ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a",
        "chain 21's genesis (fullnode deploy/cut-records/chain21.record)"
    );
    let domain = pq_gov::binding_domain_for(chain_id, Some(genesis)).unwrap();
    assert_eq!(domain, BindingDomain::Genesis(genesis));
    let backing = |v: &Value| Backing {
        chain: v["chain"].as_u64().unwrap() as u16,
        token: word(&v["token"]),
        decimals: v["decimals"].as_u64().unwrap() as u8,
    };

    let r = &g["register"];
    let register = pq_gov::register_message_in(
        &domain,
        chain_id,
        r["list_nonce"].as_u64().unwrap(),
        r["name"].as_str().unwrap(),
        r["symbol"].as_str().unwrap(),
        &word(&r["salt"]),
        &backing(r),
    )
    .unwrap();
    let l = &g["list"];
    let list_m = pq_gov::list_message_in(
        &domain,
        chain_id,
        l["list_nonce"].as_u64().unwrap(),
        l["token_index"].as_u64().unwrap() as u32,
        &backing(l),
    );
    let unpause = pq_gov::unpause_message_in(
        &domain,
        chain_id,
        g["unpause"]["pause_nonce"].as_u64().unwrap(),
    );
    let pause = pq_gov::pause_message_in(
        &domain,
        chain_id,
        g["pause"]["pause_nonce"].as_u64().unwrap(),
    );

    for (name, message) in [
        ("register", &register),
        ("list", &list_m),
        ("unpause", &unpause),
        ("pause", &pause),
    ] {
        assert_eq!(
            hex::encode(message),
            g[name]["message"].as_str().unwrap(),
            "{name} layout"
        );
    }
    assert_eq!(
        list_m.len(),
        21 + 32 + 8 + 8 + 39,
        "the genesis adds 32 bytes to the list message"
    );

    // The same tails as the chain-id vectors: only the tag's digit and the genesis differ.
    let v1 = &f["governance"];
    for (name, tag) in [
        ("register", 25usize),
        ("list", 21),
        ("unpause", 24),
        ("pause", 19),
    ] {
        let v1_m = hex::decode(v1[name]["message"].as_str().unwrap()).unwrap();
        let v2_m = hex::decode(g[name]["message"].as_str().unwrap()).unwrap();
        assert_eq!(
            &v2_m[tag..tag + 32],
            &genesis,
            "{name}: the genesis follows the tag"
        );
        // Past the chain id (the vectors' chains differ: 99 against 21) the tails agree.
        assert_eq!(
            &v2_m[tag + 32 + 8..],
            &v1_m[tag + 8..],
            "{name}: the tail is the §8 tail"
        );
    }

    for (name, message) in [
        ("register", &register),
        ("list", &list_m),
        ("unpause", &unpause),
    ] {
        let quorum = pq_gov::sign_quorum(message, &guardians, &keys).unwrap();
        assert_eq!(
            quorum,
            super_list(&g[name]["pq_signatures"]),
            "{name} quorum"
        );
        assert_eq!(pq::check_raw(&quorum, &guardians, message), Ok(()));
        // A quorum for the chain-id form of the same message is not one for the genesis-bound form.
        let v1_m = hex::decode(v1[name]["message"].as_str().unwrap()).unwrap();
        assert_eq!(
            pq::check_raw(&quorum, &guardians, &v1_m),
            Err(PqError::PqBadSignature)
        );
    }

    let pause_key = PqKey::from_seed_hex(g["pause"]["pause_key_seed"].as_str().unwrap()).unwrap();
    assert_eq!(
        hex::encode(pause_key.sign_raw(&pause)),
        g["pause"]["signature"].as_str().unwrap()
    );
    assert!(
        !pq::verify_raw(
            &pause_key.public_key(),
            &pq_gov::pause_message(chain_id, g["pause"]["pause_nonce"].as_u64().unwrap()),
            &pause_key.sign_raw(&pause)
        ),
        "a genesis-bound pause signature is not a chain-id one"
    );
}

fn super_list(v: &Value) -> Vec<PqSignature> {
    list(v)
}
