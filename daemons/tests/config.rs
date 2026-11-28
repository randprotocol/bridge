use bridge_daemons::config::Config;

#[test]
fn the_example_config_parses_and_yields_an_emitter_per_chain() {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"));
    let config = Config::load(path).expect("config.example.toml");
    assert!(config.guardian.is_some() && config.relayer.is_some());
    let emitters = config.emitters().unwrap();
    let mut chains: Vec<u16> = emitters.endpoints.iter().map(|(c, _)| *c).collect();
    chains.sort_unstable();
    assert_eq!(chains, vec![2, 3, 4, 5]);
}

const MINIMAL: &str = r#"
data_dir = "./data"
[rand]
rpc = "http://127.0.0.1:8545"
emitter = "0000000000000000000000000000000000000000000000000000000000000000"
"#;

fn load(text: &str) -> anyhow::Result<Config> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.toml");
    std::fs::write(&path, text).unwrap();
    Config::load(&path)
}

#[test]
fn the_governance_policy_defaults_to_48h_and_2_signers() {
    let config = load(MINIMAL).unwrap();
    assert!(config.governance.is_none());
    let policy = config.governance_policy();
    assert_eq!(policy.min_delay_secs, 172_800);
    assert_eq!(policy.min_threshold, 2);
    assert_eq!(policy.solana_multisig, None);
    assert_eq!(policy.solana_vault_index, 0);

    let config = load(&format!("{MINIMAL}\n[governance]\nmin_threshold = 3\n")).unwrap();
    let policy = config.governance_policy();
    assert_eq!((policy.min_delay_secs, policy.min_threshold), (172_800, 3));
}

#[test]
fn the_governance_section_is_read_and_checked() {
    let config = load(&format!(
        "{MINIMAL}\n[governance]\nmin_delay_secs = 86400\nmin_threshold = 3\n\
         solana_multisig = \"5qprF75BYaQvgYq1dVUgAEkUczW5DhiuNn7ahiYu6FR6\"\nsolana_vault_index = 1\n"
    ))
    .unwrap();
    let policy = config.governance_policy();
    assert_eq!(policy.min_delay_secs, 86_400);
    assert_eq!(policy.min_threshold, 3);
    assert_eq!(
        policy.solana_multisig.as_deref(),
        Some("5qprF75BYaQvgYq1dVUgAEkUczW5DhiuNn7ahiYu6FR6")
    );
    assert_eq!(policy.solana_vault_index, 1);

    assert!(load(&format!(
        "{MINIMAL}\n[governance]\nsolana_multisig = \"not-base58-0OIl\"\n"
    ))
    .is_err());
    assert!(load(&format!("{MINIMAL}\n[governance]\nmin_threshold = 0\n")).is_err());
    assert!(
        load(&format!("{MINIMAL}\n[governance]\nmin_delay = 1\n")).is_err(),
        "unknown keys are refused"
    );
}

#[test]
fn the_mainnet_configs_still_parse() {
    for name in ["relayer", "guardian-1", "guardian-6", "guardian-7"] {
        let path = std::path::PathBuf::from(format!(
            "{}/mainnet/{name}.toml",
            env!("CARGO_MANIFEST_DIR")
        ));
        Config::load(&path).unwrap_or_else(|e| panic!("{name}: {e:#}"));
    }
}

#[test]
fn every_mainnet_guardian_watches_the_same_endpoints() {
    // A guardian that names a retired endpoint never sees a lock, and withholds its signature from
    // every transfer: the eight configs must agree with the relayer's on what each chain watches.
    let load_named = |name: &str| {
        let path = format!("{}/mainnet/{name}.toml", env!("CARGO_MANIFEST_DIR"));
        Config::load(std::path::Path::new(&path)).unwrap_or_else(|e| panic!("{name}: {e:#}"))
    };
    let watched = |c: &Config| {
        let evm: Vec<_> = c.evm.iter().map(|e| (e.chain, e.contract.to_lowercase(), e.start_block)).collect();
        (c.rand.emitter.clone(), c.rand.chain_id, evm, c.solana.as_ref().map(|s| s.program.clone()))
    };
    let relayer = watched(&load_named("relayer"));
    for i in 1..=8 {
        let name = format!("guardian-{i}");
        assert_eq!(watched(&load_named(&name)), relayer, "{name}");
    }
}

#[test]
fn the_governance_policy_has_floors() {
    // The deploy script refuses a delay under 24 h; the audit refuses a laxer policy.
    assert!(load(&format!("{MINIMAL}\n[governance]\nmin_delay_secs = 86399\n")).is_err());
    assert!(load(&format!("{MINIMAL}\n[governance]\nmin_delay_secs = 86400\n")).is_ok());
    assert!(load(&format!("{MINIMAL}\n[governance]\nmin_threshold = 1\n")).is_err());
}

#[test]
fn the_governance_section_names_the_timelock_and_admin_multisig_per_chain() {
    let config = load(&format!(
        "{MINIMAL}\n[governance]\n\
         timelock_deploy_block = {{ 2 = 26100000, 3 = 123000000, 4 = 86500000 }}\n\
         admin_multisig = {{ 2 = \"0x1111111111111111111111111111111111111111\", \
         3 = \"0x2222222222222222222222222222222222222222\", \
         4 = \"TAqq2i8KfYpACPUc9f5e2gAjdSgXqmPpkU\" }}\n"
    ))
    .unwrap();
    let policy = config.governance_policy();
    assert_eq!(policy.deploy_block(2), Some(26_100_000));
    assert_eq!(policy.deploy_block(4), Some(86_500_000));
    assert_eq!(policy.deploy_block(5), None);
    assert_eq!(policy.admin_multisig20(2).unwrap(), Some([0x11; 20]));
    // A Tron multisig may be given in its T… form.
    assert_eq!(
        policy.admin_multisig20(4).unwrap().map(hex::encode).as_deref(),
        Some("0992df85dcce77ded2c0387f1fa9cf98ac859700")
    );
    assert_eq!(config.governance_policy().admin_multisig20(5).unwrap(), None);
    // Unset, both tables are empty.
    let empty = load(MINIMAL).unwrap().governance_policy();
    assert_eq!((empty.deploy_block(2), empty.admin_multisig20(2).unwrap()), (None, None));

    for bad in [
        "timelock_deploy_block = { 7 = 1 }",
        "timelock_deploy_block = { eth = 1 }",
        "admin_multisig = { 2 = \"0x11\" }",
        "admin_multisig = { 2 = \"TAqq2i8KfYpACPUc9f5e2gAjdSgXqmPpkU\" }",
        "admin_multisig = { 4 = \"TAqq2i8KfYpACPUc9f5e2gAjdSgXqmPpkV\" }",
        "admin_multisig = { 6 = \"0x1111111111111111111111111111111111111111\" }",
    ] {
        assert!(
            load(&format!("{MINIMAL}\n[governance]\n{bad}\n")).is_err(),
            "{bad} must be refused"
        );
    }
}

const RELAYER: &str = "[relayer]\nguardians = [\"http://127.0.0.1:7071\"]\n";

/// monorepo #96: the relayer's floors, one fallback and one table per release destination.
#[test]
fn the_relayer_floors_default_to_zero_and_are_set_per_destination() {
    use bridge_daemons::config::Floors;
    let floors = |extra: &str| {
        load(&format!("{MINIMAL}\n{RELAYER}{extra}"))
            .unwrap()
            .relayer
            .unwrap()
            .floors()
            .unwrap()
    };
    // Nothing configured: everything is relayed, on every chain.
    let none = floors("");
    assert_eq!(none, Floors::default());
    for chain in 1..=5 {
        assert_eq!((none.relayer_fee(chain), none.amount(chain)), (0, 0), "chain {chain}");
    }

    // The single key alone is the floor everywhere it applies: releases, never a mint on Rand.
    let single = floors("min_relayer_fee = 7\nmin_release_amount = 9\n");
    assert_eq!(single.relayer_fee(1), 0);
    assert_eq!(single.amount(1), 0);
    for chain in 2..=5 {
        assert_eq!((single.relayer_fee(chain), single.amount(chain)), (7, 9), "chain {chain}");
    }

    // A chain's own entry wins, also when it is lower than the fallback or zero.
    let per_chain = floors(
        "min_relayer_fee = 7\nmin_relayer_fee_by_chain = { 2 = 100, 3 = 0 }\n\
         min_lock_amount = 50\nmin_release_amount = 9\nmin_release_amount_by_chain = { 5 = 3 }\n",
    );
    assert_eq!(
        [2, 3, 4, 5].map(|c| per_chain.relayer_fee(c)),
        [100, 0, 7, 7]
    );
    assert_eq!([1, 2, 3, 4, 5].map(|c| per_chain.amount(c)), [50, 9, 9, 9, 3]);
    assert_eq!(per_chain.relayer_fee(1), 0, "a mint pays no relayer fee on Rand");
}

#[test]
fn a_floor_table_takes_release_destinations_only() {
    for bad in [
        "min_relayer_fee_by_chain = { 1 = 5 }",
        "min_relayer_fee_by_chain = { 6 = 5 }",
        "min_relayer_fee_by_chain = { bsc = 5 }",
        "min_release_amount_by_chain = { 1 = 5 }",
        "min_release_amount_by_chain = { 0 = 5 }",
    ] {
        let err = load(&format!("{MINIMAL}\n{RELAYER}{bad}\n")).unwrap_err();
        assert!(format!("{err:#}").contains("is not a release destination"), "{bad}: {err:#}");
    }
    assert!(
        load(&format!("{MINIMAL}\n{RELAYER}min_relayer_fee_by_chain = {{ 2 = -1 }}\n")).is_err(),
        "a floor is unsigned"
    );
}

/// The mainnet relayer: every destination named, in attested 8-decimal units.
#[test]
fn the_mainnet_relayer_floors_are_what_the_clients_already_meet() {
    let path = std::path::PathBuf::from(format!("{}/mainnet/relayer.toml", env!("CARGO_MANIFEST_DIR")));
    let floors = Config::load(&path).unwrap().relayer.unwrap().floors().unwrap();
    for chain in 2..=5 {
        // Every official client attaches a relayer fee of 0 by default (monorepo #96): a floor
        // above it would leave their releases undelivered. Raise the clients first.
        assert_eq!(floors.relayer_fee(chain), 0, "chain {chain}");
        assert!(floors.min_relayer_fee_by_chain.contains_key(&chain), "chain {chain} is named");
        // 0.05 token, under the lock floor: a deposit at the lock floor can be withdrawn whole.
        assert_eq!(floors.amount(chain), 5_000_000, "chain {chain}");
        assert!(floors.amount(chain) < floors.min_lock_amount, "chain {chain}");
    }
    assert_eq!(floors.amount(1), 10_000_000, "0.10 token: the smallest lock minted");
}
