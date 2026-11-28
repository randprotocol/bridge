//! `rand-guardian` and `rand-relayer` run as the operator runs them: a TOML
//! file, keys in the environment, loopback fakes for every chain, SIGINT to
//! stop. Startup errors are checked without any fake at all.

mod common;

use std::path::Path;
use std::process::Command;

use bridge_daemons::api::{self, SignedMessage};
use bridge_daemons::crypto::{recover, GuardianKey};
use bridge_daemons::guardian;
use bridge_daemons::message::Observed;
use bridge_daemons::pq::PqKey;
use bridge_daemons::store::Store;
use common::*;
use serde_json::{json, Value};

const CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const REAL_ADDRESS: &str = include_str!("fixtures/rand-address.txt");
const REAL_HASH: &str = "58bbaf413a0a303a1740c286673f0ce74199c7b64d035a7a6772468bac66b972";

/// The guardian with the BR-601 mainnet guard overridden: these tests exercise the other startup
/// checks and the signing loop on one-provider configs. The guard itself is tested through
/// [`strict_guardian_cmd`].
fn guardian_cmd() -> Command {
    let mut c = strict_guardian_cmd();
    c.env("RAND_GUARDIAN_UNSAFE_SKIP_MAINNET_GUARDS", "1");
    c
}

/// The guardian as an operator runs it: no override of the mainnet guard (BR-601).
fn strict_guardian_cmd() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rand-guardian"));
    c.env_remove("GUARDIAN_KEY")
        .env_remove("GUARDIAN_PQ_SEED")
        .env_remove("RAND_BRIDGE_CONFIG")
        .env_remove("RAND_GUARDIAN_UNSAFE_SKIP_MAINNET_GUARDS");
    c
}

fn relayer_cmd() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rand-relayer"));
    c.env_remove("RELAYER_EVM_KEY")
        .env_remove("RELAYER_TRON_KEY")
        .env_remove("RAND_BRIDGE_CONFIG");
    c
}

fn write_config(dir: &Path, text: &str) -> std::path::PathBuf {
    let path = dir.join("config.toml");
    std::fs::write(&path, text).unwrap();
    path
}

fn run_failing(c: &mut Command, config: &Path) -> String {
    let o = c.arg("--config").arg(config).output().unwrap();
    assert!(!o.status.success(), "expected a failure");
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn base(dir: &Path, rand_rpc: &str, extra: &str) -> String {
    format!(
        "data_dir = {data:?}\npoll_secs = 1\n[rand]\nrpc = {rand_rpc:?}\nemitter = {emitter:?}\n{extra}\n",
        data = dir.join("data"),
        emitter = hex::encode(RAND_EMITTER),
    )
}

// ---- startup errors ------------------------------------------------------------

#[test]
fn both_daemons_refuse_a_missing_or_wrong_config() {
    let dir = tempfile::tempdir().unwrap();
    for cmd in [guardian_cmd as fn() -> Command, relayer_cmd] {
        let o = cmd().output().unwrap();
        assert_eq!(o.status.code(), Some(2), "--config is required");
        let text = run_failing(&mut cmd(), &dir.path().join("nope.toml"));
        assert!(
            text.contains("reading") && text.contains("nope.toml"),
            "{text}"
        );
        let bad = write_config(dir.path(), "data_dir = 3");
        assert!(run_failing(&mut cmd(), &bad).contains("parsing"));
        let unknown = write_config(
            dir.path(),
            &base(dir.path(), "http://127.0.0.1:1", "bogus = 1"),
        );
        assert!(run_failing(&mut cmd(), &unknown).contains("parsing"));
    }
}

#[test]
fn each_daemon_needs_its_own_section() {
    let dir = tempfile::tempdir().unwrap();
    let only_relayer = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            "[relayer]\nguardians = []",
        ),
    );
    assert!(run_failing(&mut guardian_cmd(), &only_relayer).contains("no [guardian] section"));
    let only_guardian = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            "[guardian]\nlisten = \"127.0.0.1:0\"",
        ),
    );
    assert!(run_failing(&mut relayer_cmd(), &only_guardian).contains("no [relayer] section"));
}

#[test]
fn the_config_env_var_names_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), "data_dir = 3");
    let o = guardian_cmd()
        .env("RAND_BRIDGE_CONFIG", &config)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("parsing"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn a_guardian_needs_a_valid_key_chain_id_and_listen_address() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            "[guardian]\nlisten = \"127.0.0.1:0\"",
        ),
    );
    assert!(run_failing(&mut guardian_cmd(), &config).contains("GUARDIAN_KEY is not set"));
    assert!(run_failing(guardian_cmd().env("GUARDIAN_KEY", "zz"), &config).contains("not hex"));
    assert!(
        run_failing(guardian_cmd().env("GUARDIAN_KEY", "00".repeat(32)), &config)
            .contains("not a valid scalar")
    );

    // A PQ seed without rand.chain_id cannot co-sign.
    let key = format!("{:064x}", 1);
    let seed = "07".repeat(32);
    let text = run_failing(
        guardian_cmd()
            .env("GUARDIAN_KEY", &key)
            .env("GUARDIAN_PQ_SEED", &seed),
        &config,
    );
    assert!(
        text.contains("rand.chain_id is required to co-sign"),
        "{text}"
    );
    // A bad seed.
    let with_id = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[guardian]\nlisten = \"127.0.0.1:0\"",
        ),
    );
    assert!(run_failing(
        guardian_cmd()
            .env("GUARDIAN_KEY", &key)
            .env("GUARDIAN_PQ_SEED", "0102"),
        &with_id
    )
    .contains("PQ seed must be 32 bytes"));
    // An address that cannot be bound.
    let bad_listen = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[guardian]\nlisten = \"999.1.1.1:1\"",
        ),
    );
    assert!(
        run_failing(guardian_cmd().env("GUARDIAN_KEY", &key), &bad_listen)
            .contains("binding 999.1.1.1:1")
    );

    // BR-1005: a guardian does not start without both rand.chain_id and rand.genesis_hash —
    // with a valid key and no PQ seed, before it opens its store or binds its port.
    for (extra, names) in [
        ("", "rand.chain_id is not set"),
        ("chain_id = 14\n", "rand.genesis_hash is not set"),
        ("genesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n", "rand.chain_id is not set"),
        ("chain_id = 14\ngenesis_hash = \"<the chain's genesis hash>\"\n", "rand.genesis_hash must be"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(
            dir.path(),
            &base(dir.path(), "http://127.0.0.1:1", &format!("{extra}[guardian]\nlisten = \"127.0.0.1:0\"")),
        );
        let text = run_failing(guardian_cmd().env("GUARDIAN_KEY", &key), &config);
        assert!(text.contains(names) && text.contains("BR-1005"), "{names}: {text}");
        assert!(!dir.path().join("data").exists(), "{names}: stopped before the store was opened");
    }
}

/// BR-1005, the running daemon: a guardian started on its chain keeps running when its node is
/// switched to another one, signs none of that chain's burns, and says so at error level.
#[test]
fn a_running_guardian_signs_no_burn_once_its_node_serves_another_chain() {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    let dir = tempfile::tempdir().unwrap();
    let burn = burn(0, 2, 50_000_000, 0);
    let served = std::sync::Arc::new(AtomicU64::new(14));
    let burns = std::sync::Arc::new(AtomicU64::new(0));
    let (chain, count, body) = (served.clone(), burns.clone(), burn.clone());
    let rand = rpc(move |m, _| match m {
        "rand_chainId" => Some(Ok(json!(chain.load(SeqCst)))),
        "rand_getGenesisHash" => Some(Ok(json!("ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a"))),
        "rand_getBridgeState" => Some(Ok(json!({
            "enabled": true, "guardian_set_index": 0, "guardians": [],
            "burn_sequence": count.load(SeqCst), "pq_guardians": [],
        }))),
        "rand_getBridgeBurn" => Some(Ok(json!({ "body_hex": hex::encode(&body.body), "digest": hex::encode(body.digest) }))),
        _ => None,
    });
    let launch = |port: u16| {
        let config = write_config(
            dir.path(),
            &base(
                dir.path(),
                &rand.url,
                &format!("chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[guardian]\nlisten = \"127.0.0.1:{port}\"\n"),
            ),
        );
        let mut cmd = guardian_cmd();
        cmd.arg("--config").arg(&config).env("GUARDIAN_KEY", format!("{:064x}", 1));
        cmd
    };
    let (daemon, _port) = start_daemon(dir.path(), launch);
    // The node is switched to chain 15, and that chain has a burn at sequence 0.
    served.store(15, SeqCst);
    burns.store(1, SeqCst);
    wait_until("the guardian says it is not signing", || {
        daemon.log().contains("NOT SIGNING FOR RAND") && daemon.log().contains("serves chain 15")
    });
    std::thread::sleep(std::time::Duration::from_millis(2500)); // two more rounds
    assert!(!dir.path().join("data/signed/1").exists(), "{}", daemon.log());
    // Switched back, the burn of its own chain is signed.
    served.store(14, SeqCst);
    wait_until("the burn signed", || dir.path().join(format!("data/signed/1/{:020}.json", 0)).exists());
    // The daemon listens for SIGINT only between rounds; let the round that signed finish.
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(daemon.stop().success());
}

#[test]
fn a_guardian_refuses_a_chain_id_the_node_contradicts() {
    let dir = tempfile::tempdir().unwrap();
    let node = rpc(|m, _| (m == "rand_chainId").then(|| Ok(json!(15))));
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &node.url,
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[guardian]\nlisten = \"127.0.0.1:0\"",
        ),
    );
    let text = run_failing(
        guardian_cmd()
            .env("GUARDIAN_KEY", format!("{:064x}", 1))
            .env("GUARDIAN_PQ_SEED", "07".repeat(32)),
        &config,
    );
    assert!(
        text.contains("rand.chain_id is 14 but the node at rand.rpc serves chain 15"),
        "{text}"
    );
}

#[test]
fn a_guardian_refuses_to_start_when_its_rand_node_does_not_answer() {
    let dir = tempfile::tempdir().unwrap();
    // A node that serves nothing, and no node at all: neither is skipped over (BR-401).
    let mute = rpc(|_, _| None);
    for (url, expect) in [
        (mute.url.as_str(), "rand_chainId"),
        ("http://127.0.0.1:1", "rand_chainId"),
    ] {
        let config = write_config(
            dir.path(),
            &base(
                dir.path(),
                url,
                "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[guardian]\nlisten = \"127.0.0.1:0\"",
            ),
        );
        let text = run_failing(
            guardian_cmd().env("GUARDIAN_KEY", format!("{:064x}", 1)),
            &config,
        );
        assert!(text.contains(expect), "{text}");
    }
    // Without a chain id a guardian no longer reaches the node at all (audit v14, BR-1005: it
    // used to start and compare nothing): it stops on its configuration.
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &mute.url,
            "[guardian]\nlisten = \"127.0.0.1:0\"",
        ),
    );
    let text = run_failing(
        guardian_cmd().env("GUARDIAN_KEY", format!("{:064x}", 1)),
        &config,
    );
    assert!(text.contains("rand.chain_id is not set"), "{text}");
}

#[test]
fn a_relayer_refuses_a_chain_id_the_node_contradicts_or_does_not_confirm() {
    let dir = tempfile::tempdir().unwrap();
    let node = rpc(|m, _| (m == "rand_chainId").then(|| Ok(json!(15))));
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &node.url,
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[relayer]\nguardians = []",
        ),
    );
    let text = run_failing(&mut relayer_cmd(), &config);
    assert!(
        text.contains("rand.chain_id is 14 but the node at rand.rpc serves chain 15"),
        "{text}"
    );
    let mute = rpc(|_, _| None);
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &mute.url,
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[relayer]\nguardians = []",
        ),
    );
    let text = run_failing(&mut relayer_cmd(), &config);
    assert!(text.contains("rand_chainId"), "{text}");
}

#[test]
fn a_rand_cursor_ahead_of_the_chain_stops_either_daemon_at_startup() {
    // The chain has one burn (burn_sequence 1); a cursor left over from another chain says 9.
    let burn = burn(0, 2, 50_000_000, 1_000_000);
    for (name, mut cmd, extra) in [
        (
            "guardian",
            guardian_cmd(),
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[guardian]\nlisten = \"127.0.0.1:0\"",
        ),
        (
            "relayer",
            relayer_cmd(),
            "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[relayer]\nguardians = []",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let rand = rand_node(vec![burn.clone()], 14, &[]);
        std::fs::create_dir_all(dir.path().join("data/cursors")).unwrap();
        std::fs::write(
            dir.path().join("data/cursors/rand.json"),
            r#"{"next_block": 0, "next_sequence": 9}"#,
        )
        .unwrap();
        let config = write_config(dir.path(), &base(dir.path(), &rand.url, extra));
        let text = run_failing(cmd.env("GUARDIAN_KEY", format!("{:064x}", 1)), &config);
        assert!(
            text.contains("ahead of the chain")
                && text.contains("next_sequence 9")
                && text.contains("burn_sequence 1"),
            "{name}: {text}"
        );
        // The cursor file is left as it was: an operator fixes it, the daemon does not.
        assert!(
            std::fs::read_to_string(dir.path().join("data/cursors/rand.json"))
                .unwrap()
                .contains("9")
        );
    }
}

#[test]
fn a_relayer_refuses_a_recipients_file_whose_hash_does_not_match() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("recipients.json");
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            &format!("[relayer]\nguardians = []\nrecipients_file = {file:?}"),
        ),
    );
    assert!(
        run_failing(&mut relayer_cmd(), &config).contains("reading"),
        "a missing file"
    );
    std::fs::write(&file, "nope").unwrap();
    assert!(run_failing(&mut relayer_cmd(), &config).contains("parsing"));
    std::fs::write(
        &file,
        json!({ "00".repeat(32): REAL_ADDRESS.trim() }).to_string(),
    )
    .unwrap();
    assert!(run_failing(&mut relayer_cmd(), &config).contains("is not the hash of its address"));
    std::fs::write(&file, json!({ "zz": REAL_ADDRESS.trim() }).to_string()).unwrap();
    assert!(!run_failing(&mut relayer_cmd(), &config).is_empty());
    std::fs::write(&file, json!({ REAL_HASH: "rand1nonsense" }).to_string()).unwrap();
    assert!(run_failing(&mut relayer_cmd(), &config).contains("decodes to"));
}

#[test]
fn a_relayer_cannot_bind_a_taken_registration_port() {
    let dir = tempfile::tempdir().unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap();
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            "http://127.0.0.1:1",
            &format!("[relayer]\nguardians = []\nlisten = \"{listen}\""),
        ),
    );
    assert!(run_failing(&mut relayer_cmd(), &config).contains(&format!("binding {listen}")));
}

// ---- the mainnet guard (BR-601) ------------------------------------------------

/// A guardian config on Rand chain `chain_id` (none: `""`) whose Rand node does not answer, with
/// every BR-601 control in place, less the ones named in `drop` ("rpcs", "peers", "limits",
/// and "finality": Ethereum read at a confirmation count, monorepo #95).
fn guard_config(dir: &Path, chain_id: &str, drop: &[&str]) -> std::path::PathBuf {
    let rand_rpcs = if drop.contains(&"rpcs") { "" } else { "rpcs = [\"http://127.0.0.1:2\"]\nrpc_quorum = 2\n" };
    let eth_rpcs = if drop.contains(&"rpcs") { "" } else { "rpcs = [\"http://127.0.0.1:4\"]\n" };
    let peers = if drop.contains(&"peers") { "" } else { "peers = [\"http://127.0.0.1:5\"]\n" };
    let limits = if drop.contains(&"limits") {
        ""
    } else {
        "[guardian.limits]\nper_transfer = 10000000000\nper_window = 100000000000\n"
    };
    // BR-1005: a guardian that names its chain names its genesis hash too.
    let chain_id = if chain_id.is_empty() {
        String::new()
    } else {
        format!("{chain_id}\ngenesis_hash = \"{}\"", "ca".repeat(32))
    };
    let finality = if drop.contains(&"finality") { "15" } else { "\"finalized\"" };
    write_config(
        dir,
        &format!(
            "data_dir = {data:?}\npoll_secs = 1\n[rand]\nrpc = \"http://127.0.0.1:1\"\n{rand_rpcs}{chain_id}\nemitter = {emitter:?}\n\n\
             [[evm]]\nname = \"ethereum\"\nchain = 2\nkind = \"evm\"\nrpc = \"http://127.0.0.1:3\"\n{eth_rpcs}contract = {CONTRACT:?}\nfinality = {finality}\n\n\
             [guardian]\nlisten = \"127.0.0.1:0\"\n{peers}\n{limits}",
            data = dir.join("data"),
            emitter = hex::encode(RAND_EMITTER),
        ),
    )
}

/// What the guardian printed, run to its first failure with a valid key.
fn failure(mut c: Command, config: &Path) -> String {
    run_failing(c.env("GUARDIAN_KEY", format!("{:064x}", 1)), config)
}

/// Refused by the guard: the node was never asked for its chain id.
fn refused(text: &str) -> bool {
    text.contains("BR-601") && text.contains("refusing to start") && !text.contains("rand_chainId")
}

/// Past the guard: the next startup check (the Rand node, which does not answer) stopped it.
fn past_the_guard(text: &str) -> bool {
    !text.contains("refusing to start") && text.contains("rand_chainId")
}

#[test]
fn a_guardian_on_a_public_chain_refuses_to_start_without_its_guards() {
    let dir = tempfile::tempdir().unwrap();
    let config = guard_config(dir.path(), "chain_id = 21", &["rpcs", "peers", "limits"]);
    let text = failure(strict_guardian_cmd(), &config);
    assert!(refused(&text), "{text}");
    for gap in ["rand: 1 provider", "evm.ethereum: 1 provider", "guardian.peers", "[guardian.limits]"] {
        assert!(text.contains(gap), "{gap} not named: {text}");
    }
    assert!(text.contains("--unsafe-skip-mainnet-guards"), "the override is named: {text}");
}

#[test]
fn each_missing_guard_alone_stops_a_public_chain_guardian() {
    for (drop, named) in [
        ("rpcs", "evm.ethereum: 1 provider"),
        ("peers", "guardian.peers"),
        ("limits", "[guardian.limits]"),
        // monorepo #95: a confirmation count on a chain that reports its own finality.
        ("finality", "evm.ethereum: finality = 15 (a confirmation count)"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let text = failure(strict_guardian_cmd(), &guard_config(dir.path(), "chain_id = 21", &[drop]));
        assert!(refused(&text) && text.contains(named), "{drop}: {text}");
    }
    // A config that names no chain is not exempt.
    let dir = tempfile::tempdir().unwrap();
    let text = failure(strict_guardian_cmd(), &guard_config(dir.path(), "", &["peers"]));
    assert!(refused(&text) && text.contains("guardian.peers"), "{text}");
    // An unset provider placeholder is a gap, named by its variable.
    let dir = tempfile::tempdir().unwrap();
    let config = guard_config(dir.path(), "chain_id = 21", &[]);
    let text = std::fs::read_to_string(&config).unwrap().replace("http://127.0.0.1:4", "${GUARDIAN_RPC_TEST_UNSET}");
    std::fs::write(&config, text).unwrap();
    let text = failure(strict_guardian_cmd(), &config);
    assert!(refused(&text) && text.contains("GUARDIAN_RPC_TEST_UNSET"), "{text}");
}

#[test]
fn a_fully_guarded_public_chain_guardian_and_a_devnet_guardian_start() {
    let dir = tempfile::tempdir().unwrap();
    let text = failure(strict_guardian_cmd(), &guard_config(dir.path(), "chain_id = 21", &[]));
    assert!(past_the_guard(&text), "{text}");
    // A devnet (chain ids under 14) is not held to the guard; the node check still applies.
    let text = failure(
        strict_guardian_cmd(),
        &guard_config(dir.path(), "chain_id = 7", &["rpcs", "peers", "limits", "finality"]),
    );
    assert!(past_the_guard(&text), "{text}");
}

#[test]
fn the_unsafe_override_starts_an_unguarded_guardian_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let config = guard_config(dir.path(), "chain_id = 21", &["rpcs", "peers", "limits"]);
    let mut flag = strict_guardian_cmd();
    flag.arg("--unsafe-skip-mainnet-guards");
    let mut env = strict_guardian_cmd();
    env.env("RAND_GUARDIAN_UNSAFE_SKIP_MAINNET_GUARDS", "1");
    for c in [flag, env] {
        let text = failure(c, &config);
        assert!(past_the_guard(&text), "{text}");
        assert!(text.contains("UNSAFE") && text.contains("guardian.peers"), "the gaps are logged: {text}");
    }
    // A false value is no override.
    for off in ["0", "false"] {
        let mut c = strict_guardian_cmd();
        c.env("RAND_GUARDIAN_UNSAFE_SKIP_MAINNET_GUARDS", off);
        let text = failure(c, &config);
        assert!(refused(&text), "{off}: {text}");
    }
}

#[test]
fn check_config_reports_the_gaps_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let bad = guard_config(dir.path(), "chain_id = 21", &["peers"]);
    let o = strict_guardian_cmd().arg("--config").arg(&bad).arg("--check-config").output().unwrap();
    let text = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && text.contains("BR-601") && text.contains("guardian.peers"), "{text}");
    // The override does not make a bad config pass the check.
    let o = guardian_cmd().arg("--config").arg(&bad).arg("--check-config").output().unwrap();
    assert!(!o.status.success());
    let dir = tempfile::tempdir().unwrap();
    let good = guard_config(dir.path(), "chain_id = 21", &[]);
    let o = strict_guardian_cmd().arg("--config").arg(&good).arg("--check-config").output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("config OK for Rand chain 21"));
}

#[test]
fn the_operator_commands_work_on_an_unguarded_config() {
    // Pausing is the emergency brake: it must not wait on the provider secrets or the guard.
    let dir = tempfile::tempdir().unwrap();
    let config = guard_config(dir.path(), "chain_id = 21", &["rpcs", "peers", "limits"]);
    let o = strict_guardian_cmd()
        .arg("--config")
        .arg(&config)
        .args(["--pause-signing", "drill"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = strict_guardian_cmd().arg("--config").arg(&config).arg("--resume-signing").output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

// ---- a guardian that runs ------------------------------------------------------

fn rand_node(burns: Vec<Observed>, chain_id: u64, guardians: &[GuardianKey]) -> Fake {
    let addresses: Vec<String> = guardians
        .iter()
        .map(|g| format!("0x{}", hex::encode(g.address())))
        .collect();
    rpc(move |m, p| match m {
        "rand_chainId" => Some(Ok(json!(chain_id))),
        "rand_getGenesisHash" => Some(Ok(json!("ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a"))),
        "rand_getBridgeState" => Some(Ok(json!({
            "enabled": true, "guardian_set_index": 0, "guardians": addresses,
            "burn_sequence": burns.len(), "pq_guardians": [],
        }))),
        "rand_getBridgeBurn" => {
            let b = &burns[p[0].as_u64().unwrap() as usize];
            Some(Ok(
                json!({ "body_hex": hex::encode(&b.body), "digest": hex::encode(b.digest) }),
            ))
        }
        _ => None,
    })
}

fn evm_node(logs: Vec<Value>, consumed: bool) -> Fake {
    rpc(move |m, p| {
        Some(Ok(match m {
            "eth_blockNumber" => json!("0x64"),
            "eth_getBlockByNumber" => {
                json!({ "number": "0x64", "timestamp": format!("0x{:x}", 1_800_000_000u64) })
            }
            "eth_getLogs" => Value::Array(logs.clone()),
            "eth_call" => {
                let _ = p;
                json!(format!("0x{:064x}", u8::from(consumed)))
            }
            _ => return None,
        }))
    })
}

fn eth_lock(sequence: u64, to: [u8; 32]) -> Observed {
    lock(2, word(CONTRACT), sequence, to)
}

fn status_of(url: &str) -> Option<u16> {
    get_json(url).map(|(s, _)| s)
}

fn json_of<T: serde::de::DeserializeOwned>(url: &str) -> T {
    serde_json::from_value(get_json(url).unwrap().1).unwrap()
}

#[test]
fn a_guardian_signs_what_it_watches_and_serves_it_until_interrupted() {
    let dir = tempfile::tempdir().unwrap();
    let deposit = eth_lock(0, [9; 32]);
    let burn = burn(0, 2, 50_000_000, 0);
    let key = GuardianKey::from_hex(&format!("{:064x}", 1)).unwrap();
    let eth = evm_node(vec![evm_log(CONTRACT, &deposit, 50)], false);
    let rand = rand_node(vec![burn.clone()], 14, &[]);
    // A Solana endpoint with no bridge account: warned about, never fatal.
    let sol = rpc(|m, _| (m == "getAccountInfo").then(|| Ok(json!({ "value": null }))));
    let launch = |port: u16| {
        let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &rand.url,
            &format!(
                "chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n\n[[evm]]\nname = \"eth\"\nchain = 2\nkind = \"evm\"\nrpc = {:?}\ncontract = {CONTRACT:?}\nfinality = 0\n\n\
                 [solana]\nrpc = {:?}\nprogram = \"11111111111111111111111111111111\"\n\n[guardian]\nlisten = \"127.0.0.1:{port}\"\n",
                eth.url, sol.url
            ),
        ),
    );
        // The Rand burn is only signed if the emitter matches: base() puts RAND_EMITTER in the config.
        let mut cmd = guardian_cmd();
        cmd.arg("--config")
            .arg(&config)
            .env("GUARDIAN_KEY", format!("{:064x}", 1))
            .env("GUARDIAN_PQ_SEED", "07".repeat(32));
        cmd
    };
    let (mut daemon, port) = start_daemon(dir.path(), launch);

    let origin = format!("http://127.0.0.1:{port}");
    wait_until("both messages signed", || {
        daemon.exited().is_none()
            && status_of(&format!("{origin}/v1/signature/2/0")) == Some(200)
            && status_of(&format!("{origin}/v1/signature/1/0")) == Some(200)
    });

    let health: api::Health = json_of(&format!("{origin}/v1/health"));
    assert_eq!(health.guardian, hex::encode(key.address()));

    // The lock was signed, ECDSA and (it is addressed to Rand) Dilithium2.
    let lock_sig: SignedMessage = json_of(&format!("{origin}/v1/signature/2/0"));
    assert_eq!(lock_sig.message, deposit);
    assert_eq!(
        recover(&deposit.digest, &lock_sig.signature).unwrap(),
        key.address()
    );
    let pq = PqKey::from_seed_hex(&"07".repeat(32)).unwrap();
    let co = hex::decode(lock_sig.pq_signature.expect("co-signed")).unwrap();
    assert!(bridge_daemons::pq::verify(
        &pq.public_key(),
        14,
        &deposit.digest,
        &co
    ));
    // The burn is released on Ethereum: classical only.
    let burn_sig: SignedMessage = json_of(&format!("{origin}/v1/signature/1/0"));
    assert!(burn_sig.pq_signature.is_none());

    // The cursors survived on disk, and the log says why Solana was skipped.
    let store = Store::open(&dir.path().join("data")).unwrap();
    assert_eq!(store.cursor("eth").unwrap().unwrap().next_sequence, 1);
    assert_eq!(store.cursor("rand").unwrap().unwrap().next_sequence, 1);
    wait_until("the Solana warning", || {
        daemon.log().contains("not initialized")
    });
    let log = daemon.log();
    assert!(log.contains("co-signing for Rand chain 14"), "{log}");
    assert!(
        !log.contains(&format!("{:064x}", 1)) && !log.contains(&"07".repeat(32)),
        "keys are never logged"
    );

    let status = daemon.stop();
    assert!(status.success(), "a clean exit on SIGINT");
}

#[test]
fn a_guardian_with_no_pq_seed_warns_and_signs_classically() {
    let dir = tempfile::tempdir().unwrap();
    let deposit = eth_lock(0, [9; 32]);
    let eth = evm_node(vec![evm_log(CONTRACT, &deposit, 50)], false);
    // A Rand node without a bridge: the source has nothing to offer and says so.
    let rand = rpc(|m, _| match m {
        "rand_getBridgeState" => Some(Ok(json!({ "enabled": false }))),
        "rand_chainId" => Some(Ok(json!(14))),
        "rand_getGenesisHash" => Some(Ok(json!("ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a"))),
        _ => None,
    });
    let launch = |port: u16| {
        let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &rand.url,
            &format!("chain_id = 14\ngenesis_hash = \"ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a\"\n[[evm]]\nname = \"eth\"\nchain = 2\nkind = \"evm\"\nrpc = {:?}\ncontract = {CONTRACT:?}\nfinality = \"latest\"\n\n[guardian]\nlisten = \"127.0.0.1:{port}\"\n", eth.url),
        ),
    );
        let mut cmd = guardian_cmd();
        cmd.arg("--config")
            .arg(&config)
            .env("GUARDIAN_KEY", format!("0x{:064x}", 1));
        cmd
    };
    let (mut daemon, port) = start_daemon(dir.path(), launch);
    let url = format!("http://127.0.0.1:{port}/v1/signature/2/0");
    wait_until("the lock signed", || {
        daemon.exited().is_none() && status_of(&url) == Some(200)
    });
    let signed: SignedMessage = json_of(&url);
    assert!(signed.pq_signature.is_none());
    wait_until("the warning", || {
        daemon.log().contains("GUARDIAN_PQ_SEED is not set")
    });
    assert!(daemon.stop().success());
}

// ---- a relayer that runs -------------------------------------------------------

/// Three guardian APIs (quorum of 3) with `messages` signed, served from this process.
struct Guardians {
    urls: Vec<String>,
    keys: Vec<GuardianKey>,
    _dirs: Vec<tempfile::TempDir>,
    _rt: tokio::runtime::Runtime,
}

fn guardians(messages: &[&Observed]) -> Guardians {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let keys = guardian_keys(3);
    let emitters = bridge_daemons::message::Emitters {
        rand: RAND_EMITTER,
        endpoints: vec![(2, word(CONTRACT))],
    };
    let (mut urls, mut dirs) = (vec![], vec![]);
    for key in &keys {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for m in messages {
            guardian::sign_one(&store, key, None, &emitters, m).unwrap();
        }
        let router = api::router(store, key.address());
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        urls.push(format!("http://{}", listener.local_addr().unwrap()));
        rt.spawn(async move { axum::serve(listener, router).await.unwrap() });
        dirs.push(dir);
    }
    Guardians {
        urls,
        keys,
        _dirs: dirs,
        _rt: rt,
    }
}

fn done_exists(dir: &Path, chain: u16, seq: u64) -> bool {
    dir.join(format!("data/done/{chain}/{seq:020}.json"))
        .exists()
}

#[test]
fn a_relayer_observes_collects_a_quorum_and_records_the_release() {
    let dir = tempfile::tempdir().unwrap();
    let burn = burn(0, 2, 50_000_000, 1_000_000);
    let g = guardians(&[&burn]);
    let rand = rand_node(vec![burn.clone()], 14, &g.keys);
    // The Ethereum endpoint says the digest is already consumed.
    let eth = evm_node(vec![], true);
    let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &rand.url,
            &format!(
                "[[evm]]\nname = \"eth\"\nchain = 2\nkind = \"evm\"\nrpc = {:?}\ncontract = {CONTRACT:?}\nfinality = 0\n\n\
                 [relayer]\nguardians = {:?}\nmin_relayer_fee = 1\n",
                eth.url, g.urls
            ),
        ),
    );
    let mut cmd = relayer_cmd();
    cmd.arg("--config")
        .arg(&config)
        .env("RELAYER_EVM_KEY", format!("{:064x}", 2));
    let mut daemon = Daemon::spawn(cmd, dir.path());
    // The record is renamed into place, then its directories are synced, and only then does
    // the relayer log the relay: the log line is waited for too, not read the instant the file
    // appears (that raced under a busy disk).
    wait_until("the release recorded and logged", || {
        daemon.exited().is_none() && done_exists(dir.path(), 1, 0) && daemon.log().contains("Done")
    });

    let done: Value = serde_json::from_slice(
        &std::fs::read(dir.path().join(format!("data/done/1/{:020}.json", 0))).unwrap(),
    )
    .unwrap();
    assert_eq!(done["to_chain"], 2);
    assert_eq!(done["outcome"], "AlreadyDone");
    assert_eq!(done["digest"], hex::encode(burn.digest));
    assert!(dir
        .path()
        .join(format!("data/observed/1/{:020}.json", 0))
        .exists());
    assert!(
        daemon.log().contains("relayed: AlreadyDone") || daemon.log().contains("Done"),
        "{}",
        daemon.log()
    );
    assert!(daemon.stop().success());
}

#[test]
fn a_relayer_mints_a_deposit_for_a_registered_recipient_through_the_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let recipient = bridge_daemons::config::hex32(REAL_HASH).unwrap();
    let deposit = eth_lock(0, recipient);
    let g = guardians(&[&deposit]);
    let eth = evm_node(vec![evm_log(CONTRACT, &deposit, 50)], false);
    // Rand serves no bridge: the guardian set comes from the config.
    let rand = rpc(|m, _| (m == "rand_getBridgeState").then(|| Ok(json!({ "enabled": false }))));
    let wallet = dir.path().join("wallet.sh");
    write_script(
        &wallet,
        &format!(
            "echo \"$@\" > {:?}\necho minted-note",
            dir.path().join("wallet.args")
        ),
    );
    let recipients = dir.path().join("recipients.json");
    std::fs::write(
        &recipients,
        json!({ REAL_HASH: REAL_ADDRESS.trim() }).to_string(),
    )
    .unwrap();
    let addresses: Vec<String> = g
        .keys
        .iter()
        .map(|k| format!("0x{}", hex::encode(k.address())))
        .collect();
    let launch = |port: u16| {
        let config = write_config(
        dir.path(),
        &base(
            dir.path(),
            &rand.url,
            &format!(
                "[[evm]]\nname = \"eth\"\nchain = 2\nkind = \"evm\"\nrpc = {:?}\ncontract = {CONTRACT:?}\nfinality = 0\n\n\
                 [relayer]\nguardians = {:?}\nguardian_set_index = 0\nguardian_addresses = {addresses:?}\n\
                 rand_cli = {wallet:?}\nrand_cli_args = [\"--wallet\", \"w.json\"]\nrecipients_file = {recipients:?}\nlisten = \"127.0.0.1:{port}\"\n",
                eth.url, g.urls
            ),
        ),
    );
        let mut cmd = relayer_cmd();
        cmd.arg("--config").arg(&config);
        cmd
    };
    let (mut daemon, port) = start_daemon(dir.path(), launch);
    wait_until("the mint recorded", || {
        daemon.exited().is_none() && done_exists(dir.path(), 2, 0)
    });

    let done: Value = serde_json::from_slice(
        &std::fs::read(dir.path().join(format!("data/done/2/{:020}.json", 0))).unwrap(),
    )
    .unwrap();
    assert_eq!(done["outcome"], json!({ "Submitted": "minted-note" }));
    let args = std::fs::read_to_string(dir.path().join("wallet.args")).unwrap();
    assert!(args.starts_with("--wallet w.json bridge-mint @"), "{args}");
    assert!(
        args.contains(&format!("--to {}", REAL_ADDRESS.trim())),
        "the registered address is the mint's recipient"
    );

    // The registration API: the same address is accepted again, a wrong preimage is a 400,
    // an overwrite of an operator entry cannot happen, junk is refused.
    let url = format!("http://127.0.0.1:{port}/v1/recipients");
    let post = |hash: &str, address: &str| {
        request(
            "POST",
            &url,
            "application/json",
            &json!({ "recipient_hash": hash, "address": address }).to_string(),
        )
        .unwrap()
        .0
    };
    assert_eq!(post(REAL_HASH, REAL_ADDRESS.trim()), 204);
    assert_eq!(
        post(&"00".repeat(32), REAL_ADDRESS.trim()),
        400,
        "the address does not hash to it"
    );
    assert_eq!(post("zz", REAL_ADDRESS.trim()), 400);
    let other = format!("rand1{}", bs58::encode(vec![7u8; 32 + 1184]).into_string());
    let other_hash = hex::encode(bridge_daemons::relayer::recipient_hash(&other).unwrap());
    assert_eq!(post(&other_hash, &other), 204, "a new, honest registration");
    assert_eq!(
        request("POST", &url, "application/json", "not json")
            .unwrap()
            .0,
        400
    );
    assert_eq!(request("GET", &url, "application/json", "").unwrap().0, 405);
    assert!(daemon.stop().success());
}
