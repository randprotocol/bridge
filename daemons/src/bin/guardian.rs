use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bridge_daemons::config::Config;
use bridge_daemons::crypto::GuardianKey;
use bridge_daemons::isolate::isolated;
use bridge_daemons::sources::{self, Source};
use bridge_daemons::store::Store;
use bridge_daemons::{api, guardian};
use clap::Parser;

/// The Rand bridge guardian daemon: watch, check, sign, serve.
#[derive(Parser)]
struct Cli {
    /// The TOML configuration file (see daemons/config.example.toml).
    #[arg(long, env = "RAND_BRIDGE_CONFIG")]
    config: PathBuf,
    /// Ask every configured provider which chain it serves and exit (BR-4): 0
    /// only when, on every watched chain, a quorum of providers from different
    /// operators name the same chain (for Rand, the configured one). Read-only;
    /// needs no key and no data directory.
    #[arg(long)]
    check_providers: bool,
    /// Pause all signing (an operator's act; nothing pauses on its own), then
    /// exit. Needs no key.
    #[arg(long, value_name = "REASON")]
    pause_signing: Option<String>,
    /// Clear an operator's pause, then exit. Needs no key.
    #[arg(long)]
    resume_signing: bool,
    /// Sign one transfer withheld over the per-transfer cap (BRG-1), after
    /// review, then exit: `<chain>:<sequence>`. Needs the guardian's keys.
    #[arg(long, value_name = "CHAIN:SEQUENCE")]
    release_held: Option<String>,
    /// Vouch for one deferred transfer written by a build that did not seal its deferred
    /// records (BR-1004), after review, then exit: `<chain>:<sequence>`. Prints the transfer.
    /// Needs the guardian's key. Never use it on a record you cannot account for.
    #[arg(long, value_name = "CHAIN:SEQUENCE")]
    vouch_deferred: Option<String>,
    /// List the withheld transfers and exit.
    #[arg(long)]
    list_held: bool,
    /// Check the config against the mainnet guard (BR-601) with this
    /// environment's `${NAME}` values, print what it lacks, and exit: 0 when
    /// the guardian would start. Needs no key.
    #[arg(long)]
    check_config: bool,
    /// UNSAFE, for an emergency or a dev run only: start on a public Rand
    /// chain (id 14 and up, or none configured) even though the config lacks
    /// the multi-provider RPC quorum, `guardian.peers` or `[guardian.limits]`
    /// (BR-601). Every missing control is logged at error level on start.
    #[arg(
        long,
        env = "RAND_GUARDIAN_UNSAFE_SKIP_MAINNET_GUARDS",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    unsafe_skip_mainnet_guards: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    let section = config
        .guardian
        .clone()
        .ok_or_else(|| anyhow!("the config has no [guardian] section"))?;
    if cli.check_providers {
        let (text, ok) = bridge_daemons::providers::render(&bridge_daemons::providers::probe(&config).await);
        print!("{text}");
        if !ok {
            return Err(anyhow!("at least one chain's providers do not agree on the chain they serve (BR-4)"));
        }
        return Ok(());
    }
    if cli.check_config {
        mainnet_guard(&config, false)?;
        println!("config OK for Rand chain {}", chain_label(&config));
        return Ok(());
    }
    if let Some(reason) = &cli.pause_signing {
        let store = Store::open(&config.data_dir)?;
        bridge_daemons::limits::pause(&store, bridge_daemons::limits::now(), reason)?;
        println!("signing paused: {reason}");
        return Ok(());
    }
    if cli.resume_signing {
        let store = Store::open(&config.data_dir)?;
        match bridge_daemons::limits::resume(&store)? {
            Some(p) => println!("signing resumed; it was paused at {}: {}", p.at, p.reason),
            None => println!("signing was not paused"),
        }
        return Ok(());
    }
    if cli.list_held {
        let store = Store::open(&config.data_dir)?;
        for (chain, sequence) in bridge_daemons::limits::held(&store)? {
            let h: bridge_daemons::limits::Held = store
                .read_message(bridge_daemons::limits::HELD, chain, sequence)?
                .ok_or_else(|| anyhow!("held record {chain}/{sequence} vanished"))?;
            println!("{chain}:{sequence}  held at {}  {}", h.at, h.reason);
        }
        return Ok(());
    }

    // BR-601: on a public chain the controls below are required, not opt-in.
    // Checked before the key is read; the operator commands above need none.
    mainnet_guard(&config, cli.unsafe_skip_mainnet_guards)?;

    // The key comes from the environment only, and leaves it at once so no
    // child process or crash dump of the environment carries it.
    let secret =
        std::env::var(&section.key_env).map_err(|_| anyhow!("{} is not set", section.key_env))?;
    std::env::remove_var(&section.key_env);
    let key = GuardianKey::from_hex(&secret)?;
    drop(secret);
    tracing::info!("guardian {}", hex::encode(key.address()));

    // The post-quantum half (spec/PQ-COSIGNATURE.md): a second key, and the
    // Rand chain id its co-signatures name. The id is configuration, checked
    // against the node before the first poll (below) — never taken from it.
    let mut pq = match std::env::var(&section.pq_seed_env)
        .ok()
        .filter(|v| !v.is_empty())
    {
        Some(seed) => {
            std::env::remove_var(&section.pq_seed_env);
            let rand_chain_id = config
                .rand
                .chain_id
                .ok_or_else(|| anyhow!("rand.chain_id is required to co-sign"))?;
            let pq_key = bridge_daemons::pq::PqKey::from_seed_hex(&seed)?;
            tracing::info!(
                "co-signing for Rand chain {rand_chain_id}; PQ public key {}…",
                &hex::encode(pq_key.public_key())[..16]
            );
            Some(guardian::PqSigner::new(pq_key, rand_chain_id))
        }
        None => {
            tracing::warn!(
                "{} is not set: deposits will carry no Dilithium2 co-signature",
                section.pq_seed_env
            );
            None
        }
    };
    // BR-1005: which Rand chain this guardian signs burns of — its id and its genesis hash —
    // is configuration, and mandatory: without both the daemon stops here, before it holds a
    // store or a socket. Both are checked against the node below and again on every poll.
    let (rand_chain_id, rand_genesis) = config.rand.chain_binding()?;
    tracing::info!(
        "signing burns of Rand chain {rand_chain_id}, genesis {}",
        hex::encode(rand_genesis)
    );
    // Which co-signature forms Rand takes (spec/PQ-COSIGNATURE.md §9): read now, so a release
    // by hand below signs what the chain will verify, then again every
    // COSIGN_SCHEDULE_REFRESH_SECS. A node that cannot be read never stops co-signing.
    let rand_rpc = bridge_daemons::rpc::JsonRpc::new(&config.rand.rpc);
    let mut schedule_read_at = None;
    if let Some(pq) = pq.as_mut() {
        refresh_schedule(pq, &rand_rpc, rand_chain_id, rand_genesis).await;
        schedule_read_at = Some(std::time::Instant::now());
    }
    let store = Store::open(&config.data_dir)?;
    let emitters = config.emitters()?;
    let limits = section
        .limits
        .as_ref()
        .map(bridge_daemons::limits::Limits::new)
        .transpose()?;
    match &section.limits {
        Some(l) => {
            tracing::info!(
                "caps: {} per transfer, {} per {} s per token and direction ({} token overrides)",
                l.per_transfer,
                l.per_window,
                l.window_secs,
                l.token.len()
            );
            match l.per_window_total {
                Some(total) => tracing::info!(
                    "caps: {total} per {} s across all tokens, per direction",
                    l.window_secs
                ),
                None => tracing::info!("caps: no per_window_total, so each token's window is the only bound"),
            }
            match (l.delay_above, l.delay_secs) {
                (Some(above), Some(secs)) => {
                    tracing::info!("caps: a transfer above {above} is signed {secs} s after it is first read")
                }
                _ => tracing::info!("caps: no delay_above, so nothing waits before it is signed"),
            }
        }
        None => tracing::warn!(
            "no [guardian.limits]: this guardian signs without per-transfer or per-window caps (BRG-1)"
        ),
    }
    if let Some(target) = &cli.vouch_deferred {
        let (chain, sequence) = target
            .split_once(':')
            .and_then(|(c, s)| Some((c.parse::<u16>().ok()?, s.parse::<u64>().ok()?)))
            .ok_or_else(|| anyhow!("--vouch-deferred takes <chain>:<sequence>, got {target:?}"))?;
        let message = guardian::vouch_deferred(&store, &key, chain, sequence)?;
        println!("chain {chain} sequence {sequence} vouched for; the next retry checks it like any other");
        println!("  digest  0x{}", hex::encode(message.digest));
        match bridge_codec::Payload::decode(&message.decoded().payload) {
            Ok(bridge_codec::Payload::Transfer(t)) => println!(
                "  amount  {:?} (8-decimal units), fee {:?}, token chain {} 0x{}, to chain {} 0x{}",
                t.amount_u128(),
                t.fee_u128(),
                t.token_chain,
                hex::encode(t.token_address),
                t.to_chain,
                hex::encode(t.to)
            ),
            _ => println!("  not a transfer: the signing policy will refuse it"),
        }
        return Ok(());
    }
    if let Some(target) = &cli.release_held {
        let (chain, sequence) = target
            .split_once(':')
            .and_then(|(c, s)| Some((c.parse::<u16>().ok()?, s.parse::<u64>().ok()?)))
            .ok_or_else(|| anyhow!("--release-held takes <chain>:<sequence>, got {target:?}"))?;
        let guards = guardian::Guards {
            limits: limits.as_ref(),
            ..Default::default()
        };
        let signed = guardian::release_held(
            &store,
            &key,
            pq.as_ref(),
            &emitters,
            &guards,
            chain,
            sequence,
            bridge_daemons::limits::now(),
        )?;
        println!(
            "chain {chain} sequence {sequence} released: {}",
            if signed { "signed" } else { "not signed (see the log)" }
        );
        return Ok(());
    }
    if let Some(p) = bridge_daemons::limits::paused(&store)? {
        tracing::warn!(
            "signing is PAUSED by an operator ({}); rand-guardian --resume-signing clears it",
            p.reason
        );
    }
    let held = bridge_daemons::limits::held(&store)?;
    if !held.is_empty() {
        tracing::error!(
            "{} transfer(s) withheld over the per-transfer cap: {:?}; review, then \
             rand-guardian --release-held <chain>:<sequence>",
            held.len(),
            held
        );
    }
    // BR-502: the peers asked before a first signature, and the set whose
    // signatures count there (refreshed every round from the Rand node).
    let peers: Vec<bridge_daemons::api::GuardianClient> = section
        .peers
        .iter()
        .map(|p| bridge_daemons::api::GuardianClient::new(p))
        .collect();
    if peers.is_empty() {
        tracing::warn!(
            "no guardian.peers: a second body for a (chain, sequence) is refused only while this \
             guardian's own signed/ record of the first one exists (BR-502)"
        );
    } else {
        let mut up = 0;
        for p in &peers {
            match p.record(0, 0).await {
                Ok(_) => up += 1,
                Err(e) => tracing::warn!("peer {}: {e:#}", p.origin()),
            }
        }
        tracing::info!(
            "{up} of {} peers answer; each first signature is checked against them",
            peers.len()
        );
    }

    let listener = tokio::net::TcpListener::bind(&section.listen)
        .await
        .with_context(|| format!("binding {}", section.listen))?;
    tracing::info!("signature API on {}", section.listen);
    let pq_public = pq.as_ref().map(|p| p.key.public_key());
    let router = api::router_with_pq(store.clone(), key.address(), pq_public.as_deref());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router).await {
            tracing::error!("signature API stopped: {e}");
        }
    });

    // Each chain through its configured providers (BR-4): with two or more,
    // nothing is signed that one provider alone reports.
    let evm = config
        .evm
        .iter()
        .map(|cfg| {
            let (urls, quorum) = cfg.providers();
            sources::describe_providers(&cfg.name, &urls, quorum);
            sources::evm_quorum(cfg)
        })
        .collect::<Result<Vec<_>>>()?;
    let solana = config
        .solana
        .as_ref()
        .map(|cfg| {
            let (urls, quorum) = cfg.providers();
            sources::describe_providers(&cfg.name, &urls, quorum);
            sources::solana_quorum(cfg)
        })
        .transpose()?;
    let rand = {
        let (urls, quorum) = config.rand.providers();
        sources::describe_providers("rand", &urls, quorum);
        sources::rand_quorum(&config.rand)?
    };

    // Before the first poll (BR-401): the Rand node answers and serves
    // `rand.chain_id` — configured, never taken from the node, and the node
    // must agree, not merely be silent — and the Rand cursor this data dir
    // resumes from is not past the chain's burn_sequence. Any of these stops
    // the daemon here, with the reason; systemd restarts it once it is fixed.
    {
        let rpc = bridge_daemons::rpc::JsonRpc::new(&config.rand.rpc);
        let cursor = store.cursor(rand.name())?.unwrap_or_else(|| rand.start());
        bridge_daemons::sources::rand::check_startup(
            &rpc,
            Some(rand_chain_id),
            Some(rand_genesis),
            &cursor,
        )
        .await?;
    }

    loop {
        if let Some(pq) = pq.as_mut() {
            let due = schedule_read_at.is_none_or(|at: std::time::Instant| {
                at.elapsed() >= Duration::from_secs(guardian::COSIGN_SCHEDULE_REFRESH_SECS)
            });
            if due {
                refresh_schedule(pq, &rand_rpc, rand_chain_id, rand_genesis).await;
                schedule_read_at = Some(std::time::Instant::now());
            }
        }
        let guards = guardian::Guards {
            limits: limits.as_ref(),
            peers: &peers,
        };
        if let Err(e) =
            guardian::retry_deferred(&store, &key, pq.as_ref(), &emitters, &guards).await
        {
            tracing::warn!("deferred transfers: {e:#}");
        }
        // A source that fails is retried on the next round; one chain's RPC
        // being down must not stop the others from being signed — and neither
        // must a panic on something it answered (BR-846: `isolated`). An
        // equivocation is the exception: it is fatal by design.
        for source in &evm {
            report(
                source_name(source),
                isolated(
                    source_name(source),
                    guardian::step_guarded(source, &store, &key, pq.as_ref(), &emitters, &guards),
                )
                .await,
            )?;
        }
        if let Some(source) = &solana {
            report(
                source_name(source),
                isolated(
                    source_name(source),
                    guardian::step_guarded(source, &store, &key, pq.as_ref(), &emitters, &guards),
                )
                .await,
            )?;
        }
        report(
            "rand",
            isolated(
                "rand",
                guardian::step_guarded(&rand, &store, &key, pq.as_ref(), &emitters, &guards),
            )
            .await,
        )?;

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(config.poll_secs)) => {}
            _ = tokio::signal::ctrl_c() => { tracing::info!("stopping"); return Ok(()); }
        }
    }
}

/// One reading of the co-signature schedule from the Rand node, against the configured chain id
/// and genesis hash; a failure keeps the last reading, marked stale.
async fn refresh_schedule(
    pq: &mut guardian::PqSigner,
    rpc: &bridge_daemons::rpc::JsonRpc,
    rand_chain_id: u64,
    rand_genesis: [u8; 32],
) {
    let read = tokio::time::timeout(
        Duration::from_secs(30),
        bridge_daemons::sources::rand::cosign_schedule(rpc, Some(rand_chain_id), Some(rand_genesis)),
    )
    .await
    .unwrap_or_else(|_| Err(anyhow!("the Rand node did not answer within 30 s")));
    pq.update_schedule(read);
}

fn chain_label(config: &Config) -> String {
    config
        .rand
        .chain_id
        .map_or_else(|| "(none configured)".to_string(), |id| id.to_string())
}

/// Refuses a guardian on a public Rand chain whose config lacks the
/// multi-provider quorum, the peers or the caps (BR-601), unless the operator
/// overrides it explicitly — then every gap is logged at error level.
fn mainnet_guard(config: &Config, unsafe_override: bool) -> Result<()> {
    let chain = chain_label(config);
    if !bridge_daemons::config::is_public_rand_chain(config.rand.chain_id) {
        tracing::info!("Rand chain {chain} is a devnet: the mainnet guard (BR-601) does not apply");
        return Ok(());
    }
    let gaps = config.mainnet_guardian_gaps();
    if gaps.is_empty() {
        return Ok(());
    }
    if unsafe_override {
        for gap in &gaps {
            tracing::error!("UNSAFE (--unsafe-skip-mainnet-guards): {gap}");
        }
        tracing::error!(
            "UNSAFE: signing on public Rand chain {chain} without {} mainnet control(s) (BR-601); \
             remove the override as soon as the config is fixed",
            gaps.len()
        );
        return Ok(());
    }
    bail!(
        "BR-601: refusing to start on public Rand chain {chain}; the config lacks:\n  - {}\n\
         Fix the config (daemons/mainnet/guardian-<i>.toml shows every control), or, for an \
         emergency or a dev run only, pass --unsafe-skip-mainnet-guards \
         (RAND_GUARDIAN_UNSAFE_SKIP_MAINNET_GUARDS=1)",
        gaps.join("\n  - ")
    )
}

fn source_name<S: bridge_daemons::sources::Source>(s: &S) -> &str {
    s.name()
}

fn report(name: &str, result: Result<usize>) -> Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if e.downcast_ref::<guardian::Equivocation>().is_some() => Err(e),
        Err(e) => {
            tracing::warn!("{name}: {e:#}");
            Ok(())
        }
    }
}
