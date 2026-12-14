//! `rand-bridge-gov`: guardian-set rotation, as a deliberate command-line act.
//!
//!   rotate       build the rotation, sign it with keys of the CURRENT set
//!                (from environment variables), re-verify it, write the hex
//!   verify       check any rotation attestation against the current set
//!   submit-evm   send it to an Ethereum-style endpoint (anyone may)
//!   submit-tron  send it to the Tron endpoint
//!   pause, pq-unpause, pq-list, pq-register
//!                the Rand-only governance messages (spec/PQ-COSIGNATURE.md §8);
//!                on a chain cut with binding_domain (20 onward) they bind the
//!                genesis hash: --genesis <hex> or --rand-rpc <url> (BRG-901)
//!   pq-rotate-pq, pq-rotate-pause, pq-cancel-rotation, pq-rotate-submit
//!                rotate the post-quantum guardian set or the pause key on Rand
//!                (BRG-14): build the genesis-bound message, sign it (a PQ
//!                quorum of the current set, and each new key's proof of
//!                possession), check it, submit it (docs/pq-rotation.md)
//!
//! The same attestation goes to every chain: the three EVM-family endpoints,
//! Solana (`rand-bridge-cli guardian-set-upgrade`) and Rand (a `BridgeAttest`
//! carrying payload 2), so all five stay on one set index. A superseded set
//! keeps verifying TRANSFERS for 86,400 s; leave a day between a rotation
//! away from exposed keys and any custody.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use bridge_daemons::config::{address20, EvmConfig, EvmKind, Finality};
use bridge_daemons::crypto::GuardianKey;
use bridge_daemons::governance::{rotation_body, sign_rotation, verify_rotation};
use bridge_daemons::submit::evm::EvmSubmitter;
use bridge_daemons::submit::tron::TronSubmitter;
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct CurrentSet {
    /// The CURRENT guardian set's index (0 for the launch set).
    #[arg(long)]
    current_index: u32,
    /// The CURRENT set's addresses, comma-separated, in index order.
    #[arg(long, value_delimiter = ',')]
    current_guardians: Vec<String>,
}

/// Which form a Rand governance message takes (BRG-901, `pq_gov`): a chain cut
/// without `binding_domain` (14-19) signs the chain-id layouts; every later
/// chain binds its genesis hash under the `…-2` tags, so the hash is needed —
/// given, or read from a node that is first checked to serve the chain.
#[derive(Args)]
struct BindingArgs {
    /// The chain's 32-byte genesis hash, hex (chain 20 onward; refused for chains 14-19).
    #[arg(long)]
    genesis: Option<String>,
    /// A Rand node to read the genesis hash from (`rand_getGenesisHash`), after checking
    /// that it serves --rand-chain-id. With --genesis too, the two must agree.
    #[arg(long)]
    rand_rpc: Option<String>,
}

impl BindingArgs {
    async fn resolve(&self, rand_chain_id: u64) -> Result<bridge_daemons::pq_gov::BindingDomain> {
        use bridge_daemons::sources::rand;
        let given = self
            .genesis
            .as_deref()
            .map(bridge_daemons::config::hex32)
            .transpose()
            .context("--genesis")?;
        let mut read = None;
        if let Some(url) = &self.rand_rpc {
            let rpc = bridge_daemons::rpc::JsonRpc::new(url);
            let served = rand::chain_id(&rpc)
                .await
                .context("the node at --rand-rpc did not answer rand_chainId")?;
            if served != rand_chain_id {
                bail!("--rand-chain-id is {rand_chain_id} but the node at --rand-rpc serves chain {served}");
            }
            // A chain-id chain needs no hash; do not read one it would then refuse.
            if !bridge_daemons::pq_gov::CHAIN_ID_BINDING_CHAIN_IDS.contains(&rand_chain_id) {
                let g = rand::genesis_hash(&rpc).await?;
                if let Some(given) = given {
                    if given != g {
                        bail!(
                            "--genesis {} is not the genesis hash the node at --rand-rpc serves ({})",
                            hex::encode(given),
                            hex::encode(g)
                        );
                    }
                }
                read = Some(g);
            }
        }
        bridge_daemons::pq_gov::binding_domain_for(rand_chain_id, given.or(read))
    }
}

/// Which co-signature form(s) `cosign` makes (spec/PQ-COSIGNATURE.md §9): `M1`
/// (`rand-bridge-pq-cosign-1`, chain id only) and/or `M3` (`rand-bridge-pq-cosign-3`,
/// genesis-bound), by the guardian's rule or by hand.
#[derive(Args)]
struct CosignFormArgs {
    /// `auto`: with --rand-rpc, what a guardian signs now (M1 while the node schedules no switch,
    /// both until the switch height plus the grace window, then M3); without it, M1.
    /// `chain-id`: M1. `genesis-bound`: M3. `both`: M1 to --out and M3 to --out-bound.
    #[arg(long, value_enum, default_value = "auto")]
    cosign_form: CosignFormChoice,
    /// The chain's 32-byte genesis hash, hex: what M3 binds. With --rand-rpc too, the two must agree.
    #[arg(long = "cosign-genesis")]
    genesis: Option<String>,
    /// A Rand node to read the switch height, head and genesis hash from (after checking that it
    /// serves --rand-chain-id).
    #[arg(long = "cosign-rand-rpc")]
    rand_rpc: Option<String>,
    /// Where the M3 quorum goes when both forms are made (default: --out with `.bound.json`).
    #[arg(long)]
    out_bound: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum CosignFormChoice {
    Auto,
    ChainId,
    GenesisBound,
    Both,
}

impl CosignFormArgs {
    /// The forms to make and, when M3 is one of them, the genesis hash it binds.
    async fn resolve(&self, rand_chain_id: u64) -> Result<(bridge_daemons::pq::Forms, Option<[u8; 32]>)> {
        use bridge_daemons::pq::Forms;
        let given = self
            .genesis
            .as_deref()
            .map(bridge_daemons::config::hex32)
            .transpose()
            .context("--cosign-genesis")?;
        let schedule = match &self.rand_rpc {
            Some(url) => Some(
                bridge_daemons::sources::rand::cosign_schedule(
                    &bridge_daemons::rpc::JsonRpc::new(url),
                    Some(rand_chain_id),
                    given,
                )
                .await
                .context("reading the co-signature schedule from --cosign-rand-rpc")?,
            ),
            None => None,
        };
        let genesis = schedule.map(|s| s.genesis).or(given);
        let forms = match self.cosign_form {
            CosignFormChoice::Auto => schedule.map_or(
                Forms { chain_id: true, genesis_bound: false },
                |s| s.guardian_forms(),
            ),
            CosignFormChoice::ChainId => Forms { chain_id: true, genesis_bound: false },
            CosignFormChoice::GenesisBound => Forms { chain_id: false, genesis_bound: true },
            CosignFormChoice::Both => Forms { chain_id: true, genesis_bound: true },
        };
        if forms.genesis_bound && genesis.is_none() {
            bail!("the genesis-bound form (M3) needs --cosign-genesis <hex> or --cosign-rand-rpc <url>");
        }
        Ok((forms, genesis))
    }
}

#[derive(Args)]
struct PqQuorumArgs {
    #[arg(long)]
    rand_chain_id: u64,
    #[command(flatten)]
    binding: BindingArgs,
    /// The ledger's current nonce for this message kind (`list_nonce` or `pause_nonce`).
    #[arg(long)]
    nonce: u64,
    /// `{"pq_guardians": ["<hex>", …]}` — the chain's PQ guardian set.
    #[arg(long)]
    pq_guardians_file: PathBuf,
    /// Environment variables holding 32-byte PQ seeds (a quorum or more), comma-separated.
    #[arg(long, value_delimiter = ',')]
    seed_envs: Vec<String>,
    /// Where to write `[{"index", "signature"}]`.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct BackingArgs {
    /// Bridge chain id of the coin: 2 Ethereum, 3 BSC, 4 Tron, 5 Solana.
    #[arg(long)]
    chain: u16,
    /// The coin's 32-byte wire form, hex (docs/architecture.md §10.1).
    #[arg(long)]
    token: String,
    /// The coin's decimals on its own chain.
    #[arg(long)]
    decimals: u8,
}

impl BackingArgs {
    fn backing(&self) -> Result<bridge_daemons::pq_gov::Backing> {
        if !(2..=5).contains(&self.chain) {
            bail!("--chain must be 2, 3, 4 or 5");
        }
        Ok(bridge_daemons::pq_gov::Backing {
            chain: self.chain,
            token: bridge_daemons::config::hex32(&self.token)?,
            decimals: self.decimals,
        })
    }
}

fn pq_guardians(path: &PathBuf) -> Result<Vec<Vec<u8>>> {
    let file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
    )?;
    file["pq_guardians"]
        .as_array()
        .ok_or_else(|| anyhow!("no pq_guardians array"))?
        .iter()
        .map(|k| hex::decode(k.as_str().unwrap_or_default()).context("pq_guardians entry"))
        .collect()
}

/// Signs `message` with the quorum the arguments name and writes pq.json.
fn sign_governance(
    what: &str,
    binding: &bridge_daemons::pq_gov::BindingDomain,
    message: &[u8],
    args: &PqQuorumArgs,
) -> Result<()> {
    let guardians = pq_guardians(&args.pq_guardians_file)?;
    let signers = args
        .seed_envs
        .iter()
        .map(|v| bridge_daemons::pq::PqKey::from_seed_hex(&take_env(v)?))
        .collect::<Result<Vec<_>>>()?;
    let quorum = bridge_daemons::pq_gov::sign_quorum(message, &guardians, &signers)?;
    std::fs::write(&args.out, serde_json::to_vec(&quorum)?)
        .with_context(|| format!("writing {}", args.out.display()))?;
    println!("{what}");
    println!("binding    {}", binding.describe());
    println!(
        "message    0x{}  ({} bytes)",
        hex::encode(message),
        message.len()
    );
    println!(
        "signed by  PQ guardians {:?} -> {}",
        quorum.iter().map(|s| s.index).collect::<Vec<_>>(),
        args.out.display()
    );
    Ok(())
}

/// What a PQ rotation is signed over and by whom (BRG-14).
#[derive(Args)]
struct RotateArgs {
    #[arg(long)]
    rand_chain_id: u64,
    #[command(flatten)]
    binding: BindingArgs,
    /// The bridge's current `rotation_nonce` (rand_getBridgeState). With --rand-rpc it is
    /// checked against the node, and so is --pq-guardians-file.
    #[arg(long)]
    nonce: u64,
    /// `{"pq_guardians": ["<hex>", …]}` — the CURRENT PQ guardian set.
    #[arg(long)]
    pq_guardians_file: PathBuf,
    /// Environment variables holding 32-byte seeds of CURRENT PQ guardians, comma-separated:
    /// each signs the quorum. Any number, a quorum across every run.
    #[arg(long, value_delimiter = ',')]
    seed_envs: Vec<String>,
    /// Environment variables holding seeds of NEW keys, comma-separated: each signs its proof of
    /// possession (bridge.rotation.needs_possession).
    #[arg(long, value_delimiter = ',')]
    possession_seed_envs: Vec<String>,
    /// Where to append the quorum's `index:signature` lines.
    #[arg(long)]
    out: PathBuf,
    /// Where to append the possession `index:signature` lines.
    #[arg(long)]
    possession_out: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    Rotate {
        #[command(flatten)]
        current: CurrentSet,
        /// The NEW set's addresses, comma-separated, in the order they will be indexed.
        #[arg(long, value_delimiter = ',')]
        new_guardians: Vec<String>,
        /// Environment variables holding keys of the CURRENT set (a quorum or more), comma-separated.
        #[arg(long, value_delimiter = ',')]
        signer_envs: Vec<String>,
        /// Body timestamp (unix seconds). Advisory, but part of the digest: fix it to reproduce the bytes.
        #[arg(long)]
        timestamp: Option<u32>,
        #[arg(long, default_value_t = 0)]
        nonce: u32,
        /// Governance sequence. Advisory; use the new set index by convention.
        #[arg(long)]
        sequence: Option<u64>,
        /// Where to write the attestation as hex.
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        #[command(flatten)]
        current: CurrentSet,
        /// A file holding the attestation as hex.
        #[arg(long)]
        attestation_file: PathBuf,
    },
    /// Dilithium2 co-signatures over an attestation, for its submission to Rand
    /// (`spec/PQ-COSIGNATURE.md`): a rotation needs them like any other BridgeAttest.
    /// Writes `[{"index", "signature"}]`, what `rand bridge-mint --pq @file` reads.
    ///
    /// The attestation is decoded and printed in full, then verified against the CURRENT
    /// guardian set exactly as `verify` does (BR-1002); anything that fails is refused before
    /// a seed is read. A rotation is what this is for; a deposit needs `--allow-transfer`.
    /// Signing needs a confirmation: typed at the prompt, or `--yes` when there is no terminal.
    Cosign {
        #[command(flatten)]
        current: CurrentSet,
        /// Co-sign a deposit (a transfer to Rand that carries the current set's quorum)
        /// instead of a rotation. The guardian daemons co-sign deposits themselves; by hand
        /// is for a deposit they signed without a PQ key.
        #[arg(long)]
        allow_transfer: bool,
        /// Sign without asking: you have read the body this command prints. Required when
        /// standard input is not a terminal.
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        attestation_file: PathBuf,
        /// The Rand chain id the co-signatures name.
        #[arg(long)]
        rand_chain_id: u64,
        /// The chain's `pq_guardians` as a JSON file: `{"pq_guardians": ["<hex>", …]}`.
        #[arg(long)]
        pq_guardians_file: PathBuf,
        /// Environment variables holding 32-byte PQ seeds (a quorum or more), comma-separated.
        #[arg(long, value_delimiter = ',')]
        seed_envs: Vec<String>,
        /// Where the quorum goes: the `M1` quorum, or the `M3` one when only `M3` is made.
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        form: CosignFormArgs,
    },
    /// Rand-only: a PQ guardian quorum over `ListBacking` (spec/PQ-COSIGNATURE.md §8).
    PqList {
        #[command(flatten)]
        quorum: PqQuorumArgs,
        /// The bridged token's registry index on Rand.
        #[arg(long)]
        token_index: u32,
        #[command(flatten)]
        backing: BackingArgs,
    },
    /// Rand-only: a PQ guardian quorum over `RegisterBridgedToken` (a new token + its first backing).
    PqRegister {
        #[command(flatten)]
        quorum: PqQuorumArgs,
        #[arg(long)]
        name: String,
        #[arg(long)]
        symbol: String,
        /// 32-byte salt, hex.
        #[arg(long)]
        salt: String,
        #[command(flatten)]
        backing: BackingArgs,
    },
    /// Rand-only: a PQ guardian quorum to UNPAUSE minting.
    PqUnpause {
        #[command(flatten)]
        quorum: PqQuorumArgs,
    },
    /// Rand-only: the single pause key's signature to PAUSE minting. It cannot unpause.
    Pause {
        #[arg(long)]
        rand_chain_id: u64,
        #[command(flatten)]
        binding: BindingArgs,
        /// The ledger's current `pause_nonce` (rand_getBridgeState).
        #[arg(long)]
        nonce: u64,
        #[arg(long, default_value = "RAND_BRIDGE_PAUSE_KEY_SEED")]
        seed_env: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Rand-only (BRG-14): sign the rotation of the whole PQ guardian set.
    PqRotatePq {
        #[command(flatten)]
        rotate: RotateArgs,
        /// `{"pq_guardians": ["<hex>", …]}` — the NEW set, in index order.
        #[arg(long)]
        new_pq_guardians_file: PathBuf,
    },
    /// Rand-only (BRG-14): sign the rotation of the pause key.
    PqRotatePause {
        #[command(flatten)]
        rotate: RotateArgs,
        /// The new pause key: Dilithium2 public key hex, or `@file` holding it.
        #[arg(long)]
        new_pause_key: String,
    },
    /// Rand-only (BRG-14): the current pause key's signature dropping a pending rotation.
    PqCancelRotation {
        #[arg(long)]
        rand_chain_id: u64,
        #[command(flatten)]
        binding: BindingArgs,
        /// The bridge's current `rotation_nonce`.
        #[arg(long)]
        nonce: u64,
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        #[arg(long, default_value = "RAND_BRIDGE_PAUSE_KEY_SEED")]
        seed_env: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Rand-only (BRG-14): check the collected lines against what the node serves, then submit
    /// the rotation through `rand-node bridge-gov rotate-pq|rotate-pause submit`.
    PqRotateSubmit {
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        /// For --kind pq: the NEW set, `{"pq_guardians": [...]}`.
        #[arg(long)]
        new_pq_guardians_file: Option<PathBuf>,
        /// For --kind pause: the new pause key, hex or `@file`.
        #[arg(long)]
        new_pause_key: Option<String>,
        /// The quorum lines (`index:signature`), as pq-rotate-* wrote them.
        #[arg(long)]
        quorum: PathBuf,
        /// The possession lines, on a chain that requires them.
        #[arg(long)]
        possession: Option<PathBuf>,
        /// The Rand node to read the chain from and submit to.
        #[arg(long)]
        rand_rpc: String,
        /// The fullnode's `rand-node` binary, which encodes and sends the action.
        #[arg(long, default_value = "rand-node")]
        rand_node: PathBuf,
        /// Check everything and print the command, but do not run it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Rand-only (BRG-14): read what the chain serves and say whether a rotation is in
    /// effect, pending or absent. Read-only; signs and sends nothing. Exits 0 only when
    /// every expectation given holds.
    PqRotateStatus {
        #[arg(long)]
        rand_rpc: String,
        /// The set the rotation was to install, `{"pq_guardians": [...]}`: must be in force.
        #[arg(long)]
        expect_pq_guardians_file: Option<PathBuf>,
        /// The pause key the rotation was to install, hex or `@file`: must be in force.
        #[arg(long)]
        expect_pause_key: Option<String>,
        /// The set from before the rotation: none of its keys may remain in force, as a
        /// guardian key or as the pause key.
        #[arg(long)]
        retired_pq_guardians_file: Option<PathBuf>,
        /// The pause key from before the rotation: it must no longer be in force.
        #[arg(long)]
        retired_pause_key: Option<String>,
        /// Environment variables holding Dilithium2 seeds (comma-separated): each must
        /// derive a key in force, and its index is printed. For a guardian to check, on its
        /// own host, that the seed it runs is the one the chain counts.
        #[arg(long, value_delimiter = ',')]
        seed_envs: Vec<String>,
    },
    /// Print the Dilithium2 public key a seed derives (and its sha256 prefix), never the seed.
    PqPublicKey {
        #[arg(long)]
        seed_env: String,
    },
    SubmitEvm {
        #[arg(long)]
        rpc: String,
        /// The endpoint contract, 0x + 40 hex.
        #[arg(long)]
        contract: String,
        #[arg(long)]
        attestation_file: PathBuf,
        /// Environment variable with the key that pays gas (any funded key).
        #[arg(long, default_value = "RELAYER_EVM_KEY")]
        key_env: String,
    },
    SubmitTron {
        /// The API origin, e.g. https://api.trongrid.io
        #[arg(long)]
        api: String,
        /// The endpoint contract in EVM form, 0x + 40 hex.
        #[arg(long)]
        contract: String,
        #[arg(long)]
        attestation_file: PathBuf,
        #[arg(long, default_value = "RELAYER_TRON_KEY")]
        key_env: String,
        #[arg(long, default_value_t = 300_000_000)]
        fee_limit: u64,
    },
}

/// A Dilithium2 public key from hex or `@file`.
fn pq_key_arg(arg: &str) -> Result<Vec<u8>> {
    let text = match arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?,
        None => arg.to_string(),
    };
    let key = hex::decode(text.trim().trim_start_matches("0x")).context("the key is not hex")?;
    if key.len() != bridge_daemons::pq::PUBLIC_KEY_LEN {
        bail!("a Dilithium2 public key is {} bytes, got {}", bridge_daemons::pq::PUBLIC_KEY_LEN, key.len());
    }
    Ok(key)
}

/// What a rotation reads from the node: `rand_getBridgeState` as served.
struct RotationView {
    chain_id: u64,
    binding: bridge_daemons::pq_gov::BindingDomain,
    nonce: u64,
    guardians: usize,
    pq_guardians: Vec<Vec<u8>>,
    pause_key: Option<Vec<u8>>,
    needs_possession: bool,
}

async fn rotation_view(url: &str) -> Result<RotationView> {
    use bridge_daemons::sources::rand;
    let rpc = bridge_daemons::rpc::JsonRpc::new(url);
    let chain_id = rand::chain_id(&rpc).await.context("rand_chainId")?;
    let genesis = if bridge_daemons::pq_gov::CHAIN_ID_BINDING_CHAIN_IDS.contains(&chain_id) {
        None
    } else {
        Some(rand::genesis_hash(&rpc).await?)
    };
    let binding = bridge_daemons::pq_gov::binding_domain_for(chain_id, genesis)?;
    let state = rpc.call("rand_getBridgeState", serde_json::json!([])).await?;
    if state["enabled"].as_bool() != Some(true) {
        bail!("the node serves no bridge");
    }
    if state["rules_v2"].is_null() {
        bail!("this chain has no bridge rules v2: it has no rotations");
    }
    let hexes = |v: &serde_json::Value| -> Result<Vec<Vec<u8>>> {
        v.as_array()
            .ok_or_else(|| anyhow!("not an array"))?
            .iter()
            .map(|k| hex::decode(k.as_str().unwrap_or_default()).context("not hex"))
            .collect()
    };
    Ok(RotationView {
        chain_id,
        binding,
        nonce: state["rotation_nonce"]
            .as_u64()
            .ok_or_else(|| anyhow!("the node serves no rotation_nonce"))?,
        guardians: state["guardians"].as_array().map_or(0, |g| g.len()),
        pq_guardians: hexes(&state["pq_guardians"]).context("pq_guardians")?,
        pause_key: match state["pause_key"].as_str() {
            Some(k) => Some(hex::decode(k).context("pause_key")?),
            None => None,
        },
        needs_possession: state["rotation_rules"]["needs_possession"].as_bool() == Some(true),
    })
}

/// Appends `lines` to `path`, one per line.
fn append_lines(path: &PathBuf, lines: &[String]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    for l in lines {
        writeln!(f, "{l}")?;
    }
    f.sync_all()?;
    Ok(())
}

/// Signs a rotation message: the current-set seeds for the quorum, the new
/// keys' seeds for possession; every line is checked before it is written.
async fn sign_rotation_message(what: &str, args: &RotateArgs, new_keys: &[Vec<u8>], pause: bool) -> Result<()> {
    use bridge_daemons::pq_gov;
    let current = pq_guardians(&args.pq_guardians_file)?;
    if let Some(url) = &args.binding.rand_rpc {
        let v = rotation_view(url).await?;
        if v.nonce != args.nonce {
            bail!("--nonce is {} but the node's rotation_nonce is {}", args.nonce, v.nonce);
        }
        if v.pq_guardians != current {
            bail!("--pq-guardians-file is not the PQ guardian set the node serves");
        }
    }
    let binding = args.binding.resolve(args.rand_chain_id).await?;
    let message = if pause {
        pq_gov::rotate_pause_message_in(&binding, args.rand_chain_id, args.nonce, &new_keys[0])?
    } else {
        pq_gov::rotate_pq_message_in(&binding, args.rand_chain_id, args.nonce, new_keys)?
    };
    if args.seed_envs.is_empty() && args.possession_seed_envs.is_empty() {
        bail!("--seed-envs and --possession-seed-envs name no key");
    }
    let mut quorum = Vec::new();
    for var in &args.seed_envs {
        let key = bridge_daemons::pq::PqKey::from_seed_hex(&take_env(var)?)?;
        let index = current
            .iter()
            .position(|k| *k == key.public_key())
            .ok_or_else(|| anyhow!("{var} is not the seed of a key in the current PQ guardian set"))?;
        quorum.push(pq_gov::signature_line(index as u8, &key.sign_raw(&message)));
    }
    let mut possession = Vec::new();
    for var in &args.possession_seed_envs {
        let key = bridge_daemons::pq::PqKey::from_seed_hex(&take_env(var)?)?;
        let index = new_keys
            .iter()
            .position(|k| *k == key.public_key())
            .ok_or_else(|| anyhow!("{var} is not the seed of a new key"))?;
        possession.push(pq_gov::signature_line(index as u8, &key.sign_raw(&message)));
    }
    if !quorum.is_empty() {
        append_lines(&args.out, &quorum)?;
    }
    if !possession.is_empty() {
        let out = args
            .possession_out
            .as_ref()
            .ok_or_else(|| anyhow!("--possession-seed-envs needs --possession-out"))?;
        append_lines(out, &possession)?;
    }
    let collected = if args.out.exists() {
        pq_gov::parse_signature_lines(&std::fs::read_to_string(&args.out)?)?.len()
    } else {
        0
    };
    println!("{what}");
    println!("binding    {}", binding.describe());
    println!("rotation_nonce {}", args.nonce);
    println!("message    0x{}  ({} bytes)", hex::encode(&message), message.len());
    println!(
        "quorum     {} line(s) in {} — the current set of {} needs {}",
        collected,
        args.out.display(),
        current.len(),
        bridge_daemons::pq::quorum(current.len())
    );
    if !possession.is_empty() {
        println!("possession {} line(s) appended", possession.len());
    }
    Ok(())
}

fn addresses(list: &[String]) -> Result<Vec<[u8; 20]>> {
    list.iter()
        .map(|a| address20(a.trim()).with_context(|| format!("address {a}")))
        .collect()
}

fn take_env(name: &str) -> Result<String> {
    let value = std::env::var(name).map_err(|_| anyhow!("{name} is not set"))?;
    std::env::remove_var(name);
    Ok(value)
}

fn read_attestation(path: &PathBuf) -> Result<Vec<u8>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    hex::decode(text.trim().trim_start_matches("0x")).context("attestation is not hex")
}

fn endpoint(name: &str, kind: EvmKind, rpc: &str, contract: &str) -> EvmConfig {
    EvmConfig {
        name: name.into(),
        chain: 2, // unused by a submitter
        kind,
        rpc: rpc.into(),
        contract: contract.into(),
        finality: Finality::Tag("latest".into()),
        start_block: 0,
        max_log_range: 1,
        rpcs: Vec::new(),
        rpc_quorum: None,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    match Cli::parse().command {
        Command::Rotate {
            current,
            new_guardians,
            signer_envs,
            timestamp,
            nonce,
            sequence,
            out,
        } => {
            let current_set = addresses(&current.current_guardians)?;
            let new_keys = addresses(&new_guardians)?;
            if signer_envs.is_empty() {
                bail!("--signer-envs names no key");
            }
            let signers = signer_envs
                .iter()
                .map(|v| GuardianKey::from_hex(&take_env(v)?))
                .collect::<Result<Vec<_>>>()?;
            let timestamp = match timestamp {
                Some(t) => t,
                None => std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs() as u32,
            };
            let body = rotation_body(
                current.current_index,
                &new_keys,
                timestamp,
                nonce,
                sequence.unwrap_or(u64::from(current.current_index) + 1),
            )?;
            let attestation =
                sign_rotation(&body, current.current_index, &current_set, &signers)?.encode();
            let checked = verify_rotation(&attestation, current.current_index, &current_set)?;
            std::fs::write(&out, hex::encode(&attestation))
                .with_context(|| format!("writing {}", out.display()))?;

            println!(
                "rotation   set {} -> set {}",
                current.current_index, checked.new_index
            );
            println!(
                "signed by  guardians {:?} of the current set",
                checked.signer_indices
            );
            for (i, key) in checked.new_keys.iter().enumerate() {
                println!("new [{i}]    0x{}", hex::encode(key));
            }
            println!("digest     0x{}", hex::encode(checked.digest));
            println!(
                "timestamp  {timestamp} (pass --timestamp {timestamp} to reproduce these bytes)"
            );
            println!("bytes      {} -> {}", attestation.len(), out.display());
            println!();
            println!("Submit the SAME file to every chain:");
            println!("  rand-bridge-gov submit-evm  --rpc <ETH RPC> --contract <endpoint> --attestation-file {}", out.display());
            println!("  rand-bridge-gov submit-evm  --rpc <BSC RPC> --contract <endpoint> --attestation-file {}", out.display());
            println!("  rand-bridge-gov submit-tron --api https://api.trongrid.io --contract <endpoint, EVM form> --attestation-file {}", out.display());
            println!(
                "  rand-bridge-cli guardian-set-upgrade --program <PROGRAM> --attestation-file {}",
                out.display()
            );
            println!(
                "  Rand (after the bridged chain is cut): a BridgeAttest carrying this attestation"
            );
        }
        Command::Verify {
            current,
            attestation_file,
        } => {
            let checked = verify_rotation(
                &read_attestation(&attestation_file)?,
                current.current_index,
                &addresses(&current.current_guardians)?,
            )?;
            println!(
                "valid: set {} -> set {}, signed by {:?}, digest 0x{}",
                current.current_index,
                checked.new_index,
                checked.signer_indices,
                hex::encode(checked.digest)
            );
            for (i, key) in checked.new_keys.iter().enumerate() {
                println!("new [{i}]  0x{}", hex::encode(key));
            }
        }
        Command::Cosign {
            current,
            allow_transfer,
            yes,
            attestation_file,
            rand_chain_id,
            pq_guardians_file,
            seed_envs,
            out,
            form,
        } => {
            use bridge_daemons::governance::{describe, verify_for_cosign, Cosignable};
            use bridge_daemons::pq;
            use std::io::IsTerminal;
            let attestation = read_attestation(&attestation_file)?;
            // BR-1002: what is about to be signed, in words, before anything else — then the
            // same verification `verify` runs. No seed is read until both are done.
            println!("About to co-sign, for Rand chain {rand_chain_id}:\n");
            print!("{}", describe(&attestation)?);
            println!();
            let checked = verify_for_cosign(
                &attestation,
                current.current_index,
                &addresses(&current.current_guardians)?,
            )
            .context("REFUSED: this attestation does not verify against the current guardian set, so it is not co-signed")?;
            match &checked {
                Cosignable::Rotation(r) => println!(
                    "verified: a rotation from set {} to set {}, signed by current guardians {:?}",
                    current.current_index, r.new_index, r.signer_indices
                ),
                Cosignable::Deposit { signer_indices, .. } => {
                    println!("verified: a deposit to Rand, signed by current guardians {signer_indices:?}");
                    if !allow_transfer {
                        bail!(
                            "REFUSED: this is a deposit, not a rotation. The guardian daemons \
                             co-sign deposits; pass --allow-transfer to do it by hand"
                        );
                    }
                }
            }
            let mu = checked.digest();
            if !yes {
                if !std::io::stdin().is_terminal() {
                    bail!(
                        "REFUSED: not confirmed. Read the body above, then pass --yes \
                         (standard input is not a terminal, so there is no prompt)"
                    );
                }
                let short = &hex::encode(mu)[..8];
                println!("To co-sign exactly this, type the first 8 hex digits of its digest ({short}…):");
                let mut typed = String::new();
                std::io::stdin().read_line(&mut typed)?;
                if typed.trim().trim_start_matches("0x") != short {
                    bail!("REFUSED: not confirmed");
                }
            }
            let file: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&pq_guardians_file)?)?;
            let pq_guardians: Vec<Vec<u8>> = file["pq_guardians"]
                .as_array()
                .ok_or_else(|| anyhow!("no pq_guardians array"))?
                .iter()
                .map(|k| hex::decode(k.as_str().unwrap_or_default()).context("pq_guardians entry"))
                .collect::<Result<_>>()?;
            let (forms, genesis) = form.resolve(rand_chain_id).await?;
            let keys = seed_envs
                .iter()
                .map(|var| {
                    let key = pq::PqKey::from_seed_hex(&take_env(var)?)?;
                    let index = pq_guardians
                        .iter()
                        .position(|k| *k == key.public_key())
                        .ok_or_else(|| anyhow!("{var} is not the seed of any key in pq_guardians"))?;
                    Ok((index as u8, key))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut outputs = Vec::new();
            if forms.chain_id {
                outputs.push((pq::Form::ChainId, out.clone()));
            }
            if forms.genesis_bound {
                let path = match (&form.out_bound, forms.chain_id) {
                    (Some(p), _) => p.clone(),
                    (None, true) => out.with_extension("bound.json"),
                    (None, false) => out.clone(),
                };
                outputs.push((pq::Form::GenesisBound, path));
            }
            for (f, path) in outputs {
                let m = f.message(&genesis.unwrap_or_default(), rand_chain_id, &mu);
                let found: Vec<(u8, Vec<u8>)> =
                    keys.iter().map(|(i, k)| (*i, k.sign_raw(&m))).collect();
                let quorum = pq::assemble_raw(&found, &pq_guardians, &m).ok_or_else(|| {
                    anyhow!(
                        "{} co-signers, but {} keys need {}",
                        found.len(),
                        pq_guardians.len(),
                        pq::quorum(pq_guardians.len())
                    )
                })?;
                pq::check_raw(&quorum, &pq_guardians, &m)
                    .map_err(|e| anyhow!("self-check failed: {e:?}"))?;
                std::fs::write(&path, serde_json::to_vec(&quorum)?)?;
                let what = match f {
                    pq::Form::ChainId => String::new(),
                    pq::Form::GenesisBound => format!(
                        " genesis-bound (rand-bridge-pq-cosign-3, genesis {})",
                        hex::encode(genesis.unwrap_or_default())
                    ),
                };
                println!(
                    "co-signed mu 0x{} for Rand chain {rand_chain_id}{what} by PQ guardians {:?} -> {}",
                    hex::encode(mu),
                    quorum.iter().map(|s| s.index).collect::<Vec<_>>(),
                    path.display()
                );
            }
        }
        Command::PqList {
            quorum,
            token_index,
            backing,
        } => {
            let b = backing.backing()?;
            let binding = quorum.binding.resolve(quorum.rand_chain_id).await?;
            let m = bridge_daemons::pq_gov::list_message_in(
                &binding,
                quorum.rand_chain_id,
                quorum.nonce,
                token_index,
                &b,
            );
            sign_governance(&format!("ListBacking: token {token_index} += chain {} coin 0x{} ({} decimals), list_nonce {}", b.chain, hex::encode(b.token), b.decimals, quorum.nonce), &binding, &m, &quorum)?;
        }
        Command::PqRegister {
            quorum,
            name,
            symbol,
            salt,
            backing,
        } => {
            let b = backing.backing()?;
            let binding = quorum.binding.resolve(quorum.rand_chain_id).await?;
            let m = bridge_daemons::pq_gov::register_message_in(
                &binding,
                quorum.rand_chain_id,
                quorum.nonce,
                &name,
                &symbol,
                &bridge_daemons::config::hex32(&salt)?,
                &b,
            )?;
            sign_governance(&format!("RegisterBridgedToken: {name} ({symbol}), first backing chain {} coin 0x{} ({} decimals), list_nonce {}", b.chain, hex::encode(b.token), b.decimals, quorum.nonce), &binding, &m, &quorum)?;
        }
        Command::PqUnpause { quorum } => {
            let binding = quorum.binding.resolve(quorum.rand_chain_id).await?;
            let m = bridge_daemons::pq_gov::unpause_message_in(
                &binding,
                quorum.rand_chain_id,
                quorum.nonce,
            );
            sign_governance(
                &format!(
                    "UNPAUSE minting on Rand chain {}, pause_nonce {}",
                    quorum.rand_chain_id, quorum.nonce
                ),
                &binding,
                &m,
                &quorum,
            )?;
        }
        Command::Pause {
            rand_chain_id,
            binding,
            nonce,
            seed_env,
            out,
        } => {
            let key = bridge_daemons::pq::PqKey::from_seed_hex(&take_env(&seed_env)?)?;
            let binding = binding.resolve(rand_chain_id).await?;
            let m = bridge_daemons::pq_gov::pause_message_in(&binding, rand_chain_id, nonce);
            std::fs::write(&out, hex::encode(key.sign_raw(&m)))
                .with_context(|| format!("writing {}", out.display()))?;
            println!("PAUSE minting on Rand chain {rand_chain_id}, pause_nonce {nonce}");
            println!("binding    {}", binding.describe());
            println!("message    0x{}", hex::encode(&m));
            println!("signature  -> {}", out.display());
        }
        Command::PqRotatePq {
            rotate,
            new_pq_guardians_file,
        } => {
            let new = pq_guardians(&new_pq_guardians_file)?;
            sign_rotation_message(
                &format!("ROTATE the PQ guardian set on Rand chain {} to {} keys", rotate.rand_chain_id, new.len()),
                &rotate,
                &new,
                false,
            )
            .await?;
        }
        Command::PqRotatePause {
            rotate,
            new_pause_key,
        } => {
            let new = vec![pq_key_arg(&new_pause_key)?];
            sign_rotation_message(
                &format!("ROTATE the pause key on Rand chain {}", rotate.rand_chain_id),
                &rotate,
                &new,
                true,
            )
            .await?;
        }
        Command::PqCancelRotation {
            rand_chain_id,
            binding,
            nonce,
            kind,
            seed_env,
            out,
        } => {
            use bridge_daemons::pq_gov::{cancel_rotation_message_in, signature_line, RotationKind};
            let key = bridge_daemons::pq::PqKey::from_seed_hex(&take_env(&seed_env)?)?;
            let kind = if kind == "pause" { RotationKind::PauseKey } else { RotationKind::PqGuardians };
            let binding = binding.resolve(rand_chain_id).await?;
            let m = cancel_rotation_message_in(&binding, rand_chain_id, nonce, kind);
            std::fs::write(&out, signature_line(0, &key.sign_raw(&m)) + "\n")
                .with_context(|| format!("writing {}", out.display()))?;
            println!("CANCEL the pending {kind:?} rotation on Rand chain {rand_chain_id}, rotation_nonce {nonce}");
            println!("binding    {}", binding.describe());
            println!("message    0x{}", hex::encode(&m));
            println!("signature  -> {}", out.display());
        }
        Command::PqRotateSubmit {
            kind,
            new_pq_guardians_file,
            new_pause_key,
            quorum,
            possession,
            rand_rpc,
            rand_node,
            dry_run,
        } => {
            use bridge_daemons::pq_gov;
            let v = rotation_view(&rand_rpc).await?;
            let pause = kind == "pause";
            let new = if pause {
                vec![pq_key_arg(new_pause_key.as_deref().ok_or_else(|| anyhow!("--kind pause needs --new-pause-key"))?)?]
            } else {
                pq_guardians(new_pq_guardians_file.as_ref().ok_or_else(|| anyhow!("--kind pq needs --new-pq-guardians-file"))?)?
            };
            // The ledger's shape rules, before anything is sent.
            if pause {
                if v.pq_guardians.contains(&new[0]) {
                    bail!("the new pause key is a PQ guardian's key");
                }
            } else {
                if new.len() != v.guardians {
                    bail!("the new PQ set has {} keys, the guardian set {}", new.len(), v.guardians);
                }
                if v.pause_key.as_ref().is_some_and(|p| new.contains(p)) {
                    bail!("the new PQ set contains the pause key");
                }
            }
            let message = if pause {
                pq_gov::rotate_pause_message_in(&v.binding, v.chain_id, v.nonce, &new[0])?
            } else {
                pq_gov::rotate_pq_message_in(&v.binding, v.chain_id, v.nonce, &new)?
            };
            let lines = pq_gov::parse_signature_lines(&std::fs::read_to_string(&quorum).with_context(|| format!("reading {}", quorum.display()))?)?;
            // Exactly a quorum, lowest indices first, as the ledger counts it.
            let need = bridge_daemons::pq::quorum(v.pq_guardians.len());
            // Lines that verify under the key at their index, then the lowest `need` of them:
            // a bad line does not push a good one out.
            let lines: Vec<_> = lines
                .into_iter()
                .filter(|(i, sig)| {
                    v.pq_guardians
                        .get(usize::from(*i))
                        .is_some_and(|k| bridge_daemons::pq::verify_raw(k, &message, sig))
                })
                .take(need)
                .collect();
            pq_gov::check_quorum_lines(&lines, &v.pq_guardians, &message)
                .context("the quorum lines do not hold for this chain's current set, rotation_nonce and binding")?;
            match (&possession, v.needs_possession) {
                (Some(p), true) => {
                    let lines = pq_gov::parse_signature_lines(&std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?)?;
                    pq_gov::check_possession_lines(&lines, &new, &message)?;
                }
                (None, true) => bail!("this chain requires a proof of possession: pass --possession"),
                (Some(_), false) => bail!("this chain does not take a proof of possession: drop --possession"),
                (None, false) => {}
            }
            // The quorum file handed on holds exactly the lines checked.
            let checked = quorum.with_extension("checked");
            std::fs::write(&checked, lines.iter().map(|(i, s)| pq_gov::signature_line(*i, s) + "\n").collect::<String>())?;
            let mut cmd = std::process::Command::new(&rand_node);
            cmd.args(["bridge-gov", if pause { "rotate-pause" } else { "rotate-pq" }, "submit"]);
            for k in &new {
                cmd.args(["--new-key", &hex::encode(k)]);
            }
            cmd.arg("--quorum").arg(format!("@{}", checked.display()));
            if let Some(p) = &possession {
                cmd.arg("--possession").arg(format!("@{}", p.display()));
            }
            cmd.args(["--rpc", &rand_rpc]);
            println!(
                "checked    {} rotation on Rand chain {}, rotation_nonce {}, {} quorum line(s){}",
                if pause { "pause-key" } else { "PQ guardian" },
                v.chain_id,
                v.nonce,
                lines.len(),
                if possession.is_some() { ", possession" } else { "" }
            );
            println!("binding    {}", v.binding.describe());
            if dry_run {
                println!("would run  {} bridge-gov {} submit --new-key … --quorum @{} --rpc {}", rand_node.display(), if pause { "rotate-pause" } else { "rotate-pq" }, checked.display(), rand_rpc);
                return Ok(());
            }
            let status = cmd.status().with_context(|| format!("running {}", rand_node.display()))?;
            if !status.success() {
                bail!("{} exited with {status}", rand_node.display());
            }
        }
        Command::PqRotateStatus {
            rand_rpc,
            expect_pq_guardians_file,
            expect_pause_key,
            retired_pq_guardians_file,
            retired_pause_key,
            seed_envs,
        } => {
            use bridge_daemons::pq_gov::{fingerprint, rotation_outcome, RotationOutcome};
            let view = rotation_view(&rand_rpc).await?;
            let state = bridge_daemons::rpc::JsonRpc::new(&rand_rpc)
                .call("rand_getBridgeState", serde_json::json!([]))
                .await?;
            let key_list = |v: &serde_json::Value| -> Result<Vec<Vec<u8>>> {
                v.as_array()
                    .ok_or_else(|| anyhow!("not an array"))?
                    .iter()
                    .map(|k| hex::decode(k.as_str().unwrap_or_default()).context("not hex"))
                    .collect()
            };
            let mut pending_pq: Option<(Vec<Vec<u8>>, u64)> = None;
            let mut pending_pause: Option<(Vec<Vec<u8>>, u64)> = None;
            for p in state["pending_rotations"].as_array().map(Vec::as_slice).unwrap_or_default() {
                let at = p["effective_at_secs"].as_u64().ok_or_else(|| anyhow!("a pending rotation without effective_at_secs"))?;
                match p["kind"].as_str() {
                    Some("pq_guardians") => pending_pq = Some((key_list(&p["new_pq_guardians"]).context("new_pq_guardians")?, at)),
                    Some("pause_key") => {
                        let k = hex::decode(p["new_pause_key"].as_str().unwrap_or_default()).context("new_pause_key")?;
                        pending_pause = Some((vec![k], at));
                    }
                    other => bail!("a pending rotation of unknown kind {other:?}"),
                }
            }
            let quorum = view.pq_guardians.len() * 2 / 3 + 1;
            println!("Rand chain {} ({}), rotation_nonce {}", view.chain_id, view.binding.describe(), view.nonce);
            println!(
                "rotation rules: delay {} s, possession {}",
                state["rotation_rules"]["delay_secs"].as_u64().map_or_else(|| "?".into(), |d| d.to_string()),
                if view.needs_possession { "required" } else { "not required" }
            );
            println!("PQ guardian set in force: {} keys, quorum {quorum}", view.pq_guardians.len());
            for (i, k) in view.pq_guardians.iter().enumerate() {
                println!("  [{i}] {}", fingerprint(k));
            }
            match &view.pause_key {
                Some(k) => println!("pause key in force: {}", fingerprint(k)),
                None => println!("pause key in force: none"),
            }
            if let Some((keys, at)) = &pending_pq {
                let prints: Vec<String> = keys.iter().map(|k| fingerprint(k)).collect();
                println!("PENDING PQ set rotation, in force from unix time {at}: {}", prints.join(" "));
            }
            if let Some((keys, at)) = &pending_pause {
                println!("PENDING pause key rotation, in force from unix time {at}: {}", fingerprint(&keys[0]));
            }
            if pending_pq.is_none() && pending_pause.is_none() {
                println!("no rotation is pending");
            }

            let mut failed = Vec::new();
            let mut judge = |what: &str, outcome: RotationOutcome| match outcome {
                RotationOutcome::InEffect => println!("PASS: the expected {what} is in force"),
                RotationOutcome::Pending { effective_at_secs } => {
                    println!(
                        "WAIT: the expected {what} is pending, in force from unix time {effective_at_secs} \
                         unless the current pause key cancels it first"
                    );
                    failed.push(format!("the expected {what} is pending, not yet in force"));
                }
                RotationOutcome::NotRotated => {
                    println!("FAIL: the expected {what} is neither in force nor pending");
                    failed.push(format!("the expected {what} is not on the chain"));
                }
            };
            if let Some(path) = &expect_pq_guardians_file {
                let expected = pq_guardians(path)?;
                let pending = pending_pq.as_ref().map(|(k, at)| (k.as_slice(), *at));
                judge("PQ guardian set", rotation_outcome(&view.pq_guardians, pending, &expected));
            }
            if let Some(arg) = &expect_pause_key {
                let expected = vec![pq_key_arg(arg)?];
                let in_force: Vec<Vec<u8>> = view.pause_key.clone().into_iter().collect();
                let pending = pending_pause.as_ref().map(|(k, at)| (k.as_slice(), *at));
                judge("pause key", rotation_outcome(&in_force, pending, &expected));
            }
            let mut retired = match &retired_pq_guardians_file {
                Some(path) => pq_guardians(path)?,
                None => Vec::new(),
            };
            let had_retired = !retired.is_empty() || retired_pause_key.is_some();
            if let Some(arg) = &retired_pause_key {
                retired.push(pq_key_arg(arg)?);
            }
            let mut still = Vec::new();
            for k in &retired {
                if let Some(i) = view.pq_guardians.iter().position(|g| g == k) {
                    still.push(format!("{} (guardian index {i})", fingerprint(k)));
                }
                if view.pause_key.as_ref() == Some(k) {
                    still.push(format!("{} (the pause key)", fingerprint(k)));
                }
            }
            if had_retired {
                if still.is_empty() {
                    println!("PASS: no retired key is in force");
                } else {
                    println!("FAIL: retired keys still in force: {}", still.join(", "));
                    failed.push(format!("{} retired key(s) still in force", still.len()));
                }
            }
            for name in &seed_envs {
                let key = bridge_daemons::pq::PqKey::from_seed_hex(&take_env(name)?)?.public_key();
                let print = fingerprint(&key);
                if let Some(i) = view.pq_guardians.iter().position(|g| *g == key) {
                    println!("PASS: {name} derives {print}, in force at guardian index {i}");
                } else if view.pause_key.as_ref() == Some(&key) {
                    println!("PASS: {name} derives {print}, the pause key in force");
                } else {
                    println!("FAIL: {name} derives {print}, which is not in force: co-signatures from this seed do not count");
                    failed.push(format!("{name} is not a key in force"));
                }
            }
            if !failed.is_empty() {
                bail!("{}", failed.join("; "));
            }
        }
        Command::PqPublicKey { seed_env } => {
            use sha2::{Digest, Sha256};
            let key = bridge_daemons::pq::PqKey::from_seed_hex(&take_env(&seed_env)?)?;
            let public = key.public_key();
            println!("{}", hex::encode(&public));
            eprintln!(
                "sha256 prefix {}",
                &hex::encode(Sha256::digest(&public))[..8]
            );
        }
        Command::SubmitEvm {
            rpc,
            contract,
            attestation_file,
            key_env,
        } => {
            let attestation = read_attestation(&attestation_file)?;
            let digest = bridge_daemons::crypto::digest(
                bridge_codec::Attestation::body_bytes(&attestation)
                    .map_err(|e| anyhow!("{e:?}"))?,
            );
            let submitter = EvmSubmitter::new(
                &endpoint("evm", EvmKind::Evm, &rpc, &contract),
                &take_env(&key_env)?,
            )?;
            println!(
                "{:?}",
                submitter
                    .guardian_set_upgrade(&attestation, &digest)
                    .await?
            );
        }
        Command::SubmitTron {
            api,
            contract,
            attestation_file,
            key_env,
            fee_limit,
        } => {
            let attestation = read_attestation(&attestation_file)?;
            let digest = bridge_daemons::crypto::digest(
                bridge_codec::Attestation::body_bytes(&attestation)
                    .map_err(|e| anyhow!("{e:?}"))?,
            );
            let submitter = TronSubmitter::new(
                &endpoint("tron", EvmKind::Tron, &api, &contract),
                &take_env(&key_env)?,
                fee_limit,
            )?;
            println!(
                "{:?}",
                submitter
                    .guardian_set_upgrade(&attestation, &digest)
                    .await?
            );
        }
    }
    Ok(())
}
