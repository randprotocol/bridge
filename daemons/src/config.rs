//! One TOML file configures either daemon; each reads the sections it needs.
//! Secrets are never in the file: a section names the *environment variable*
//! that holds its key, and an RPC URL or peer that carries one (a provider's
//! API key) is written with a `${NAME}` placeholder, filled from the
//! environment at load ([`Config::load_with`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::message::Emitters;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Cursors, signatures and relayer progress live here.
    pub data_dir: PathBuf,
    /// Seconds between polls of every source.
    #[serde(default = "default_poll_secs")]
    pub poll_secs: u64,
    pub rand: RandConfig,
    /// Ethereum, BSC and Tron endpoints (Tron through its `/jsonrpc` API).
    #[serde(default)]
    pub evm: Vec<EvmConfig>,
    pub solana: Option<SolanaConfig>,
    pub guardian: Option<GuardianConfig>,
    pub relayer: Option<RelayerConfig>,
    /// The policy `rand-bridge-audit --governance` holds the endpoints to
    /// (BR-3). Optional: absent, the defaults below apply.
    pub governance: Option<GovernanceConfig>,
    /// `${NAME}` placeholders the environment did not fill, as
    /// `(field, NAME)`. Each is left as written; a guardian on a public
    /// chain refuses to start while any remains ([`Config::mainnet_guardian_gaps`]).
    #[serde(skip)]
    pub unresolved: Vec<(String, String)>,
}

/// The first public Rand chain id. Chains 14–19 bind governance to the chain
/// id, 20 onward to the genesis hash (BRG-901, `pq_gov::CHAIN_ID_BINDING_CHAIN_IDS`);
/// both are public chains whose bridge moves real value. Ids below are
/// devnets and retired testnets.
pub const FIRST_PUBLIC_RAND_CHAIN_ID: u64 = 14;

/// Whether a guardian configured for `chain_id` is held to the mainnet guard
/// (BR-601). A config that names no chain is: nothing ties it to a test chain,
/// since the node's id is compared at startup only when one is configured.
pub fn is_public_rand_chain(chain_id: Option<u64>) -> bool {
    chain_id.is_none_or(|id| id >= FIRST_PUBLIC_RAND_CHAIN_ID)
}

fn default_poll_secs() -> u64 {
    10
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RandConfig {
    pub rpc: String,
    /// More providers of the same chain (BR-4). A guardian signs a message
    /// only when `rpc_quorum` of `[rpc] + rpcs` report it identically and
    /// final; one RPC alone still works, with a warning at startup.
    #[serde(default)]
    pub rpcs: Vec<String>,
    /// How many providers must agree; default a majority (`n / 2 + 1`).
    #[serde(default)]
    pub rpc_quorum: Option<usize>,
    /// The 32-byte Rand burn emitter (genesis `bridge.emitter`), hex.
    pub emitter: String,
    /// First burn sequence to look at on a fresh data dir.
    #[serde(default)]
    pub start_sequence: u64,
    /// The Rand chain's `chain_id`. Required by a guardian that co-signs
    /// (`spec/PQ-COSIGNATURE.md`): it is part of what the co-signature is
    /// over, and the guardian must know it without trusting an RPC node.
    pub chain_id: Option<u64>,
    /// The Rand chain's genesis hash (`rand_getGenesisHash`), 64 hex, from the chain's cut
    /// record — never copied from the node it is meant to check. With `chain_id` it says
    /// which Rand chain this daemon works for (BR-1005): every poll of a Rand node checks
    /// both before a burn is read, so a node switched to another chain yields nothing to
    /// sign. `rand-guardian` does not start without both.
    #[serde(default)]
    pub genesis_hash: Option<String>,
}

impl RandConfig {
    /// The configured genesis hash, decoded.
    pub fn genesis(&self) -> Result<Option<[u8; 32]>> {
        self.genesis_hash
            .as_deref()
            .map(|g| {
                hex32(g).with_context(|| {
                    format!("rand.genesis_hash must be the chain's 32-byte genesis hash as 64 hex, got {g:?} (BR-1005)")
                })
            })
            .transpose()
    }

    /// The Rand chain this configuration is for, by id and genesis hash — or the reason a
    /// guardian must not start (BR-1005): a daemon that signs burns has to know which chain's
    /// burns, from its own configuration, and fails closed without it.
    pub fn chain_binding(&self) -> Result<(u64, [u8; 32])> {
        let missing = |field: &str| {
            anyhow!(
                "{field} is not set. rand-guardian signs burns of one Rand chain only and does \
                 not start without rand.chain_id and rand.genesis_hash under [rand] (BR-1005): \
                 set both from the chain's cut record (genesis_hash is what rand_getGenesisHash \
                 serves on that chain, 64 hex), not from the node this daemon reads"
            )
        };
        let chain_id = self.chain_id.ok_or_else(|| missing("rand.chain_id"))?;
        let genesis = self.genesis()?.ok_or_else(|| missing("rand.genesis_hash"))?;
        Ok((chain_id, genesis))
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvmKind {
    /// Ethereum, BSC, anvil: standard JSON-RPC, EIP-1559 transactions.
    Evm,
    /// Tron: logs over `<api>/jsonrpc`, transactions over `<api>/wallet/*`.
    Tron,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmConfig {
    /// A label for logs and cursor files, e.g. `sepolia`.
    pub name: String,
    /// Bridge chain id: 2 Ethereum, 3 BSC, 4 Tron.
    pub chain: u16,
    pub kind: EvmKind,
    /// JSON-RPC URL (for Tron: the API origin, e.g. `https://nile.trongrid.io`).
    pub rpc: String,
    /// More providers of the same chain (BR-4). A guardian signs a message
    /// only when `rpc_quorum` of `[rpc] + rpcs` report it identically and
    /// final; one RPC alone still works, with a warning at startup.
    #[serde(default)]
    pub rpcs: Vec<String>,
    /// How many providers must agree; default a majority (`n / 2 + 1`).
    #[serde(default)]
    pub rpc_quorum: Option<usize>,
    /// The endpoint contract, `0x` + 40 hex (Tron: the EVM form of the address).
    pub contract: String,
    /// `"finalized"`, `"safe"`, or a number of confirmations behind `latest`.
    pub finality: Finality,
    /// First block to scan on a fresh data dir: the deployment block.
    #[serde(default)]
    pub start_block: u64,
    /// Widest `eth_getLogs` range to ask for.
    #[serde(default = "default_log_range")]
    pub max_log_range: u64,
}

fn default_log_range() -> u64 {
    2_000
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Finality {
    Tag(String),
    Confirmations(u64),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolanaConfig {
    #[serde(default = "default_solana_name")]
    pub name: String,
    pub rpc: String,
    /// More providers of the same chain (BR-4). A guardian signs a message
    /// only when `rpc_quorum` of `[rpc] + rpcs` report it identically and
    /// final; one RPC alone still works, with a warning at startup.
    #[serde(default)]
    pub rpcs: Vec<String>,
    /// How many providers must agree; default a majority (`n / 2 + 1`).
    #[serde(default)]
    pub rpc_quorum: Option<usize>,
    /// The bridge program id, base58.
    pub program: String,
    #[serde(default)]
    pub start_sequence: u64,
}

fn default_solana_name() -> String {
    "solana".into()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianConfig {
    /// Where the signature API listens, e.g. `127.0.0.1:7071`.
    pub listen: String,
    /// Environment variable holding this guardian's secp256k1 key.
    #[serde(default = "default_guardian_key_env")]
    pub key_env: String,
    /// Environment variable holding this guardian's 32-byte Dilithium2 seed.
    /// When it is set the guardian co-signs every message addressed to Rand.
    #[serde(default = "default_guardian_pq_env")]
    pub pq_seed_env: String,
    /// Per-transfer and per-window caps this guardian holds every message to
    /// before it signs (BRG-1). Absent, it signs without them and warns.
    pub limits: Option<crate::limits::LimitsConfig>,
    /// The other guardians' signature API origins (BR-502). Before signing
    /// a `(chain, sequence)` it holds no record of, the guardian asks them,
    /// and refuses if one has signed a different body for it — the guard
    /// that survives this guardian's own store being restored from an old
    /// snapshot. Empty: only the local record guards, with a startup warning.
    #[serde(default)]
    pub peers: Vec<String>,
}

fn default_guardian_pq_env() -> String {
    "GUARDIAN_PQ_SEED".into()
}

fn default_guardian_key_env() -> String {
    "GUARDIAN_KEY".into()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayerConfig {
    /// Every guardian's API origin.
    pub guardians: Vec<String>,
    /// The guardian set to assemble under, used when the Rand node does not
    /// serve `rand_getBridgeState` (a rehearsal without a Rand chain).
    #[serde(default)]
    pub guardian_set_index: u32,
    #[serde(default)]
    pub guardian_addresses: Vec<String>,
    /// Environment variable with the EVM-family submitter key (one key for
    /// every EVM chain; Tron may name its own).
    #[serde(default = "default_evm_key_env")]
    pub evm_key_env: String,
    #[serde(default = "default_tron_key_env")]
    pub tron_key_env: String,
    /// Tron `fee_limit` for a release, in sun.
    #[serde(default = "default_tron_fee_limit")]
    pub tron_fee_limit: u64,
    /// Smallest relayer fee (attested, 8-decimal units) worth a release, on
    /// every destination that has no entry in `min_relayer_fee_by_chain`. 0
    /// relays everything.
    #[serde(default)]
    pub min_relayer_fee: u64,
    /// Per destination chain (bridge chain id 2, 3, 4 or 5 as the key): the
    /// smallest relayer fee worth a release there, in attested 8-decimal
    /// units. A release costs this relayer gas on the destination, and gas
    /// differs by chain; a chain without an entry uses `min_relayer_fee`
    /// (monorepo #96).
    #[serde(default)]
    pub min_relayer_fee_by_chain: BTreeMap<String, u64>,
    /// Smallest lock (attested 8-decimal units) this relayer mints on Rand.
    /// A mint costs it a proof and a Rand fee whatever the amount, and a
    /// deposit pays no relayer fee, so this is the only floor on that side.
    /// 0 mints everything.
    #[serde(default)]
    pub min_lock_amount: u64,
    /// Smallest release amount (the burn's attested amount, 8-decimal units)
    /// this relayer delivers, on every destination that has no entry in
    /// `min_release_amount_by_chain`. 0 delivers everything.
    #[serde(default)]
    pub min_release_amount: u64,
    /// Per destination chain (2, 3, 4 or 5): the smallest release amount
    /// delivered there; a chain without an entry uses `min_release_amount`.
    #[serde(default)]
    pub min_release_amount_by_chain: BTreeMap<String, u64>,
    /// `rand-bridge-cli` binary for Solana releases; its signer comes from
    /// `SOL_KEYPAIR` / `SOL_PRIVATE_KEY` in the relayer's own environment.
    pub solana_cli: Option<PathBuf>,
    /// `rand` wallet binary for mints on Rand, and the wallet it pays from.
    pub rand_cli: Option<PathBuf>,
    #[serde(default)]
    pub rand_cli_args: Vec<String>,
    /// `recipient_hash (64 hex) -> rand1… address`, one JSON object. A lock
    /// names only the hash; sealing the deposit note needs the address, so
    /// whoever wants a deposit relayed registers it here (or through the
    /// relayer's `POST /v1/recipients`).
    pub recipients_file: Option<PathBuf>,
    /// Where the recipient registration API listens; unset disables it.
    pub listen: Option<String>,
}

/// What a relayer declines to deliver because delivering it costs more than
/// it is worth (monorepo #96). A message under a floor is skipped, not
/// dropped: it stays pending, its attestation stays valid, and it is
/// delivered as soon as the floor is lowered or another relayer takes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Floors {
    /// Relayer fee floor for a destination without its own entry.
    pub min_relayer_fee: u64,
    /// Relayer fee floor per destination chain (2–5).
    pub min_relayer_fee_by_chain: BTreeMap<u16, u64>,
    /// Smallest lock minted on Rand.
    pub min_lock_amount: u64,
    /// Release amount floor for a destination without its own entry.
    pub min_release_amount: u64,
    /// Release amount floor per destination chain (2–5).
    pub min_release_amount_by_chain: BTreeMap<u16, u64>,
}

impl Floors {
    /// The smallest relayer fee worth a release on `to_chain`. Rand has
    /// none: a mint's relayer fee is record-only there.
    pub fn relayer_fee(&self, to_chain: u16) -> u64 {
        if to_chain == bridge_codec::CHAIN_RAND {
            return 0;
        }
        self.min_relayer_fee_by_chain
            .get(&to_chain)
            .copied()
            .unwrap_or(self.min_relayer_fee)
    }

    /// The smallest transfer amount delivered to `to_chain`: the lock floor
    /// for Rand, the release floor of that chain otherwise.
    pub fn amount(&self, to_chain: u16) -> u64 {
        if to_chain == bridge_codec::CHAIN_RAND {
            return self.min_lock_amount;
        }
        self.min_release_amount_by_chain
            .get(&to_chain)
            .copied()
            .unwrap_or(self.min_release_amount)
    }
}

/// A `[relayer]` per-chain table as `chain -> value`. The keys are the
/// release destinations, bridge chains 2 (Ethereum), 3 (BSC), 4 (Tron) and
/// 5 (Solana); anything else is a typo that would silently leave a chain
/// on the fallback.
fn release_chain_table(table: &BTreeMap<String, u64>, name: &str) -> Result<BTreeMap<u16, u64>> {
    table
        .iter()
        .map(|(key, value)| match key.parse::<u16>() {
            Ok(chain @ 2..=5) => Ok((chain, *value)),
            _ => Err(anyhow!(
                "relayer.{name}: key {key:?} is not a release destination (2 Ethereum, 3 BSC, 4 Tron, 5 Solana)"
            )),
        })
        .collect()
}

impl RelayerConfig {
    /// The floors this section configures, with the per-chain tables keyed
    /// by bridge chain id.
    pub fn floors(&self) -> Result<Floors> {
        Ok(Floors {
            min_relayer_fee: self.min_relayer_fee,
            min_relayer_fee_by_chain: release_chain_table(
                &self.min_relayer_fee_by_chain,
                "min_relayer_fee_by_chain",
            )?,
            min_lock_amount: self.min_lock_amount,
            min_release_amount: self.min_release_amount,
            min_release_amount_by_chain: release_chain_table(
                &self.min_release_amount_by_chain,
                "min_release_amount_by_chain",
            )?,
        })
    }
}

fn default_evm_key_env() -> String {
    "RELAYER_EVM_KEY".into()
}

fn default_tron_key_env() -> String {
    "RELAYER_TRON_KEY".into()
}

fn default_tron_fee_limit() -> u64 {
    150_000_000
}

/// What `rand-bridge-audit --governance` requires of every endpoint's admin.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GovernanceConfig {
    /// Least timelock delay the admin must impose, in seconds (48 h).
    #[serde(default = "default_min_delay_secs")]
    pub min_delay_secs: u64,
    /// Least number of signers a multisig must require.
    #[serde(default = "default_min_threshold")]
    pub min_threshold: u32,
    /// The Squads v4 multisig whose vault must be the Solana admin and
    /// upgrade authority, base58. Unset, the Solana rules fail.
    pub solana_multisig: Option<String>,
    /// Which of that multisig's vaults.
    #[serde(default)]
    pub solana_vault_index: u8,
    /// Per bridge chain (2, 3, 4): the block the admin timelock was deployed
    /// at, where the audit starts reading its `RoleGranted` / `RoleRevoked`
    /// logs. A chain without one fails the role rules.
    #[serde(default)]
    pub timelock_deploy_block: BTreeMap<String, u64>,
    /// Per bridge chain (2, 3, 4): the admin multisig, the only account that
    /// may hold the timelock's proposer, executor and canceller roles
    /// (`0x…`; Tron also `T…`).
    #[serde(default)]
    pub admin_multisig: BTreeMap<String, String>,
}

/// The floors under any `[governance]` policy: the deploy script refuses a
/// delay under 24 h, and a "multisig" of one is a key.
pub const MIN_DELAY_FLOOR_SECS: u64 = 86_400;
pub const MIN_THRESHOLD_FLOOR: u32 = 2;

impl GovernanceConfig {
    pub fn deploy_block(&self, chain: u16) -> Option<u64> {
        self.timelock_deploy_block.get(&chain.to_string()).copied()
    }

    /// The configured admin multisig of `chain`, as 20 bytes.
    pub fn admin_multisig20(&self, chain: u16) -> Result<Option<[u8; 20]>> {
        self.admin_multisig
            .get(&chain.to_string())
            .map(|a| evm_or_tron_address(chain, a))
            .transpose()
    }

    fn validate(&self) -> Result<()> {
        if self.min_delay_secs < MIN_DELAY_FLOOR_SECS {
            bail!(
                "governance.min_delay_secs must be at least {MIN_DELAY_FLOOR_SECS} (24 h), got {}",
                self.min_delay_secs
            );
        }
        if self.min_threshold < MIN_THRESHOLD_FLOOR {
            bail!(
                "governance.min_threshold must be at least {MIN_THRESHOLD_FLOOR}, got {}",
                self.min_threshold
            );
        }
        if let Some(ms) = &self.solana_multisig {
            pubkey32(ms).context("governance.solana_multisig")?;
        }
        let chain = |key: &str, table: &str| -> Result<u16> {
            match key.parse::<u16>() {
                Ok(c @ 2..=4) => Ok(c),
                _ => {
                    bail!("governance.{table}: key {key:?} is not an EVM bridge chain (2, 3 or 4)")
                }
            }
        };
        for key in self.timelock_deploy_block.keys() {
            chain(key, "timelock_deploy_block")?;
        }
        for (key, address) in &self.admin_multisig {
            let c = chain(key, "admin_multisig")?;
            evm_or_tron_address(c, address)
                .with_context(|| format!("governance.admin_multisig.{key}"))?;
        }
        Ok(())
    }
}

/// `0x` + 40 hex on any EVM chain; on Tron (4) also the `T…` base58check form.
fn evm_or_tron_address(chain: u16, s: &str) -> Result<[u8; 20]> {
    if s.starts_with("0x") {
        return address20(s);
    }
    if chain == 4 {
        return tron_address20(s);
    }
    bail!("expected 0x + 40 hex, got {s:?}")
}

/// A `T…` Tron address: base58check of `0x41 ‖ 20 bytes`.
pub fn tron_address20(s: &str) -> Result<[u8; 20]> {
    use sha2::{Digest, Sha256};
    let raw = bs58::decode(s)
        .into_vec()
        .map_err(|_| anyhow!("not base58"))?;
    if raw.len() != 25 || raw[0] != 0x41 {
        bail!("not a Tron address");
    }
    let check = Sha256::digest(Sha256::digest(&raw[..21]));
    if check[..4] != raw[21..] {
        bail!("Tron address checksum mismatch");
    }
    Ok(raw[1..21].try_into().expect("20"))
}

fn default_min_delay_secs() -> u64 {
    172_800
}

fn default_min_threshold() -> u32 {
    2
}

impl Default for GovernanceConfig {
    fn default() -> Self {
        GovernanceConfig {
            min_delay_secs: default_min_delay_secs(),
            min_threshold: default_min_threshold(),
            solana_multisig: None,
            solana_vault_index: 0,
            timelock_deploy_block: BTreeMap::new(),
            admin_multisig: BTreeMap::new(),
        }
    }
}

impl Config {
    /// The `[governance]` section, or its defaults when there is none.
    pub fn governance_policy(&self) -> GovernanceConfig {
        self.governance.clone().unwrap_or_default()
    }

    /// [`Config::load_with`] the process environment.
    pub fn load(path: &Path) -> Result<Config> {
        Config::load_with(path, |name| std::env::var(name).ok())
    }

    /// Reads, fills and checks a config. Every `${NAME}` in an RPC URL
    /// (`rpc`, `rpcs`) or a guardian peer is replaced by `lookup(NAME)`; one
    /// that is unset or empty stays as written and is recorded in
    /// [`Config::unresolved`] — the file still loads, so the operator commands
    /// (`--pause-signing`) work without the provider secrets. Values are never
    /// logged or echoed in errors.
    pub fn load_with(path: &Path, lookup: impl Fn(&str) -> Option<String>) -> Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut config: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        config
            .fill_placeholders(&lookup)
            .with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    fn fill_placeholders(&mut self, lookup: &dyn Fn(&str) -> Option<String>) -> Result<()> {
        let mut unresolved = Vec::new();
        let mut fill = |field: String, value: &mut String| -> Result<()> {
            let (filled, missing) = expand(value, lookup).with_context(|| field.clone())?;
            *value = filled;
            unresolved.extend(missing.into_iter().map(|name| (field.clone(), name)));
            Ok(())
        };
        fill("rand.rpc".into(), &mut self.rand.rpc)?;
        for url in &mut self.rand.rpcs {
            fill("rand.rpcs".into(), url)?;
        }
        for e in &mut self.evm {
            fill(format!("evm.{}.rpc", e.name), &mut e.rpc)?;
            for url in &mut e.rpcs {
                fill(format!("evm.{}.rpcs", e.name), url)?;
            }
        }
        if let Some(s) = &mut self.solana {
            fill("solana.rpc".into(), &mut s.rpc)?;
            for url in &mut s.rpcs {
                fill("solana.rpcs".into(), url)?;
            }
        }
        if let Some(g) = &mut self.guardian {
            for peer in &mut g.peers {
                fill("guardian.peers".into(), peer)?;
            }
        }
        self.unresolved = unresolved;
        Ok(())
    }

    /// The names of the placeholders the environment did not fill.
    pub fn unresolved_vars(&self) -> BTreeSet<String> {
        self.unresolved.iter().map(|(_, name)| name.clone()).collect()
    }

    /// What this config lacks to run a guardian on a public chain (BR-601),
    /// one line each; empty when nothing is missing. Required: every watched
    /// chain (Rand, each `[[evm]]`, `[solana]`) read through at least two
    /// distinct providers at an `rpc_quorum` of at least two (BR-4), Ethereum
    /// and BSC read at `finality = "finalized"` and never at a confirmation
    /// count (monorepo #95), a non-empty `guardian.peers` (BR-502), a
    /// `[guardian.limits]` section (BRG-1), and every `${NAME}` placeholder
    /// filled. An unfilled provider or peer does not count.
    pub fn mainnet_guardian_gaps(&self) -> Vec<String> {
        let mut gaps: Vec<String> = self
            .unresolved
            .iter()
            .map(|(field, name)| format!("{field}: ${{{name}}} is not set in the environment"))
            .collect();
        let mut chain = |what: &str, (urls, quorum): (Vec<String>, usize)| {
            let n = urls.iter().filter(|u| !has_placeholder(u)).count();
            if n < 2 || quorum < 2 {
                gaps.push(format!(
                    "{what}: {n} provider(s) at rpc_quorum {quorum}; a public chain needs at least 2 independent providers (rpcs) at an rpc_quorum of at least 2 (BR-4)"
                ));
            }
        };
        chain("rand", self.rand.providers());
        for e in &self.evm {
            chain(&format!("evm.{}", e.name), e.providers());
        }
        if let Some(s) = &self.solana {
            chain("solana", s.providers());
        }
        gaps.extend(self.evm.iter().filter_map(EvmConfig::finality_gap));
        match &self.guardian {
            None => gaps.push("no [guardian] section".into()),
            Some(g) => {
                if !g.peers.iter().any(|p| !p.trim().is_empty() && !has_placeholder(p)) {
                    gaps.push(
                        "guardian.peers is empty: a first signature is checked against this guardian's own store only (BR-502)"
                            .into(),
                    );
                }
                if g.limits.is_none() {
                    gaps.push(
                        "no [guardian.limits]: signing would be uncapped per transfer and per window (BRG-1)"
                            .into(),
                    );
                }
            }
        }
        gaps
    }

    fn validate(&self) -> Result<()> {
        hex32(&self.rand.emitter).context("rand.emitter")?;
        self.rand.genesis()?;
        check_providers(
            "rand",
            &self.rand.rpc,
            &self.rand.rpcs,
            self.rand.rpc_quorum,
        )?;
        let mut chains = Vec::new();
        for e in &self.evm {
            if !matches!(e.chain, 2..=4) {
                bail!(
                    "evm.{}: chain must be 2 (Ethereum), 3 (BSC) or 4 (Tron)",
                    e.name
                );
            }
            if chains.contains(&e.chain) {
                bail!("evm.{}: chain {} configured twice", e.name, e.chain);
            }
            chains.push(e.chain);
            address20(&e.contract).with_context(|| format!("evm.{}.contract", e.name))?;
            check_providers(&format!("evm.{}", e.name), &e.rpc, &e.rpcs, e.rpc_quorum)?;
            if let Finality::Tag(t) = &e.finality {
                if t != "finalized" && t != "safe" && t != "latest" {
                    bail!("evm.{}: finality must be \"finalized\", \"safe\", \"latest\" or a confirmation count", e.name);
                }
            }
        }
        if let Some(s) = &self.solana {
            pubkey32(&s.program).context("solana.program")?;
            check_providers("solana", &s.rpc, &s.rpcs, s.rpc_quorum)?;
        }
        if let Some(r) = &self.relayer {
            r.floors()?;
        }
        if let Some(g) = &self.governance {
            g.validate()?;
        }
        if let Some(limits) = self.guardian.as_ref().and_then(|g| g.limits.as_ref()) {
            crate::limits::Limits::new(limits)?;
        }
        Ok(())
    }

    /// The emitter table the signing policy checks against.
    pub fn emitters(&self) -> Result<Emitters> {
        let mut endpoints = Vec::new();
        for e in &self.evm {
            let mut word = [0u8; 32];
            word[12..].copy_from_slice(&address20(&e.contract)?);
            endpoints.push((e.chain, word));
        }
        if let Some(s) = &self.solana {
            endpoints.push((bridge_codec::CHAIN_SOLANA, pubkey32(&s.program)?));
        }
        Ok(Emitters {
            rand: hex32(&self.rand.emitter)?,
            endpoints,
        })
    }
}

fn has_placeholder(s: &str) -> bool {
    s.contains("${")
}

/// `value` with each `${NAME}` (NAME: a letter or `_`, then letters, digits,
/// `_`) replaced by `lookup(NAME)`, and the names left unfilled (unset or
/// empty; written back as they were). A malformed placeholder is an error.
fn expand(value: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<(String, Vec<String>)> {
    let mut out = String::with_capacity(value.len());
    let mut missing = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| anyhow!("an unterminated ${{…}} placeholder"))?;
        let name = &after[..end];
        let valid = name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            bail!("a placeholder must be ${{NAME}} with NAME of letters, digits and _, got ${{{name}}}");
        }
        match lookup(name).filter(|v| !v.is_empty()) {
            Some(v) => out.push_str(&v),
            None => {
                out.push_str(&rest[start..start + 2 + end + 1]);
                missing.push(name.to_string());
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok((out, missing))
}

/// `[rpc] + rpcs`, without repeats, in order, and the quorum over them.
pub fn providers(rpc: &str, rpcs: &[String], quorum: Option<usize>) -> (Vec<String>, usize) {
    let mut list: Vec<String> = Vec::new();
    for url in std::iter::once(rpc).chain(rpcs.iter().map(String::as_str)) {
        let url = url.trim().trim_end_matches('/').to_string();
        if !url.is_empty() && !list.iter().any(|u| u.eq_ignore_ascii_case(&url)) {
            list.push(url);
        }
    }
    let n = list.len();
    (
        list,
        quorum.unwrap_or_else(|| crate::sources::default_quorum(n)),
    )
}

fn check_providers(what: &str, rpc: &str, rpcs: &[String], quorum: Option<usize>) -> Result<()> {
    let (list, q) = providers(rpc, rpcs, quorum);
    if list.is_empty() {
        bail!("{what}: no rpc");
    }
    if q == 0 || q > list.len() {
        bail!(
            "{what}: rpc_quorum {q} is not between 1 and the {} distinct RPCs configured",
            list.len()
        );
    }
    // BR-4: a quorum that one operator's URLs can meet alone is a quorum of one.
    if let Some(gap) = crate::providers::independence_gap(what, &list, q) {
        bail!("{gap}");
    }
    Ok(())
}

/// The bridge chains whose nodes report a finalized block of their own, under
/// the `finalized` block tag of `eth_getBlockByNumber`, and which a guardian
/// on a public chain must therefore read at that tag: 2 (Ethereum, Casper FFG)
/// and 3 (BSC, fast finality, BEP-126).
pub const FINALITY_TAG_CHAINS: [u16; 2] = [2, 3];

impl EvmConfig {
    pub fn providers(&self) -> (Vec<String>, usize) {
        providers(&self.rpc, &self.rpcs, self.rpc_quorum)
    }

    /// Why this endpoint's `finality` is not fit for a guardian on a public
    /// chain, if it is not (monorepo #95). A signature cannot be taken back
    /// and a reorged lock can, so on a chain that reports its own finality
    /// ([`FINALITY_TAG_CHAINS`]) a guardian waits for exactly that. A
    /// confirmation count is a guess about block time and proposer turns that
    /// a fork of the chain can make wrong without anyone editing this file:
    /// BSC's 15 dated from 3-second blocks and is under one validator's turn
    /// of 16 blocks today. `"safe"` and `"latest"` are refused with it: both
    /// are ahead of finality.
    pub fn finality_gap(&self) -> Option<String> {
        if !FINALITY_TAG_CHAINS.contains(&self.chain) {
            return None;
        }
        let found = match &self.finality {
            Finality::Tag(tag) if tag == "finalized" => return None,
            Finality::Tag(tag) => format!("{tag:?}"),
            Finality::Confirmations(n) => format!("{n} (a confirmation count)"),
        };
        Some(format!(
            "evm.{}: finality = {found}; chain {} reports its own finality, and a guardian on a \
             public chain signs its locks only at finality = \"finalized\" (monorepo #95)",
            self.name, self.chain
        ))
    }
}

impl SolanaConfig {
    pub fn providers(&self) -> (Vec<String>, usize) {
        providers(&self.rpc, &self.rpcs, self.rpc_quorum)
    }
}

impl RandConfig {
    pub fn providers(&self) -> (Vec<String>, usize) {
        providers(&self.rpc, &self.rpcs, self.rpc_quorum)
    }
}

pub fn hex32(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim_start_matches("0x")).map_err(|_| anyhow!("not hex"))?;
    bytes.try_into().map_err(|_| anyhow!("expected 32 bytes"))
}

pub fn address20(s: &str) -> Result<[u8; 20]> {
    let bytes = hex::decode(s.trim_start_matches("0x")).map_err(|_| anyhow!("not hex"))?;
    bytes.try_into().map_err(|_| anyhow!("expected 20 bytes"))
}

pub fn pubkey32(s: &str) -> Result<[u8; 32]> {
    let bytes = bs58::decode(s)
        .into_vec()
        .map_err(|_| anyhow!("not base58"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected a 32-byte pubkey"))
}
