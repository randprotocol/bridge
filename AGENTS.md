# AGENTS.md

Guidance for agents working in this repository. The README is the user-facing overview;
`docs/architecture.md` is the normative end-to-end design; this file is the durable project
memory: review state, load-bearing invariants, and traps. The sibling repo
(`../fullnode`, package `randprotocol`) has its own AGENTS.md with the fullnode memory —
read it before touching anything there, it is worked on by many sessions in parallel.

- **Public repo hygiene (WEB-502):** no host addresses or SSH host-key fingerprints in tracked files
  or script defaults; scripts read them from `~/.rand-bridge/mainnet-set1/hosts.txt` and
  `~/.rand-bridge/relayer-host/host.txt` (`public <ip>`, `hostkey SHA256:…`) or the environment.

## State as of 2026-11-28 — attack-review fixes (monorepo #95, #96, #99): repository only, NOT deployed

- **Finality (#95).** Every `mainnet/*.toml` reads BSC and Tron at `finality = "finalized"` (BSC
  fast finality; Tron's latest solidified block), as Ethereum already did. The BR-601 guard now
  also refuses a confirmation count, `"safe"` or `"latest"` on bridge chains 2 and 3
  (`EvmConfig::finality_gap`, `FINALITY_TAG_CHAINS`); Tron is changed in the configs but not
  held by the guard. **The hosts still run `finality = 15` / `19`**: the change is one line per
  section per host and the running binaries accept it (`docs/guardian-hosts.md`, "Finality lines
  at the next roll"). A new binary does not start on the old host file.
- **Why 15 was wrong:** BSC's block time is 0.45 s since Fermi (BEP-619) with 16 consecutive
  blocks per validator turn, so 15 confirmations (about 7 s) sat inside one validator's turn.
  The contracts' `consistencyLevel` (15, 19) is informational and stays; never read it as the
  waiting rule.
- **Relayer floors (#96).** `[relayer]` takes `min_relayer_fee_by_chain`, `min_lock_amount`,
  `min_release_amount` and `min_release_amount_by_chain` (`config::Floors`); `min_relayer_fee` is
  the fallback. **Every official client sends a relayer fee of 0** (the wallet's optional field,
  `rand bridge-burn --relayer-fee` default, randbridge.org's guided withdrawal), so the mainnet
  fee floors are 0 on purpose: a positive floor strands those releases until it is lowered.
  Raise the clients' defaults first, then the floor. The amount floors (0.10 lock, 0.05 release)
  are the bound meanwhile; the release floor must stay under the lock floor.
- **Caps (#99).** The endpoints' daily cap is a fixed UTC day: the bound is twice the cap across
  midnight, and a cap can be used up by anyone to delay others. Docs say so; the contract changes
  wait in `docs/mainnet-deployment.md`, "Next endpoint deploy" (rolling window; BR-1001, which
  is on `main` but not in the deployed endpoints).

## State as of 2026-11-20 — chain-22 prep: fullnode e79070a7 (zkVM constraint set 11), NOT cut, NOT deployed

- **Branch `feat/cs11-chain22`** builds against fullnode main `e79070a7` (PR #194's set-11 re-vendor,
  circuits `41d64acd`; #197 `deploy/cutover-fleet-chain22.sh`). CI's `FULLNODE_REF` pins it (it was
  an unpinned `main` checkout); set `v0.8.7` at the tag. Lockfiles: `bridge-codec` /
  `randprotocol-core` path entries 0.8.0/0.8.2 → 0.8.6, nothing else moved.
- **What set 11 touches here: nothing the bridge computes.** `crates/bridge-codec` and
  `randprotocol-core/src/bridge` are byte-identical v0.8.6 → e79070a7; the daemons hash with
  blake3/keccak/sha and sign ECDSA + Dilithium2, never Poseidon2. `vectors/attestations.json` and
  `vectors/pq-cosignatures.json` regenerate byte for byte; the chain-21 governance vectors stay (a
  layout pinned at a real genesis, still true). No guardian or relayer rebuild is needed for set 11.
- **What does move, at the cut** (`daemons/mainnet/cut-chain22.sh`, selftest included):
  `chain_id` 21 → 22 and `genesis_hash` chain 21's → chain 22's (`GENESIS_HASH`, an input: it exists
  only once the chain is cut), the Rand cursor (`BURN_SEQ`), and the relayer's `rand` → v0.8.7
  (`RAND_OLD_SHA` from `status`, `RAND_NEW_SHA` from v0.8.7's signed SHA256SUMS). `bridge-start` of
  the fleet script waits for these (`BRIDGE_ON_CHAIN22=yes`). The repo's `mainnet/*.toml` stay on
  chain 21 until the cut, as at every earlier cut: they mirror the hosts.
- **Trap — every rand1 address changes under set 11.** `pk = H_PK(nk)` is Poseidon2, so the same
  wallet seed has a new address and a new recipient hash on chain 22. A mint to a set-9 address
  (a recipient registered before the cut, or a lock naming its hash) seals a note no set-11 wallet
  can spend. Settle every lock before the cut and decide what the relayer's `recipients` table holds
  on chain 22 (see the PR).

## State as of 2026-10-12 — bridge LIVE on Rand chain 21 (fullnode v0.8.0), cut with `daemons/mainnet/cut-chain21.sh`

- **Rand chain 21** (fullnode **v0.8.0**, tag at `c0878c3f`; genesis
  `ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a`, `binding_domain: 1`) was cut
  2026-10-12 10:22Z, all 26 validators switched 10:31Z; the bridge daemons moved 10:34–10:39Z with
  `daemons/mainnet/cut-chain21.sh` (fullnode `deploy/chain21-bridge-steps.md` and
  `deploy/cut-records/chain21.record` are the record). Chain 20 ran 2026-10-01 06:17Z – 10-12.
- **Carried from the chain-20 snapshot (height 814702, 07:41:55Z):** guardian set 1, `burn_sequence`
  14, inbound floors `{2: 3, 3: 5, 4: 3, 5: 7}`, chain 20's emitters, `bridge.rotation` and
  `bridge.fees` 10/10 bps to fingerprint 89DS-4Q4X-HXSX-MBYW; locked USDT 22 / 23.001999 / 30 / 25 =
  100.001999 == custody == the zUSD carried (three genesis notes). Endpoints unchanged (the
  2026-09-30 Ethereum/BSC/Tron ones, Solana as before).
- **Daemons:** `chain_id = 21` everywhere (the repo's `daemons/mainnet/*.toml` match the hosts since
  this audit's commit; before it guardian-1..6 still said 14 and relayer.toml 20). The relayer
  (systemd `rand-relayer`) runs the **Linux v0.8.0 `rand`** (sha256 `e3a38e74…bbf4`), the 0.6.8 one
  kept as `rand.pre-c21`; guardians 1–6 each run on their own host beside their own chain-21 node,
  7–8 through `mainnet/run-guardians-set1.sh` (`GUARDIAN_PQ_FROM_NEXT=1`). The EVM getlogs-window
  fix (`3400486`) was deployed 2026-10-12 12:22Z. The repo's `relayer.toml` is a template whose
  `rand_cli`/`solana_cli` paths are rewritten for the host copy.
- **Governance on a `binding_domain` chain:** chain 20 and 21 verify only the genesis-bound `…-2`
  layouts (`spec/PQ-COSIGNATURE.md` §8). `rand-bridge-gov pause|pq-unpause|pq-list|pq-register`
  take `--genesis <hex>` / `--rand-rpc <url>` since the BRG-901 fix (branch `audit/v10`); **a
  kept-ready pause file is valid for one chain at one nonce — re-make it for chain 21** with the
  genesis above. The mint co-signature stays chain-id-only, by design — **until the fullnode
  v0.8.11 height-gated fork (monorepo #97, `spec/PQ-COSIGNATURE.md` §9):** from
  `pq_cosign_genesis_bound_from` a node verifies attestation co-signatures over
  `M3 = "rand-bridge-pq-cosign-3" ‖ genesis ‖ chain_id ‖ mu` only. Guardians sign both forms once a
  height is scheduled (`pq_signature` + `pq_signature_bound`), `M3` only from `H + 50 000`; the
  relayer picks by `head + 1 >= H` and retries once with the other form on `PqBadSignature`.
  Vectors: `vectors/pq-cosignatures-genesis.json` (genesis = 32 × 0x22, chain 99), generated and
  checked by `daemons/tests/pq_genesis_vectors.rs`; `vectors/pq-cosignatures.json` is unchanged.
  Roll guardians and the relayer BEFORE the fork height is set.
- **Audit v10 fixes on `audit/v10` (not deployed as of 2026-10-15):** BRG-901 (above); BR-401 — a
  Rand cursor past the chain's `burn_sequence` stops either daemon at startup and is an error on
  every poll, the startup chain-id check is hard (a silent or contradicting node stops the daemon;
  `Restart=always` retries), and `cut-chain21.sh` refuses a `BURN_SEQ` that is not the chain's own
  `burn_sequence` (`RAND_RPC`, default the node-A tunnel). Rolling these needs each host's
  `rand-guardian` / `rand-relayer` binary rebuilt; nothing in the configs changes.

## State as of 2026-10-01 — bridge LIVE on Rand chain 20 (zUSD fees), new endpoints, relayer on a droplet

- **Rand chain 20** (fullnode v0.6.8 `c9c9bd3c`, genesis `6210cf07…5135`, live 06:17 UTC, cut by session
  fullnode-4c) carries the bridge since 06:36 UTC. Chain 19 (v0.6.7, genesis `a3defc93…228a`) ran 03:43–06:0x.
- **Endpoints:** Ethereum + BSC `0x7aF6b17047C1db6cB54347FdEa45cF9179075bfA`, Tron
  `TK6JJv55CCkFjNHq7WwoU91GKaZEiC93me`, Solana `FGA3kY3R…vycu` (unchanged). The 2026-09-19 endpoints are
  PAUSED and retired (custody 0). USDT/USDC enabled, caps 100 / 1,000 per day. Each new EVM-family endpoint's
  sequence 0 is an operator "consume" lock that never mints.
- **Fees (owner ruling, chain 20):** 10 bps of every mint and 10 bps of every burn, taken in zUSD on Rand as
  chain-created notes to the owner's wallet (fingerprint 89DS-4Q4X-HXSX-MBYW, genesis `bridge.fees`); the burn's
  signed body carries `release_amount`. Endpoint `protocolFeeBps` = 0 on all four. This supersedes the
  09-19 "deposits are free / 10 bps USDT skim on release" ruling below.
- **Daemons:** relayer on droplet `rand-relayer-1` (systemd `rand-relayer`, 8 dedicated vCPU, deployer keys
  in `/etc/rand-relayer/env`, Linux v0.6.8 `rand`); guardians 1–6 on their droplets, 7–8 on the laptop
  (reverse tunnel to the relayer). Laptop tools must use the TAGGED macOS v0.6.8 `rand`
  (`~/rand-node-a/bin-v068/rand`); a build from the shared fullnode checkout was stale once. Scripts:
  `daemons/mainnet/cut-chain20.sh` (latest switch), `move-relayer-to-droplet.sh`, `guardian-reverse-tunnel.sh`.
- **Verified:** full USDT e2e on chain 19 (22/22/30/15 USDT round trips + 89 zUSD minted to the owner) and a
  chain-20 round trip with the zUSD fees (1 USDT → 0.999 zUSD + 0.001 fee → 0.998001 USDT). Supply 99.001999
  zUSD == custody. Report `~/Downloads/Rand_Bridge_E2E_Chain19_2026-10-01.pdf`, data
  `docs/e2e-chain19-2026-10-01.csv`. randbridge.org has all four routes open on chain 20.
- **Pending:** the new Tron endpoint's `acceptAdmin` (timelock op `0x816a8de4…2d88`) is executable from
  2026-10-03 04:24 UTC — 3 multisig signatures from `TRON_MSIG_XPRV`; Tronscan source verification needs the
  owner's TronLink; Ethereum/BSC/Solana BR-3 not started; external audit (issue #4) still the gate for raising caps.
- **Traps:** deploy randprotocol.org only with its `server/deploy-site.sh` (a plain rsync broke sign-in);
  node A's RPC (laptop tunnel 8545) is also a prover host now and dropped once — the obs1 archive (tunnel 8548)
  is the fallback; publicnode refuses Ethereum logs older than ~1 day and BSC older than ~1 h.

## State as of 2026-09-30 — new endpoints deployed (dark), custody on Solana, chain 19 pending

- **User go in the bridge session (2026-09-30): redeploy the endpoints and bring the bridge up on Rand
  chain 19.** New Ethereum + BSC `0x7aF6b17047C1db6cB54347FdEa45cF9179075bfA`, new Tron
  `TK6JJv55CCkFjNHq7WwoU91GKaZEiC93me` (R1 reentrancy lock, R3 `setPauser(0)`; bridge `d9cde20`), each
  deployed with set 0 and the public 0→1 rotation replayed: index 1, **set 0 valid on them until
  2026-10-01 12:23:40 UTC — no `setToken` before that.** Solana is not redeployed. Tx table, emitter
  wire forms and the remaining steps: `docs/mainnet-deployment.md` (last section). The runbook this
  follows is `~/.rand-bridge/redeploy/RUNBOOK-2026-09-28.md` (written for chain 16; read 19 for 16).
- **Until the chain-19 cut the OLD endpoints are the live ones** (chain 18 names them): daemons,
  `relayer.toml` and the droplets still point at them. Old custody is 0 on Ethereum, BSC and Tron —
  the Tron 9 USDT was moved by rebalancing through Solana (lock 1 + 8 on Solana, burn seq 7 to Tron).
  All 10 zUSD (a third party's) is now backed by Solana USDT 10. Chain 18 `burn_sequence` 8, Solana
  `sequence` 4.
- **Traps for the rest:** a fresh endpoint replays every old set-1 burn (Ethereum seq 4, BSC seq 5,
  Tron seq 7) once it holds custody — consume each with an operator lock + the replayed release
  before users can lock; that lock is sequence 0, so the chain-19 floors are `{2: 1, 3: 1, 4: 1,
  5: 4}`, never the old endpoints' 2; guardian `signed/` and relayer `done/` stores are keyed by
  (chain, sequence), so archive chains 2–4 before repointing or the guardians halt on a false
  equivocation. The old Tron endpoint's `acceptAdmin` was never executed (admin still the EOA, which
  can pause it); BR-3 has to be redone for the new Tron endpoint.
- **Order ruled by the user (2026-09-30):** cut chain 19 FIRST; once the fleet, all eight guardians
  and the relayer have been healthy for 10 minutes, `setToken` on the new endpoints (never before
  2026-10-01 12:23:40 UTC), then at once the consume step, then the round trips. So the cut runs with
  the new endpoints at sequence 0 (`FLOOR_AHEAD_OK=1`, `MIN_INBOUND_2/3/4=1`) and the daemons' cursors
  start at sequence 1 from the deploy blocks (an EVM source skips a lower sequence as already seen).
  Cut scripts: fullnode branch `feat/chain19-cut` (`358bca3`); chain 19 runs on the released v0.6.7.
  The wallet apps are aimed at 19 on clients `feat/chain-19-default`; 0.6.6 ships at the cut.
- **The relayer moves to a droplet right after the cut (user ruling):** `rand-relayer-1` (sgp1,
  4 vCPU / 8 GB, SSH-only firewall; IPs in `~/.rand-bridge/relayer-host/host.txt`), paying gas with
  the deployer keys, copied there at the user's choice. Provisioned and built on 2026-09-30, no key on
  it yet. randbridge.org had lost the laptop (its tailnet address went stale), so the site's deposits
  are off until the relayer is reachable again. Stop the laptop relayer before starting the droplet
  one: two relayers on one EVM key fight over nonces.
- The laptop daemons had been down since 09-29 08:22 UTC (reboot); restarted 09-30 12:20 UTC on
  chain 18 (chain 16, 17 and 18 cutovers were run by fullnode sessions; `chain_id = 18`, relayer CLI
  `~/rand-node-a/bin-v067rc1/rand`). First mints and burn on the gas-model chain passed.

## State as of 2026-09-26 — bridge on Rand chain 15

- Chain 14 stopped 13:04 UTC; chain 15 (genesis `cc30e085…b6b8`, fullnode dd2ccbe) carries the bridge:
  guardian set 1 at index 1, burn sequence 7, `pq_guardians` = the droplets' pq-next keys + laptop
  `pq-next-{7,8}.seed`, 10 zUSD carried over (locked Tron USDT 9 / Sol USDT 1). All daemons moved with
  `daemons/mainnet/cut-chain15.sh`; `chain_id = 15` everywhere; relayer CLI `~/rand-node-a/bin-dd2ccbe/rand`,
  300 RAND on chain 15. Audit clean on 15. Before the cut the tester's 26 zUSD were burned and released.

## State as of 2026-09-26 — BR-3 on Tron: timelock deployed, handover proposed

- User go in the bridge session: Tron steps 0–3 of `docs/governance.md` §4 ran on mainnet. Timelock
  `TKmds8i5UPQDaV3YghCVJUMomHeQzJzV7k` (pinned code, 48 h, deploy block 86582871), `pauser()` =
  `TCimv6…LG58`, `pendingAdmin()` = the timelock; `admin()` is still `TWoyj…9mh` until the accept.
  Tx table in `docs/mainnet-deployment.md`. EVM, BSC and Solana BR-3 steps not run.
- The Tron multisig accounts and signers are children of ONE xpub (`TRON_MSIG_XPUB`,
  `TRON_ADMIN_MULTISIG`, `TRON_PAUSE_MULTISIG`, `TRON_MSIG_SIGNER_1..5` in `~/.zshrc`) — user ruled
  this fine for now; the multisig is nominal until the signers are separate people/devices.
- `/0` and `/1` are multi-signature since 2026-09-26 (admin 3/5 + 3/5, pause 3/5 + 2/5, signers /2–/6).
  The user pasted the xprv into the bridge session to sign those updates: that one secret controls
  every signer, so the Tron multisigs are one key until the signers are re-keyed on separate devices.
  acceptAdmin scheduled 2026-09-26 12:41 UTC (op 0x41295d32…9a75); `timelock-execute-accept` from
  2026-09-28 12:41 UTC, 3 signers. Admin multisig holds ~45 TRX for it.

## State as of 2026-09-25 — guardian set 1: eight guardians, six on droplets

- **Set 0 → set 1 rotated on all five chains** (user go, 2026-09-25). Set 1 has 8 keys, quorum 6:
  indices 0–5 run on droplets `rand-guardian-1..6`, 6–7 on the laptop. Tx table in
  `docs/mainnet-deployment.md`, operation in `docs/guardian-hosts.md`. Each droplet runs its own
  chain-14 node (no shared Rand RPC, since a lying RPC would get a release signed) and holds the
  chain-14 PQ seed at its own index. The PQ set itself is unchanged until the chain-15 cut.
  Set 0 stays valid for transfers until about 2026-09-26 03:35 UTC.
- **Droplet IPs are NOT in this repo (it is public):** `~/.rand-bridge/mainnet-set1/hosts.txt`.
  The relayer reaches droplet guardians through `daemons/mainnet/guardian-tunnels.sh`
  (127.0.0.1:7171-7176). Start the relayer with `daemons/mainnet/run-relayer.sh`. Before 09-25
  it had been running since 09-24 **without EVM/Tron keys** (releases there were skipped).
- **publicnode log windows:** BSC is about 1 h, Ethereum about 1 day. The set-0 guardians and the
  relayer were stuck on Ethereum/BSC from about 09-21 to 09-25 (403s). Nothing was missed, because
  `sequence()` stayed at 2. Moving a cursor forward is safe only after that check.
- BR-4 was open then (see `docs/guardian-hosts.md`). BR-3 (multisig signers) is on hold until the
  user decides who holds the Ledgers.

## State as of 2026-09-20 — LIVE: whitelisted, first mainnet round trip passed

- **Rand chain 14 carries the bridge** (genesis `1cff3b7d…c7ff`, fullnode build `b3c594c` = `a2c9896`
  + deploy-only commits; `feat/rpl` + `feat/bridge-hardening` landed linearly). Genesis has guardian
  **set 0** and `pq_guardians` = the set-1 operators' Dilithium2 keys; the daemons file a
  co-signature under whichever PQ-list position it verifies at, so this works unrotated. zUSD
  ("Shielded USD", index 1, 8 dp) was registered by transaction and its seven backings listed with
  PQ quorums signed here (`~/.rand-bridge/mainnet-zusd/zusd-{0-register,1..6}.json`). The 09-19
  launch blocker (redirected `BridgeBurn`) is fixed in chain 14 — `zusd_e2e` phase 5 pins it.
- **`setToken` is done on all four endpoints**, all seven tokens, caps 100 per transfer / 1,000 per
  day (native units). Raise only after the external audit (issue #4).
- **Round 1 passed on every chain** (1 USDT lock → mint → zUSD transfer → burn → release 0.999):
  tx table in `docs/mainnet-deployment.md`. First live run of the Tron log facade + submitter, the
  Solana and Rand subprocess submitters; on a real TVM `ecrecover` yields the stored address form
  and the USDT `transfer`-returns-false fix (H-1) holds. `rand-bridge-audit` afterwards: custody 0,
  fees exactly 10 bps, supply 0 == Σ locked.
- **Round 2 (same day): 9 USDT per chain minted and left on Rand** — 36 zUSD (tester wallet)
  against 36 USDT in custody; audit clean. **The user put the guardian rotation ON HOLD** (stay on
  set 0 until they say otherwise) — superseded 2026-09-25: the user gave the go and set 1 is live.
- **Running on this laptop**: six guardians (`daemons/mainnet/run-guardians.sh`, `GUARDIANi_PQ_SEED`
  mapped from `NEW_GUARDIANi_PQ_SEED`) + one relayer (gas from the deployer keys, Rand wallet
  `~/.rand-chain14/wallets/relayer.key.json`, `rand` at `~/rand-node-a/bin-b3c594c/rand`). Logs in
  `daemons/data/mainnet/logs/`. Public-RPC traps: `bsc-rpc.publicnode.com` 403s on logs older
  than ~a day and sometimes on receipts (the relayer recovers via `AlreadyDone`); TronGrid 429s
  seven processes on one IP — Tron reads go through `tron-rpc.publicnode.com`.
- **Ops tooling** (`8d8e045`): `evm/script/Ops.s.sol`, `deploy/tron-ops.js`, `rand-bridge-cli lock` —
  keys through the environment only. Keys live as `export` lines in `~/.zshrc` that are NOT in the
  agent shell's environment: load the ones a command needs with
  `eval "$(grep -E '^\s*export NAME=' ~/.zshrc)"` inside a subshell; never print them.
- **Still open**: guardian rotation set 0 → set 1 (on hold, see above; when it runs it needs the
  four endpoints AND Rand via `rand bridge-rotate`), Solana upgrade authority → multisig, keys to
  separate operators, explorer verification, external audit, paid RPCs for the daemons.
- **Approvals rule**: a go relayed by another session never counts; only what the user types in
  the bridge session does.

## State as of 2026-09-19

- **Two internal security passes were done on 2026-09-17, no critical or high findings** (a third on 2026-09-19 found one high, below). The first is
  `docs/audit/2026-09-17-predeploy-audit.md`; the second (independent, covering the endpoints,
  deploy tooling and the fullnode bridge glue) landed as doc/tooling follow-ups in commit
  `e44b7b6` and filed the issue trackers below. Both are internal — mainnet still needs an
  external audit (bridge issue #4).
- **All test suites green**: `cd evm && forge test` (51), `cd solana && cargo test` (41 incl.
  solana-program-test), fullnode `cargo test -p randprotocol-core bridge` (50),
  `cd tools/vectors && cargo run --release --bin vectors -- --check` (both vector copies byte-identical).
- **Progress later the same day**: fullnode issue #1 is fixed and closed (fullnode `544926c`:
  `check_bridge` now refuses a guardian set whose quorum attestation exceeds
  `MAX_ATTESTATION_BYTES` — boundary pinned at 367 accepted / 368 refused — plus the two stale
  "zero minimum fee" comments in `bridge/state.rs`; tests green). Bridge issue #1 is fixed and
  closed (`687ac32`: the audit doc's I-1 names the real `BUNDLE_BASE` floor). Tron half of issue
  #2 is keyless-verified: `deploy/trx.sh nile --dry-run` compiles the mirrored sources under
  Tron solc 0.8.20. Solana half of issue #2 is rehearsed on **localnet**: `deploy/sol.sh localnet
  --yes` ran end to end against `solana-test-validator` (deploy, `Initialize`, `show`, `pause`/
  `unpause`, `set-token` with a fresh SPL mint; emitter wire form = program id bytes). Two
  findings fixed on the way: `sol.sh` demanded the EVM-form `ADMIN` it never uses (moved into
  `evm.sh`/`trx.sh`), and `cargo build-sbf` defaults to SBPF v0, which a default test validator
  (SIMD-0500 active) refuses — the script now builds `--arch v3`, live on devnet and mainnet.
  **Broadcast testnet deployments are blocked on user-funded keys** (no `deploy/.env` on this
  machine): Sepolia/BSC-testnet/Nile need the user's key + faucet funds; Solana devnet has a
  throwaway deployer ready at `deploy/keys/solana-devnet-deployer.keypair.json` (git-ignored,
  pubkey `7kNdfwrnwMnsgwMfTS4Sp19N9MXSK37MqyjvnV6udD4y`, 0 SOL) — the RPC airdrop is
  rate-limited from this IP; fund it at faucet.solana.com, then
  `SOL_KEYPAIR=deploy/keys/solana-devnet-deployer.keypair.json SOL_ADMIN=<that pubkey>
  RAND_EMITTER=... GUARDIANS=... deploy/sol.sh devnet`.
- **Third pass, 2026-09-19** (`docs/audit/2026-09-19-reaudit.md`): one **high, fixed** — Tron
  mainnet USDT's `transfer` moves funds and returns `false`, which `SafeTransfer` rejected, so a
  lock would have been a one-way door; `release` now pays through `_push` (return data ignored,
  the bridge's balance must fall by exactly the amount). Also fixed: release to `address(this)`,
  `DecimalsChanged`, `TooManyGuardians` (> 255), and the deploy-tooling lows (keys un-exported,
  genesis-block/genesis-hash network identification on Tron/Solana, mainnet gates, anchored
  TronBox address, root `.gitignore`, record-before-verify, pinned forge-std). Medium, documented:
  **an attestation does not name its network — never share a guardian key or `RAND_EMITTER`
  between testnet and mainnet** (spec §3.5; `check_network_separation` enforces it against the
  deployment records). Open lows O-1..O-5 in that doc (Solana `n >= 9` needs v0 tx + ALT, no
  on-chain set-size bound, no Solana `SetPauser`, `Lock` sequence griefing, sub-unit dust).
  Suites: forge 43, solana 40, fullnode bridge 50, vectors OK. Licence is now GPL-3.0-only
  (`7343e2c`), matching the fullnode.
- **Fees added 2026-09-19**: 10 bps on release on EVM/Tron and Solana (forge 51, solana 41 tests;
  the legacy tests run fee-free via `setProtocolFee(0)` in their setup); a first cut that also
  skimmed locks (`3ad92f1`) was reverted the same day on the user's ruling that deposits are free.
  The RAND side is fullnode `142e1f7` on `origin/main` (fast-forwarded from branch
  `bridge-burn-fee`): `BRIDGE_BURN_FEE = 10 * BUNDLE_BASE`, wallet default, docs, pinned tests.
  Core bridge/gas tests, the wallet flow (4 tests, 889 s) and the cluster's
  `bridge_mint_deposits_a_note_and_a_burn_spends_it` (real proofs) are green; the 21 node-lib
  aggregation tests could not run (no `RECURSION_FIXTURES` cache on this machine — unrelated to
  the fee). The shared checkout's *local* `main` is still at `a941774`: it held another
  session's 145-file uncommitted diff, so git refused the fast-forward; that session must
  `git pull --rebase`. With aggregation on, the proposer keeps only `BUNDLE_BASE` and the rest
  becomes the aggregator's share (`ledger/mod.rs` ~1078) — revisit if the bridge
  chain enables aggregation. It ships with the chain cut that first carries a `bridge` section.
- **LAUNCH BLOCKER (2026-09-19, open): a Rand `BridgeBurn` can be redirected** — a transaction has
  no signature and a bundle proof does not commit to its action, so any gossip peer can rewrite
  `to` / `relayer_fee` and steal the release (`docs/audit/2026-09-19-reaudit.md` §5). Fix is in the
  fullnode (action-binding public words, session `fullnode-fc`, branch `rpl`, ships with chain 14).
  **Do not call `setToken` on any mainnet endpoint until that session reports the fix reviewed and
  the "redirected BridgeBurn copy is refused" case passing.** The Rand side is also becoming ONE
  pooled token, zUSD, with seven backings and per-backing `locked` counters (== endpoint custody);
  bridged-asset transfers and per-asset supply do not exist on fullnode main yet.
- **Design review of 2026-09-18 and the plan that follows:** `docs/bridging-architecture-review-notes.md`
  (option C: own bridge + Dilithium2 co-signature + verifier threshold + Rand-side limits + S3 id;
  nothing in it touches a deployed endpoint, but it is all consensus work that belongs in the
  chain-14 genesis or needs a custody-carrying migration later).
- **MAINNET ENDPOINTS ARE DEPLOYED (2026-09-19)** — addresses, tx hashes and the matching Rand
  genesis `bridge` section are in `docs/mainnet-deployment.md`. Ethereum and BSC
  `0xd6EBD21C3dF90c9175EBdc8d6b377a9361604892`, Tron `TAqq2i8KfYpACPUc9f5e2gAjdSgXqmPpkU`, Solana
  `FGA3kY3RjfDKjUszJESMYtYXAbsnkFhhoxM3Mb34vycu` (`declare_id!` now names it — do not let a
  localnet/devnet rehearsal overwrite it in a commit). `RAND_EMITTER =
  keccak256("rand-bridge-mainnet-burn-emitter")`. **No token is whitelisted and no Rand chain
  carries the bridge yet**, so nothing can move. Still to do: Solana upgrade authority → multisig,
  `setToken` (USDT only on Tron; small caps first), the Rand chain cut, guardians + relayer
  running, explorer verification of the EVM sources. All six guardian keys, the admin keys and
  the deployer keys are currently held on one machine — the 5-of-6 is nominal until the
  keys move to separate operators (rotation tooling does not exist yet). The program keypair is
  `deploy/keys/solana-mainnet-beta-program.keypair.json` (git-ignored).
- **Testnet deployment is configured and blocked only on faucet funds** (2026-09-19):
  `deploy/.env` (mode 600, git-ignored) holds one EVM key for Sepolia + BSC testnet
  (`0x278071824AD2051b8503d62Aa9c6e5eC12CE0B8D`, also `ADMIN` and `PAUSER`), a Tron key
  (`TYToFBuiEEPFasMc7NBxF54KRkQX7o79nh`), the Solana devnet deployer below, six **testnet-only**
  guardian keys (`deploy/keys/testnet-guardians.json`) and `RAND_EMITTER =
  keccak256("rand-bridge-testnet-burn-emitter")`. All four `--dry-run`s pass from it; every
  address held 0 on every network when last checked. Mainnet uses `DEPLOY_ENV_FILE` with fresh
  guardian keys and emitter. Costs and what gets deployed: `docs/deployment-costs.md` (~$540 to
  fund a mainnet deployment; testnets free).
- **Daemons built 2026-09-19** (`daemons/`, `1f020fb`): `rand-guardian` + `rand-relayer`; signing
  and assembly reproduce the shared ok vectors byte for byte; a lock and a release run against the
  real `EthereumRandBridge` on anvil (`cargo test` in `daemons/`, needs Foundry). Untested paths:
  Tron log facade + submitter, Solana (`rand-bridge-cli release`) and Rand (`rand bridge-mint`)
  subprocess submitters. No rotation tooling. Real USDT/USDC fork tests:
  `FOUNDRY_PROFILE=fork ETH_FORK_URL=… BSC_FORK_URL=… forge test --match-contract ForkTokensTest`.
- **Issue trackers** (created 2026-09-17, both were empty before):
  - `randprotocol/bridge` #1 stale fee-floor claim in the audit doc (closed, `687ac32`) ·
    #2 testnet round trips (closed 2026-09-28 as not planned: mainnet launched directly, the round
    trips and the rotation ran there) · #3 guardian + relayer daemons (closed 2026-09-28: live since
    09-20, every submit path exercised) · #6 sub-unit dust O-5 (closed 2026-09-28: fullnode `fec2947`
    refuses a burn that is not a whole release unit) · **open:** #5 Solana lows O-1..O-4 (fixed in
    code, not deployed: `docs/solana-upgrade.md`, daemons before the program) ·
    #4 external-audit gate
  - `randprotocol/fullnode` #1 genesis `check_bridge` guardian-count bound (closed, `544926c`) ·
    #2 no forward bound on block timestamps · #3 deposit-note commitment front-running (closed) ·
    #4 mempool re-check gaps
- **Key commits**: `13dc315` (S3 + RAND-rename rewrite of all docs, deploy scripts, first audit),
  `e44b7b6` (second-pass follow-ups: `deploy/evm.sh` key handling, spec advisory-fields note,
  README/architecture security notes).

## Load-bearing invariants (do not regress)

Parity across all verifiers is the security property; change these everywhere or nowhere
(`docs/architecture.md` §11 is the normative list):

- `mu = keccak256(keccak256(body))` over the exact wire body; low-s only; recovery id 0 or 1;
  quorum `n*2/3 + 1`; signature indices strictly increasing and each `< n`.
- A rotation is signed by the **current** set (grace window covers transfers only), carries
  `new_index == current + 1`, unique non-zero keys; a superseded set expires after 86,400 s.
  A rotation's body `sequence`/`nonce`/`consistency_level` are **advisory** — no verifier
  checks them (spec/ATTESTATION.md §3.6).
- Emitter binding on `(emitter_chain, emitter_address)`; the governance emitter
  (`keccak256("rand-bridge-governance")`, pinned literal everywhere) is distinct from the Rand
  burn emitter. EVM-family addresses are left-padded 20-byte; the upper 12 bytes are checked on
  the way out of Rand and into an endpoint.
- `fee <= amount`; zero attested/denormalized amounts refused; attested amount `<= u64::MAX`
  (a Rand note's amount is a `u64`) on every lock and mint.
- Effects before interactions on every release; custody counters bound releases to what the
  endpoint actually holds; locks measure the received balance delta (fee-on-transfer rejected),
  and EVM/Tron releases measure the paid delta and **ignore the token's return value** (Tron USDT
  returns `false` from a successful `transfer`).
- **Fees (user ruling 2026-09-19, `docs/architecture.md` §3.5): a deposit is free — no stablecoin,
  no RAND; only unbridging pays.** On the burn: `gas::BRIDGE_BURN_FEE` = 0.01 RAND (the
  `BridgeBurn` floor; `BridgeAttest` stays at `BUNDLE_BASE`, paid by the relayer). On the release:
  10 bps of the token (default, cap 100), an endpoint-side skim that is never in the attestation,
  taken from the gross amount **before** the relayer fee (`relayer = min(fee, amount - protocol
  fee)`, so it can neither be dodged nor brick a release). Locks must never skim. Fees live in
  `accruedFees` / `accrued_fees`, outside custody; `withdrawFees` can never reach custody. Same
  arithmetic on EVM and Solana — change both or neither.
- Guardian keys and the Rand emitter are per network: nothing in an attestation names testnet or
  mainnet.
- Guardian-set size: Solana's `MAX_GUARDIANS` = 10 (1,231 of 1,232 bytes at a seven-signature
  release, measured by `tests/sbf_compute.rs`); EVM and Tron stop at 255 and the fullnode's 16 KiB
  attestation cap admits ~253. That breaks the every-verifier-or-none parity rule, a knowing
  exception pending the owner's decision, because the EVM contracts cannot be upgraded.
  `rand-bridge-gov` and `deploy/lib.sh` hold 10. **Never rotate above 10** (launch: 6): EVM would
  apply it, Solana would refuse it, and Solana's releases stop until a program upgrade.

## Verified fullnode facts (main, post-S3, post-RAND-rename)

- Bridged holdings are **shielded notes** (no per-account balances); the asset registry maps
  `blake3("rand-bridge-asset" || chain BE || token)` to a dense `u32` index (0 = RAND). Mints are
  **gross** (relayer fee is record-only on Rand, paid only on source-chain release). Deposit
  `to` is the 32-byte `recipient_hash` of the recipient's full shielded address (chain 12; chain
  11's `ReceiverId` form, resolved via `Ledger::resolve_pk`, was reverted at fullnode `17db41d`).
- `Action` bincode tags: `BridgeAttest = 7`, `BridgeBurn = 8` (Bond/Unbond/Withdraw took 4-6).
- Fee floors: `BridgeAttest = BUNDLE_BASE`, `BridgeBurn = BRIDGE_BURN_FEE` = 0.01 RAND (fullnode
  `142e1f7`; covers the base for both of the burn's bundles).
- RPC: `rand_getBridgeState`, `rand_getAssets` (no param, registry rows), `rand_getBridgeBurn`,
  `rand_bridgeAssetId`. `rand_getAssetBalance` is **removed** (method-not-found).
- Storage CFs: `bridge_spent`, `bridge_burns`, `meta["bridge_state"]`; no `bridge_balances`.
- `BridgeBurn` = `{ asset_bundle, asset: u32, amount: u64, relayer_fee: u64, to_chain, to }`;
  burn checks: asset match, `burn == amount`, zero asset-bundle fee, disjoint
  nullifiers/commitments, zk proof last; `check_burn` screens the recipient (zero / EVM padding).

- **Solana messages live at two addresses.** `["msg", sequence]` from `Lock`, and
  `["keyed-msg", owner, nonce]` from `LockKeyed`, found through `["msg-page", sequence / 64]`. Do
  not add an account derived from the sequence to a lock (a transaction must name it, which is the
  griefing). `MESSAGE_PAGE_SLOTS` is repeated in `daemons/src/sources/solana.rs`, and no struct in
  `state.rs` may grow, because `load` refuses trailing bytes. Upgrade order:
  `docs/solana-upgrade.md`.

## Repo workflow traps

- **HEAD moves mid-task.** Parallel sessions work in this checkout; commits appeared under a
  running audit before. Re-check `git status` / `git log main` before trusting any earlier file
  read; if a doc seems to contradict your notes, re-read it.
- **Never put a key in argv.** `cast wallet address` only accepts a key as an argument (no env,
  no stdin) — `deploy/evm.sh` deliberately does not derive the deployer (Deploy.s.sol logs it);
  `DEPLOYER_ADDRESS` (non-secret) enables the pre-flight balance line. All deploy scripts pass
  keys through the environment only.
- Commit messages with heredoc quoting broke once; write the message to a file and
  `git commit -F`.
- Toolchains on this machine: foundry + cargo present; Solana CLI (agave 4.2.2, platform-tools
  v1.54, `spl-token`) at `~/.local/share/solana/install/active_release/bin` — **not on PATH by
  default**, export it first; **no Tron toolchain installed globally** (TronBox installs locally
  into `tron/node_modules` via `deploy/trx.sh --dry-run`). Solana program is tested natively via
  solana-program-test; the Tron endpoint is exercised only under EVM semantics.
- **Build the Solana program with `cargo build-sbf --arch v3`.** The v0 default deploys on
  devnet/mainnet today but a default `solana-test-validator` refuses it (SIMD-0500 active
  locally, pending on the public clusters). `deploy/sol.sh` does this; a localnet rehearsal
  rewrites `declare_id!` to a throwaway id and writes `deploy/deployments/solana-localnet.json` —
  revert both afterwards, they are not deployment records.
- `solana/programs/rand-bridge` depends on `bridge-codec` **by path** into `../fullnode` — the
  fullnode checkout must sit beside this repo or nothing builds.
