# Rand bridge daemons

The off-chain half of the bridge (`docs/architecture.md` §4): nothing moves a token until a
guardian quorum has signed a message and someone has submitted the result.

| binary | who runs it | what it holds |
|---|---|---|
| `rand-guardian` | each of the six guardians, **one per host, one key per host** | a guardian key (env only) |
| `rand-relayer` | anyone; the bridge is permissionless | gas keys for the chains it submits to |

```
source chain ──MessagePublished / PostedMessage / rand_getBridgeBurn──▶ guardian ×6
                                                                          │ sign mu = keccak256(keccak256(body))
relayer ◀──GET /v1/signature/{emitter_chain}/{sequence}───────────────────┘
   │ quorum (n*2/3+1), indices strictly increasing
   ├─▶ to_chain 1      rand bridge-mint        (the Rand wallet seals the note and proves the fee bundle)
   ├─▶ to_chain 2,3    release(bytes)          (EIP-1559, signed here)
   ├─▶ to_chain 4      release(bytes)          (Tron HTTP API; the node-built tx is re-hashed and checked before signing)
   └─▶ to_chain 5      rand-bridge-cli release (creates the token accounts first, then ComputeBudget + Release)
```

## Guardian

- Reads each source only at the chain's **own finality** (`finality` in the config): the
  `finalized` block tag on Ethereum, on BSC (fast finality, BEP-126) and on Tron (the latest
  solidified block); Solana at `finalized` commitment; a Rand block is final when it commits.
  `finality` also takes a count of blocks behind the head, for a test chain. On a public Rand
  chain the guardian does not start with a count, `"safe"` or `"latest"` on Ethereum or BSC
  (monorepo #95): a count encodes a block time and a proposer turn length that a fork of the
  chain changes. BSC's former 15 blocks dated from 3-second blocks; at 0.45-second blocks with 16
  consecutive blocks per validator turn it was under one validator's turn. If a chain's finality
  stalls, the `finalized` block stops moving and the guardian waits with it.
- Reads each chain through **several providers** when `rpcs` is configured (BR-4). Every provider
  scans the same range, capped at the safe head a quorum of them reach (the `rpc_quorum`-th
  highest), and only what `rpc_quorum` of them (default a majority) report identically is read:
  the cursor moves to the range's end only on full agreement, else just past the longest agreed
  prefix (the lowest block among the agreeing providers), else not at all. A provider that errors
  agrees with nothing. So one provider can neither get an invented or altered lock signed nor move
  the cursor past a real one. One `rpc` alone still works on a devnet, with a startup warning.
  On a public Rand chain (id 14 and up, or none configured) the guardian **refuses to start**
  without at least two providers at a quorum of at least two on every watched chain,
  `finality = "finalized"` on Ethereum and BSC, a non-empty
  `guardian.peers` and `[guardian.limits]` (BR-601; `--check-config`, and the emergency-only
  `--unsafe-skip-mainnet-guards`: `docs/guardian-hosts.md`, "The mainnet guard"). A provider URL
  that carries an API key is written as a `${NAME}` placeholder and filled from the environment.
  **The providers must be different parties** (`src/providers.rs`): with an `rpc_quorum` of two or
  more, a config in which one operator's URLs are enough to meet the quorum does not load. The
  operator is read from the URL's host: a named host by its last two labels (two `publicnode.com`
  endpoints count once), an IP address or `localhost` with its port. `rand-guardian --config <file>
  --check-providers` asks every provider which chain it serves (`eth_chainId`, `getGenesisHash`,
  `rand_chainId` + `rand_getGenesisHash`; read-only, no key) and exits 0 only when, on every
  chain, a quorum of providers from different operators name the same chain, and for Rand the
  configured one. Run it before a config goes live and after any provider change.
- Rebuilds the body from the event plus the block timestamp, the emitter chain id and the
  emitter address (`spec/ATTESTATION.md` §3.2), checks it re-encodes canonically, and signs it
  only if the destination would accept it: registered emitter, `to_chain` / `token_chain` rules,
  `fee <= amount`, non-zero, within `u64`, EVM address padding. A refused message is written to
  `data_dir/refused/` with the reason. **Rotations are never signed by the daemon.**
- **Caps every message before it signs** (BRG-1, `[guardian.limits]`): a per-transfer cap and a
  per-window cap (default 86,400 s, rolling, on the guardian's own clock), per token and direction
  (deposits and releases counted apart), in attested 8-decimal units, with per-token overrides. The
  mainnet configs carry the published caps: 100 per transfer, 1,000 per day. (The guardian's
  window is rolling. The endpoints' own daily cap is a fixed UTC day, so across midnight up to
  twice the cap can leave an endpoint: `docs/architecture.md` §2.) A transfer over the
  per-transfer cap is **withheld**: not signed, recorded in `data_dir/held/<chain>/<sequence>.json`
  with the reason, logged at error level and listed in `/v1/health` (`held`) and by
  `rand-guardian --config <file> --list-held`; it is signed only when an operator releases that one
  transfer (`--release-held <chain>:<sequence>`, which re-runs every check but the caps and counts it
  in its window). Every other transfer keeps flowing. A transfer that would overrun its window is
  **deferred**: recorded in `data_dir/deferred/` (listed in `/v1/health`), retried every round and
  signed on its own once its window has room, in sequence order per token; later transfers of the
  same token wait behind it, and the source's cursor moves on for everything else. Nothing pauses signing automatically; `--pause-signing <reason>` and
  `--resume-signing` are the operator's global brake. This bounds loss without any contract change;
  a guardian without the section warns at startup on a devnet, and does not start on a public chain (BR-601).
- Persists the signature before it advances its cursor, and refuses — fatally — to sign a
  second body under an `(emitter chain, sequence)` it has already signed.
- **Two further bounds, off unless configured** (BRG-1, `[guardian.limits]`):
  `per_window_total` caps what the guardian signs across all tokens together, per direction, in
  the same rolling window; without it the bound is the per-token cap times the number of tokens.
  `delay_above` with `delay_secs` makes a transfer above that amount wait `delay_secs` on the
  guardian's clock, counted from when it first read it, before it is signed: the time an operator
  has to look and to `--pause-signing`. The first-read time is kept in
  `data_dir/delayed/<chain>/<sequence>.json` under the guardian's seal; a record that is missing
  its seal, backdated, or unreadable starts the wait again. A delayed transfer is listed with the
  deferred ones and holds back nothing else. `rand-bridge-audit --config <file> --limits` reads the
  bounds the chains themselves enforce (each endpoint's release caps, Rand's daily mint cap) and
  fails when an enabled backing has none.
- **Asks its peers before a first signature** (BR-502, `guardian.peers`): replay protection on
  the destinations is by body digest, so two bodies of one lock could each be redeemed. The
  guardian's own `signed/` record stops a second body only while it exists; a `data_dir` restored
  from a snapshot taken before the first signature has lost it. So for every `(chain, sequence)`
  it holds no record of, the guardian asks the peers (concurrently) for their record. Only a record
  carrying **this guardian's own signature** over a different body counts: that sequence is then
  withheld (`held/`, released only by `--release-held`). Records signed by any other key are
  ignored, so no other guardian can block a transfer. If no peer answers, the transfer is deferred
  (`deferred/`) and retried every round — never skipped. List among the peers any API that keeps
  this guardian's past signatures (another guardian that mirrors them, or a copy of this one's
  `signed/`). At startup it reports how many peers answer, or warns that none are configured (on a public chain it refuses to start, BR-601).
- Every record under `data_dir` is written durably (BR-951): a temp file, fsynced, renamed over
  the record, then the directory fsynced. A record that is still unreadable (zero-length,
  truncated, not JSON) fails that `(emitter chain, sequence)` alone: the guardian signs nothing
  for it, writes the reason to `data_dir/refused/<chain>/<sequence>.json`, logs it, and signs the
  rest of the source as usual. To recover, restore the record from a backup. Delete the file and
  rewind the source's cursor only after checking the peers and the relayer for a signature this
  guardian made over that `(chain, sequence)`: once the record is gone, the guardian signs
  whatever the providers report now.
- **Co-signs deposits with Dilithium2** when `GUARDIAN_PQ_SEED` and `rand.chain_id` are set
  (`spec/PQ-COSIGNATURE.md`): a second quorum the chain-14 ledger requires on every mint, over
  `"rand-bridge-pq-cosign-1" ‖ rand_chain_id ‖ mu`. Releases stay classical. The seed is generated on
  the operator's host and never leaves it; only the 1,312-byte public key goes into the genesis.
- **Follows the Rand node's switch to the genesis-bound co-signature** (`spec/PQ-COSIGNATURE.md` §9,
  monorepo #97): every 60 s it reads `genesis_hash` and `pq_cosign_genesis_bound_from` from
  `rand_getBridgeState` and the head from `rand_getHead` on `rand.rpc` (no new configuration; the
  chain id and genesis are checked against `rand.chain_id` and `rand.genesis_hash`). While no switch
  is scheduled it signs `M1` only, byte-identical to before; once one is scheduled at height `H` it
  signs both `M1` and `M3 = "rand-bridge-pq-cosign-3" ‖ genesis ‖ rand_chain_id ‖ mu` until the head
  reaches `H + 50 000` (`GENESIS_BOUND_GRACE`), then `M3` only. `M3` is stored and served as
  `pq_signature_bound` beside `pq_signature`. A node that cannot be read never stops co-signing: the
  guardian keeps the last schedule and, if it had a switch, signs both forms (logged as a warning).
- Serves `GET /v1/signature/{chain}/{sequence}` and `GET /v1/health`. A signature carries no
  guardian index: `mu` covers the body only, so after a rotation the same signature is simply
  assembled under the new set's indices. That is all "re-signing under the current set" takes.

### What an operator must know before rolling this build (audit v14)

Nothing here is deployed by merging it. Before a guardian host gets a binary built from it:

- **`rand.genesis_hash` is mandatory for `rand-guardian`, with `rand.chain_id` (BR-1005).** A
  guardian whose `/etc/rand-guardian.toml` lacks either stops at startup with an error that names
  the missing line. Add `genesis_hash = "<64 hex>"` under `[rand]` on every guardian host *before*
  the binary is replaced; the value is the chain's genesis hash from its cut record (chain 21:
  `daemons/mainnet/guardian-*.toml`), not something copied from the node. Both are checked against
  every Rand node at startup and on every poll; a node on another chain yields no burn and an
  error (`NOT SIGNING FOR RAND`) each round, while locks from the other chains are still signed.
  A cut to a new chain changes both lines (the `cut-chain*.sh` scripts so far edit `chain_id` only).
  The signed body still names no Rand chain: binding it there is a wire-format change for a cut.
- **A log range a provider will not serve is never passed over (BR-1008, BR-761).** A guardian
  stopped for longer than its provider's log window used to resume on its own when the same
  provider's `sequence()` matched the cursor. It now stays where it is and logs the range, every
  round, until it has a provider that serves it (or, under `rpcs`, a quorum of them) or an
  operator moves the cursor by hand as `docs/guardian-hosts.md` describes. Keep restarts shorter
  than the window (publicnode: about an hour on BSC), or give the guardians archive-capable RPCs.
- **Deferred records are sealed (BR-1004).** A transfer deferred by this build carries the
  guardian's seal and is retried as before. A record in `deferred/` written by an earlier build has
  none and is refused, with an error every round, until it is reviewed and vouched for:
  `rand-guardian --config … --vouch-deferred <chain>:<sequence>` (needs the key). Check
  `deferred/` on each host before the roll; empty means nothing to do. A seal is tied to the
  guardian key, so a key change needs the same step.
- **`rand_getBridgeState` with an undecodable `pq_guardians` entry is an error (BR-1006)**, where
  it used to be read as a shorter list.

## Relayer

- Watches the same sources itself, so it trusts no guardian about what was said on a chain: a
  signature only counts if it recovers, over the digest of the body the *relayer* observed, to a
  member of the guardian set (read from `rand_getBridgeState`).
- Uses exactly a quorum, lowest indices first (every extra signature is 66 bytes and one more
  recovery; Solana has no slack).
- **Floors** (monorepo #96), in `[relayer]`, all in attested 8-decimal units (100000000 = 1
  token). Delivering costs the relayer gas for a release, and a proof and a Rand fee for a mint,
  whatever the amount, so it skips what is under a floor before asking any guardian:
  - `min_relayer_fee`, and `min_relayer_fee_by_chain = { 2 = …, 3 = …, 4 = …, 5 = … }` per
    release destination. A chain without an entry uses the single key. A mint has no fee floor:
    its relayer fee is not paid on Rand.
  - `min_lock_amount`: the smallest lock minted on Rand.
  - `min_release_amount`, and `min_release_amount_by_chain`: the smallest release delivered.

  A skipped transfer is not lost. It stays pending in the relayer's store, its attestation stays
  valid, and it is delivered once the floor is lowered or by any other relayer. Set a fee floor
  only as high as the clients attach by default: the wallet, `rand bridge-burn` and
  randbridge.org all send a relayer fee of 0 today, so `mainnet/relayer.toml` keeps every fee
  floor at 0 and bounds the cost with the amount floors (0.10 token per lock, 0.05 per release).
  The amount floors need the same care: no client states a minimum yet.
- **Deposits need the recipient's address.** A lock names only the 32-byte recipient hash, but
  minting seals a note to the full `rand1…` address. Whoever wants a deposit relayed registers the
  address (`POST /v1/recipients`, or `recipients_file`). The chain refuses a mint whose address does
  not hash to the lock's recipient, so a wrong registration can only fail, never misdirect. The
  relayer refuses it first: an address is registered only under the hash it hashes to (the hash is
  its own authorization, no other credential exists), and the API never replaces an entry that
  maps to a different address (409) — before this, anyone who reached the port could re-point a
  depositor's hash and stall that deposit.
- **Back up the registrations** (BR-503). They exist only in the relayer's
  `data_dir/recipients/<recipient_hash>.json` (each a JSON string, the `rand1…` address) — the
  chain and the site keep only hashes — so a relayer rebuilt without them waits on every deposit
  whose registration is lost (`AwaitingRecipient`) until the depositor registers again. Export them
  as a `recipients_file` table after registrations and on a schedule, and keep the copy off the
  host and private (it links deposits to addresses):

  ```sh
  cd /var/lib/rand-relayer/data/recipients && python3 -c 'import glob, json, sys
  json.dump({f[:-5]: json.load(open(f)) for f in sorted(glob.glob("*.json"))}, sys.stdout)' > recipients-backup.json
  ```

  To restore, point `recipients_file` at the copy and restart: every entry is checked against its
  hash on import, and copies from several dates merge safely (an entry only ever maps a hash to the
  one address it commits to).
- For a deposit on a chain that lists `pq_guardians`, also collects the co-signatures, verifies
  each under the key at its guardian's index, keeps exactly a quorum and hands it to the wallet
  (`rand bridge-mint @att --pq @pq.json --to …`); short of either quorum nothing is submitted.
  Which co-signatures: from the node's `pq_cosign_genesis_bound_from` `H`, its genesis hash and head,
  `pq_signature_bound` verified over `M3` once `head + 1 >= H`, `pq_signature` over `M1` before
  (`spec/PQ-COSIGNATURE.md` §9.4); a mint the node refuses with its PQ-signature error is retried
  once with the other form when a quorum of it is in hand.
- Checks `consumed(digest)` first and treats "already consumed" as done: relayers race, by design.

## Governance: rotating the guardian set

`rand-bridge-gov` is a deliberate command-line tool, not a daemon — a rotation is an act by people.

```sh
rand-bridge-gov rotate --current-index 0 --current-guardians 0x…,0x…(six) \
    --new-guardians 0x…,0x…(index order) \
    --signer-envs GUARDIAN1_PRIV_KEY,GUARDIAN2_PRIV_KEY,…(a quorum of the CURRENT set) \
    --out rotation-1.hex
rand-bridge-gov verify --current-index 0 --current-guardians … --attestation-file rotation-1.hex
```

It builds the payload-2 body (governance emitter, `new_index = current + 1`, unique non-zero keys),
signs with exactly a quorum in index order, and re-checks the result under every rule the verifiers
apply before it writes anything. It reproduces the shared vector `upgrade_set1_ok` byte for byte and
rotates the real `EthereumRandBridge` on anvil (`cargo test --test governance`).

**The file is a bearer instrument**: `submitGuardianSetUpgrade` is open to anyone, so whoever holds a
valid rotation can apply it. Produce it only when the rotation is meant to happen, then submit the
SAME file everywhere so all five chains stay on one set index: `rand-bridge-gov submit-evm`
(Ethereum, BSC), `rand-bridge-gov submit-tron`, `rand-bridge-cli guardian-set-upgrade` (Solana), and
on Rand a `BridgeAttest` carrying it (after the bridged chain is cut; its genesis starts at set 0).
A superseded set keeps verifying *transfers* for 86,400 s, so leave a day between rotating away from
exposed keys and whitelisting anything. The Dilithium2 set is not changed by a rotation
(`spec/PQ-COSIGNATURE.md` §5).

`rand-bridge-gov cosign` (the PQ quorum a rotation carries on Rand) makes the co-signature form the
node takes (`spec/PQ-COSIGNATURE.md` §9): `--cosign-form auto` (default) with
`--cosign-rand-rpc <url>` follows the guardian's rule from the node's schedule, and without it signs
`M1` as before; `--cosign-form chain-id | genesis-bound | both` chooses by hand, `M3` needing
`--cosign-genesis <hex>` or `--cosign-rand-rpc`. With both, `M1` goes to `--out` and `M3` to
`--out-bound` (default `<out>.bound.json`).

## Governance on Rand: pause, unpause, list, register

The Rand-only messages (`spec/PQ-COSIGNATURE.md` §8) are signed by the same tool: `pause` with the
single genesis pause key (`RAND_BRIDGE_PAUSE_KEY_SEED`), `pq-unpause`, `pq-list` and `pq-register`
with a PQ guardian quorum (`--seed-envs`, `--pq-guardians-file`). Each takes the ledger's current
nonce (`rand_getBridgeState`: `pause_nonce` or `list_nonce`) and the chain id, and **on a chain cut
with `binding_domain` (chain 20 onward) the chain's genesis hash**, which the message binds under
the `…-2` tags — without it the fullnode refuses the signature, and the tool refuses to sign:

```sh
# the emergency stop on chain 21: the pause file binds chain 21's genesis
RAND_BRIDGE_PAUSE_KEY_SEED=… rand-bridge-gov pause --rand-chain-id 21 --nonce <pause_nonce> \
    --genesis ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a --out pause.sig
# or read the hash from a node, which is first checked to serve chain 21
rand-bridge-gov pause --rand-chain-id 21 --nonce <pause_nonce> --rand-rpc http://127.0.0.1:8545 --out pause.sig
rand-bridge-gov pq-unpause --rand-chain-id 21 --nonce <pause_nonce> --genesis ca76c276… \
    --pq-guardians-file pq.json --seed-envs PQ_SEED_1,PQ_SEED_2,… --out unpause.json
```

Which form a chain takes is decided by its chain id (`pq_gov::CHAIN_ID_BINDING_CHAIN_IDS`): chains
14–19 sign the chain-id layouts and refuse a `--genesis`; every other chain needs one. Given both
`--genesis` and `--rand-rpc`, the two must agree. The tool prints the form it signed (`binding`) and
the message bytes, so a second person can re-derive them by hand. The wallet carries the files:
`rand bridge-pause --sig @pause.sig`, `rand bridge-unpause --pq @unpause.json`. A pause file is
only ever valid at one nonce on one chain — re-make the kept-ready one after every cut.

**Rotating the PQ guardian set and the pause key** (BRG-14): `pq-rotate-pq` and `pq-rotate-pause`
sign the fullnode's `M_rotate_pq` / `M_rotate_pause` (genesis-bound on chain 20 onward) at the
bridge's `rotation_nonce` — a PQ quorum of the current set (`--seed-envs`) and, where the chain
requires it, each new key's proof of possession (`--possession-seed-envs`), as `index:signature`
lines that signers on separate machines append to. `pq-rotate-submit` re-reads the chain, checks
the quorum and the possession lines under the ledger's rules and sends the rotation through
`rand-node bridge-gov rotate-pq|rotate-pause submit`; `pq-cancel-rotation` is the pause key's
cancel of a pending one. `pq-rotate-status` reads the chain and says whether the expected keys are
in force, pending or absent, whether any retired key remains, and whether a seed on this host is
one the chain counts (read-only). Runbook: `docs/pq-rotation.md`.

## Audit

`rand-bridge-audit --config <relayer config> --headroom` counts the guardians that are signing
against the quorum, for releases and for mints, and exits non-zero without a spare (BR-402;
`docs/guardian-hosts.md`, "Quorum headroom"). A guardian's `/v1/health` names the sha256 of the
PQ key it co-signs with (`pq_key_sha256`) for that count.

`rand-bridge-audit --config <any daemon config>` reconciles custody: for each of the seven approved
backings it reads the endpoint's `custody`, its accrued protocol fees and the token balance it really
holds, and — once the Rand node serves per-backing `locked` rows — what Rand says is outstanding. It
checks `balance >= custody + fees` (exit code 1 otherwise) and reports `custody - locked`, which is
zero whenever no message is in flight. Run it against mainnet with `mainnet/relayer.toml`.

## Run

```sh
cargo build --release
GUARDIAN_KEY=0x… target/release/rand-guardian --config guardian.toml
RELAYER_EVM_KEY=0x… RELAYER_TRON_KEY=0x… SOL_KEYPAIR=… target/release/rand-relayer --config relayer.toml
```

Neither daemon starts until its Rand node has answered (BR-401): `rand_chainId` must equal
`rand.chain_id` when it is set — a node that is silent or on another chain stops the daemon with the
reason, it is not skipped over — and the Rand cursor in `data_dir/cursors/rand.json` must not be past
the chain's `burn_sequence` (a cursor kept across a cut, or a node on the wrong chain, used to poll
forever as "caught up"). The poll refuses the same cursor with an error-level log should it ever
happen while running. Fix the cursor or the node; the daemon never rewrites the cursor itself.

`cargo test` pins signing and assembly to the shared vectors byte for byte and, when Foundry is
installed, runs a lock and a release against the real `EthereumRandBridge` on anvil.

Not covered by an automated test yet: the Tron submitter and the Tron log facade (first exercised
on Nile), the Solana and Rand subprocess paths (devnet / a bridged Rand chain).
