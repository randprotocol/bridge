# `rand_bridge` (Solana)

The Solana endpoint of the Rand token bridge: a native `solana-program`
crate (no Anchor) that locks SPL tokens into custody and releases them
against guardian-signed attestations from Rand.

```
programs/rand-bridge/src/
  lib.rs           crate root and `declare_id!`
  entrypoint.rs    the BPF entrypoint (off under `no-entrypoint`)
  instruction.rs   `BridgeInstruction` + client-side builders
  processor.rs     the rules of design Section 5.1
  state.rs         accounts and PDA derivations
  attestation.rs   digest, secp256k1 recovery, quorum
  error.rs         `BridgeError`, mirroring the Solidity error set
programs/rand-bridge/tests/
  attestation.rs   the shared vectors against the verifier
  bridge.rs        end-to-end `solana-program-test` coverage
```

## Testing

```
cargo test -p rand-bridge
cargo clippy --all-targets
```

`solana-program-test` compiles the program **natively** and runs it
against a real bank, the real SPL token program and real sysvars, so the
whole suite runs without the Solana toolchain installed.

## Deploying

`deploy/sol.sh [devnet|testnet|mainnet-beta|localnet]` (repo root) does
every step below from the command line — program keypair, `declare_id!`
rewrite, `cargo build-sbf --arch v3`, `solana program deploy`,
`Initialize` — with the deployer key loaded from `deploy/.env`
(`SOL_KEYPAIR` or `SOL_PRIVATE_KEY`). `cli/` is `rand-bridge-cli`, the
client it uses for `Initialize` and the admin instructions (`set-token`,
`pause`, `unpause`, `transfer-admin`, `accept-admin`, `show`).

Building the deployable `.so` needs the Solana CLI (agave). The program
builds and deploys cleanly: rehearsed end to end on 2026-09-17 against
`solana-test-validator` (agave 4.2.2, platform-tools v1.54) — deploy,
`Initialize`, `show`, `pause`/`unpause`, `set-token`:

```
sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"
cargo build-sbf --arch v3 --manifest-path programs/rand-bridge/Cargo.toml
solana program deploy target/deploy/rand_bridge.so
```

Build for **SBPF v3** (`--arch v3`). `cargo build-sbf` still defaults to
v0; devnet and mainnet accept both today, but SIMD-0500 (pending) retires
v0–v2 deployments and a default `solana-test-validator` — every feature
gate active — already rejects a v0 binary with
`Detected sbpf_version required by the executable which are not enabled`.

`lib.rs` pins a placeholder program id
(`RandBr1dge111111111111111111111111111111111`), a readable vanity key
with no known secret. A real deployment generates its own keypair and
re-declares it before `cargo build-sbf`, because every PDA in the program
is derived from the program id.

### `Initialize` must be signed by the upgrade authority

`Initialize` installs the admin, the pauser, the Rand emitter and
guardian set 0. It is the one instruction with no config to check a role
against, so it authenticates against the program's own ProgramData
account under the upgradeable loader: the payer must be the address the
loader records as `upgrade_authority_address`, or the instruction fails
with `NotAdmin`. Without that, anyone watching the mempool could run it
first on a freshly deployed program and own the bridge.

The upgrade authority could replace the program wholesale in any case, so
binding deployment to it grants no new power. It does mean the ordering
matters:

```
solana program deploy target/deploy/rand_bridge.so     # you are the authority
rand-bridge-cli initialize --program <PROGRAM_ID> --admin <ADMIN> \
  --rand-emitter 0x<64 hex> --guardians 0x<40 hex>,...   # signed by that same key
solana program set-upgrade-authority <PROGRAM_ID> --new-upgrade-authority <MULTISIG>
```

If the authority is handed to a multisig **before** `Initialize`, then the
multisig — not the original deployer — is the only signer the program will
accept, and the initialization transaction has to go through it. A program
whose upgrade authority has been removed entirely (made immutable) can
never be initialized at all, so freeze it only after the bridge is live.

## Two locks in the same slot

`Lock` publishes its message into a PDA derived from the config's current
`sequence`, and the client has to pass that account in. Two locks built
against the same config therefore name the same message PDA: the first to
land consumes that sequence, and the second fails with `InvalidPda`. Nothing
was locked and nothing was lost, so the client re-reads the config and
retries, but anyone can keep it failing with dust locks.

`LockKeyed` takes the same arguments and keys the message by `(owner, nonce)`,
so no one else can take its address, and assigns the sequence inside the
instruction. The nonce is unique per owner (`NonceUsed` otherwise). It also
writes the address into a message page, `["msg-page", sequence / 64]`, which is
how guardians find a message they cannot derive from its sequence; the first
lock of a page pays 0.0152 SOL of rent for it. A client names the page of the
sequence it read, so it fails, harmlessly and retryably with `InvalidPda`, only
if the sequence leaves that page while it is in flight: at most once per
page boundary.

Use `LockKeyed` once the guardians and the program have been upgraded, in the
order in `docs/solana-upgrade.md`.

## Compute budget

A release recovers one secp256k1 signature per guardian (25k compute
units each), and a seven-signature release at `n = 10` costs 220,928
to 232,928 units in all, measured on the sBPF v0 binary. Test keys are
random, and each extra step of a bump search adds 1,500. The ceiling that
matters is the CLI's 400,000 limit. Clients must prepend a
`ComputeBudgetInstruction::set_compute_unit_limit`; that transaction is
1,231 of 1,232 bytes. Native `solana-program-test` meters nothing, so the
measurement is its own test against the built binary:

```sh
cargo build-sbf --manifest-path programs/rand-bridge/Cargo.toml --sbf-out-dir "$OUT"
SBF_OUT_DIR="$OUT" cargo test -p rand-bridge --test sbf_compute -- --ignored --nocapture
```

`solana-program-test` (2.x and 3.1 alike) cannot execute sBPF v3, which is what `deploy/sol.sh`
ships: on a v3 binary every test here fails with `UnsupportedProgramId`. So
this runs the default architecture, and v3 compute is unmeasured.
