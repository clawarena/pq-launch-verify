<p align="center"><strong>English</strong>　·　<a href="README.zh.md">简体中文</a></p>

# From EVM to Hooke with the same two signatures

> **Existing tokens don’t have to wait for PQ Launch to switch.** As soon as BSC mainnet enables both native verifiers, anyone can recheck the original V1 launch signatures, even while the Registry is still in EVM mode.

We tested this on Chapel with both signatures from our first BSC mainnet launch. **Before the simulated switch**, the Registry reported `EVM` and `verifyNative` returned `[true, true]`. Both signatures passed again after the switch. [Inspect the before and after results](rehearsal.json).

**Mainnet snapshot · block 141756550**　The Registry was still in EVM mode. Both native addresses returned empty data. That snapshot provides no mainnet native verdict.

![The first launch passed both EVM checks. The original signatures passed on Chapel. BSC mainnet returned no native verdict at the recorded block.](pre-hooke.png)

[Original transaction evidence](../../reports/first-launch.json) · [Native responses](evidence.json) · [Switch rehearsal](rehearsal.json) · [Run it yourself](#reproduce-the-results)

## What does this mean?

**Existing and new PQ Launch V1 tokens use the same two signature schemes.** The transition is seamless for holders. The timing of a launch determines which verifier checked it at issuance.

| When the token launches | Verification at issuance | When anyone can recheck it natively on BSC mainnet |
| --- | --- | --- |
| Before both native verifiers are live | EVM | As soon as both are live |
| After both are live, while PQ Launch still uses EVM | EVM | **Immediately, before the platform switches** |
| After the Registry switches | Native | Immediately |

The token keeps its address and its original issuance record. No migration, re-signing or wallet transaction is required for a read-only recheck.

Suppose someone claims a token launched through PQ Launch. Starting with its contract address, you can recover the original transaction, check that both platform signatures covered that address, quote asset and tax rate, and confirm that both checks passed before Flap created the token. You can do this even if our website goes offline, as long as you have access to the chain’s history.

This proof covers issuance only. Later transfers and wallet security depend on their own authorization rules.

## 1. What happened before Flap created the token?

The creator confirmed one ordinary wallet transaction. Inside that transaction, the Launcher required **two platform signatures over the same 32 bytes**. Those signatures authorized the launch terms. The wallet signed the outer transaction and paid for execution.

1. **Prepare the request.** The platform predicts the token address, reads the active launch key version and asks the Launcher for [the exact digest](../../contracts/src/Launcher.sol#L70-L75). It commits to the chain, Launcher, both public key hashes, creator, predicted token, name, symbol, metadata CID, quote asset, first buy, tax rate, deadline and key version.
2. **Sign once with each key.** The platform signs that digest with ML-DSA-65 and SLH-DSA-SHA2-128s. The wallet submits the request, two public keys and two signatures in `launch()`. Both keys belong to the platform.
3. **Verify inside the transaction.** The Launcher recomputes the digest. The [Registry](../../contracts/src/PQRegistry.sol#L93-L141) checks the active key version and public key hashes, compares the verifier code hashes to the values pinned at deployment and requires a positive answer from each EVM contract. BSC could already execute this bytecode before Hooke.
4. **Create and record.** Only then does the [Launcher call Flap](../../contracts/src/Launcher.sol#L77-L99). A different token address reverts the transaction. The Launcher records the digest, key version, block and verification mode. The original public keys and signatures remain in the transaction input.

The [mainnet trace](../../reports/first-launch.json#L40-L82) shows the return order at block **141740444**.

```text
SLH-DSA-SHA2-128s   1
ML-DSA-65           1
PQRegistry.check    1
Flap.newTokenV6     0xce116a7e137bcc72f32f721a8004b7603a037777
```

## 2. Why the signatures survive the switch

The signed message identifies the issuance. It contains no verifier mode. The [BEP-736 interfaces](https://docs.bnbchain.org/post-quantum/phase-0/integration/) accept the same two algorithms and the same 32-byte message. The wrapper changes how it packs the bytes.

| Scheme | EVM verifier input | Native verifier input |
| --- | --- | --- |
| ML-DSA-65 | public key ‖ signature ‖ digest | `0x71` · public key ‖ digest ‖ signature |
| SLH-DSA-SHA2-128s | ABI call with public key, empty context, digest and signature | `0x72` · public key ‖ digest ‖ signature |

We kept the **BSC chain ID of 56** inside the launch digest. Chapel evaluated the original message. Nothing was issued on Chapel.

The SHA-256 hashes of both native inputs already appeared in [the first public report at commit 354b74e](https://github.com/pqverify/pq-launch-verify/blob/354b74e7817a260f2f19523e32878eb431d2c59b/reports/first-launch.json#L150-L180). The new script checks those hashes before calling either network. You can compare them again when mainnet is ready.

```text
0x71  5293 bytes  66c34da0cb87d06f7af5f1b8e817d15216afce705f90b5b4c0c5a20e5e722aa1
0x72  7920 bytes  bcbf0cdf580dfb1c2baf41917e6ded914d9c6b780f25ebe0c52ee15f375617eb
```

| Read-only native calls | Original signatures | Five controls per algorithm |
| --- | --- | --- |
| Chapel · 150882710 | Both returned `1` | All ten returned `0` |
| BSC mainnet · 141756550 | Both returned `0x` | All ten returned `0x` |

We changed the digest, changed the signature, removed one byte, appended one byte and sent empty input. A successful call must return exactly 32 bytes encoding `1` to pass. A full zero word means rejection. Empty data gives no verdict. [Inspect the raw results](evidence.json).

## 3. What happens when Hooke reaches mainnet?

**For an existing token, anyone can recheck the signatures.** Once both precompiles work, the [verifier](../../src/index.ts#L148-L233) can recover the original inputs from the token address, check the keys in force at issuance and call `0x71` and `0x72` directly. This works even while the Registry still selects EVM for new launches. An `eth_call` requires no wallet transaction or on-chain gas payment. The token keeps its address and its original `EVM` record. There is no per-token migration or re-signing.

**The one-time Registry switch selects the verifier used at issuance.** The [activation function](../../contracts/src/PQRegistry.sol#L161-L204) needs a separate authorization signed by both current ADMIN keys. It binds the chain, Registry, admin key version and nonce. Anyone can relay it in one paid transaction. Both paths must accept the authorization and reject the altered digest. Each native verifier must explicitly reject all five controls. Success records the activation block and emits `NativeVerificationActivated`. The switch is one-way.

### We rehearsed that exact Registry transition

We compiled the published Registry and ran a temporary instance against Chapel state at block **150883092** with `eth_simulateV1`. We supplied the published EVM verifier runtimes and original launch public keys. The simulation used fresh test ADMIN keys and Chapel's real `0x71` and `0x72`. Neither native address was overridden.

| Observation | Before | After |
| --- | --- | --- |
| Registry mode | EVM | NATIVE |
| Same issuance proof through `check` | Passed | Passed |
| Same proof through `verifyNative` | Both passed | Both passed |

The altered digest failed after the switch. A second activation reverted with `already native`. This was a Registry simulation only. No mainnet state changed, no Flap launch ran and no transaction was broadcast. [Simulation code](rehearse.mjs) · [Recorded checks](rehearsal.json)

## Reproduce the results

With Git and Node.js 22, run the following from a terminal. The bundled verifier needs no wallet or package installation.

```sh
git clone https://github.com/pqverify/pq-launch-verify.git
cd pq-launch-verify
node verify.mjs 0xce116a7e137bcc72f32f721a8004b7603a037777 --json
```

Replace the address with any PQ Launch V1 token. `launchMode` records the issuance path. `registryModeNow` shows which path new launches use today. Look for `VERIFIED` and **both `mainnetNative` entries set to `PASS`** to confirm issuance and native verification together. Both mode fields can still say `EVM` when native replay succeeds.

To reproduce the first launch experiment, run these two commands.

```sh
node labs/pre-to-native/replay.mjs --pinned
node labs/pre-to-native/replay.mjs
```

`--pinned` compares historical calls and block hashes with the saved report. The second command checks recent blocks. A live exit code of `3` means mainnet returned no native verdict. A live `BOTH_PASS_AND_CONTROLS_REJECT` on the **BSC native** line confirms this sample on mainnet. The Registry mode tracks the separate switch for new launches.

<details>
<summary>Offline checks, RPC settings and the optional Registry simulation</summary>

`node labs/pre-to-native/replay.mjs --offline` verifies the public signatures locally, checks input fingerprints and inspects saved answers. It cannot query chain history. The online modes recover the issuance from its CA first. Set `BSC_RPC_URL` or `CHAPEL_RPC_URL` locally if your RPC lacks history. The historical check also needs access to the original launch transaction.

The rehearsal needs a Chapel endpoint supporting `eth_simulateV1`. In a disposable checkout, run the following.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund solc@0.8.26
node labs/pre-to-native/rehearse.mjs --pinned
```

The script checks the compiler input, ABI, metadata and both verifier code hashes. It generates fresh test credentials in memory and compares the observed state transitions. Never supply keys. For the production deployment comparison, run `node scripts/contracts.mjs`.

</details>

**Scope.** This evidence concerns the platform's authorization of one issuance. It makes no claim about protection of later ERC-20 transfers, wallet keys or all possible inputs. [BNB Chain network status](https://docs.bnbchain.org/post-quantum/phase-0/overview/#network-availability) · [Privacy](../../docs/PRIVACY.md#english)
