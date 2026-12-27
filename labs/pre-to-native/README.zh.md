<p align="center"><a href="README.md">English</a>　·　<strong>简体中文</strong></p>

# 从 Pre 双签到 Hooke 原生验签

> **旧币无需等待 PQ Launch 完成切换就能原生复验。** 只要 BSC 主网两个原生验签接口都已启用，即使 Registry 仍处于 EVM 模式，任何人也能直接复验 V1 代币发行时的两份原始签名。

我们把 BSC 主网首币的两份原签名拿到 Chapel 测试网做了演练。**模拟切换之前**，Registry 的模式仍为 `EVM`，`verifyNative` 已返回 `[true, true]`。切换后，两份签名再次通过。[查看演练前后的原始结果](rehearsal.json)。

**主网进度 · 区块 141756550**　当时 Registry 仍在使用 EVM，两处主网原生地址都返回空数据。这个区块还没有主网原生验签结论。

![首币在 BSC 主网通过 EVM 双签，原签名在 Chapel 通过原生复验。主网原生地址在记录区块返回空数据。](pre-hooke.png)

[首笔发行证据](../../reports/first-launch.json) · [两条链的返回值](evidence.json) · [模拟切换记录](rehearsal.json) · [自己复验](#自己复验)

## 这意味着什么？

**通过 PQ Launch V1 发行的新币、旧币都能无缝衔接。** 两者使用相同的双签算法。发行时间决定当时由哪套验签器把关。

| 代币发行时间 | 发行时验签 | 何时可以在 BSC 主网原生复验 |
| --- | --- | --- |
| 主网两个原生接口启用前 | EVM | 两个接口都启用后即可 |
| 主网已启用，平台仍在用 EVM | EVM | **发行后立即可验，无需等待平台切换** |
| Registry 已切换 | 原生 | 发行后立即可验 |

所有代币保留原 CA 和发行记录。无需迁移代币、重新签名或为复验发送交易。

比如，有人声称某个代币是通过 PQ Launch 发行的。你可以从代币合约地址（CA）出发，查到原始交易，核对平台的两份签名是否覆盖这个地址、底币和税率，并确认两份签名都在 Flap 创建代币前通过了验证。即使官网下线，只要能读取链上历史，仍可独立复核。

验证范围限于发行授权。后续转账和钱包安全仍取决于各自的签名与权限机制。

## 一、Pre 阶段，Flap 创建代币前发生了什么？

用户在普通钱包里只需确认一笔交易。钱包签署外层交易、支付 Gas。平台另外用两把后量子密钥，对**同一份 32 字节的发行摘要**分别签名。发行合约会在这笔交易中验证两份签名。

1. **先确定要发行什么。** 平台预计算代币地址，读取当前发行密钥版本，向 Launcher 查询[发行摘要](../../contracts/src/Launcher.sol#L70-L75)。摘要绑定链、Launcher 地址、两份公钥哈希、创建者、预期代币地址、名称、符号、元数据 CID、底币、首买金额、税率、截止时间和密钥版本。
2. **平台完成双签。** ML-DSA-65 和 SLH-DSA-SHA2-128s 各签一次。钱包调用 `launch()`，把发行参数、两份公钥和两份签名一起提交。两把签名密钥都由平台控制。
3. **主网合约当场验证。** Launcher 重新计算摘要。[Registry](../../contracts/src/PQRegistry.sol#L93-L141) 核对密钥版本、公钥哈希和两份验签器的代码哈希，再分别调用两个 EVM 合约，要求两项都通过。Hooke 前，BSC 已经可以运行实现这两套验签算法的合约字节码。
4. **两份都通过，才创建代币。** [Launcher 调用 Flap](../../contracts/src/Launcher.sol#L77-L99)，实际创建的地址与预期地址不一致，整笔交易就会回滚。Launcher 记录摘要、密钥版本、区块和验签模式。原公钥和签名保存在发行交易的输入数据里。

在 BSC 主网区块 **141740444**，[首笔发行的调用记录](../../reports/first-launch.json#L40-L82)给出了以下返回顺序。

```text
SLH-DSA-SHA2-128s   1
ML-DSA-65           1
PQRegistry.check    1
Flap.newTokenV6     0xce116a7e137bcc72f32f721a8004b7603a037777
```

## 二、为什么切换后不用补签？

发行摘要里没有验签模式。平台签下的是发行参数。[BNB Chain 的原生接口](https://docs.bnbchain.org/post-quantum/phase-0/integration/)支持这两套算法和相同的 32 字节消息。切换时，合约只需按各自接口要求重新排列输入，原公钥、摘要和签名都保留。

| 算法 | EVM 验签器输入 | 原生接口输入 |
| --- | --- | --- |
| ML-DSA-65 | 公钥 ‖ 签名 ‖ 摘要 | `0x71` · 公钥 ‖ 摘要 ‖ 签名 |
| SLH-DSA-SHA2-128s | ABI 调用，传入公钥、空上下文、摘要、签名 | `0x72` · 公钥 ‖ 摘要 ‖ 签名 |

我们把主网发行时的摘要原样拿到 Chapel 验证。摘要里绑定的链 ID 依然是 **56**。整个过程没有在 Chapel 重新发币。

两份原生输入的 SHA-256 早已写进[旧版公开报告 354b74e](https://github.com/pqverify/pq-launch-verify/blob/354b74e7817a260f2f19523e32878eb431d2c59b/reports/first-launch.json#L150-L180)。新脚本在请求两条链之前先核对这两个值，将来主网开通后还可以再次对照。

```text
0x71  5293 bytes  66c34da0cb87d06f7af5f1b8e817d15216afce705f90b5b4c0c5a20e5e722aa1
0x72  7920 bytes  bcbf0cdf580dfb1c2baf41917e6ded914d9c6b780f25ebe0c52ee15f375617eb
```

| 只读调用原生接口 | 两份原签名 | 每种算法各 5 组对照 |
| --- | --- | --- |
| Chapel 测试网 · 150882710 | 均返回 `1` | 10 组均返回 `0` |
| BSC 主网 · 141756550 | 均返回 `0x` | 10 组均返回 `0x` |

对照组分别改动摘要、改动签名、删去一字节、追加一字节、传入空数据。只有调用成功且返回完整 32 字节的整数 `1` 才算通过。完整的 `0` 表示明确拒绝。`0x` 为空，无法据此判断签名有效或无效。[查看原始返回值](evidence.json)

## 三、Hooke 主网启用后，旧币和新币各怎么走？

**旧币复验无需等待平台切换。** 两个主网原生接口可用后，任何人都能用代币地址找到原始交易。[验证工具](../../src/index.ts#L148-L233)会核对发行时有效的密钥及当时的发行条件，随后直接只读调用 `0x71` 和 `0x72`。即使平台仍用 EVM 审核新发行，旧币也能先做原生复验。无需重签、迁移、重新发行或逐币支付链上 Gas。原 CA 和发行记录中的 `EVM` 标记都保留。

**平台只需切换一次，即可让后续发行直接使用原生验签。** [切换函数](../../contracts/src/PQRegistry.sol#L161-L204)要求当前两把 ADMIN 密钥对专门的切换授权签名，绑定链、Registry 地址、管理密钥版本和 nonce。任何人都可代为提交这笔付费交易。两种路径都要通过正确授权、拒绝改动后的摘要，两个原生接口还要明确拒绝全部五类异常输入。全部通过后，合约记录切换区块，发出 `NativeVerificationActivated` 事件。切换是单向的。

### 用本版 Registry 演练一次切换

我们编译了公开的 Registry 源码，以 Chapel 区块 **150883092** 为起点，通过 `eth_simulateV1` 运行一份临时实例。模拟使用公开的 EVM 验签器代码、首币原始发行公钥和临时生成的测试管理密钥。Chapel 的 `0x71` 与 `0x72` 使用真实原生接口，模拟没有替换这两个地址的实现。

| 检查项 | 切换前 | 切换后 |
| --- | --- | --- |
| Registry 模式 | EVM | NATIVE |
| 用 `check` 检查首币原双签 | 通过 | 通过 |
| 用 `verifyNative` 复验首币原双签 | 两项通过 | 两项通过 |

切换后，改动摘要会导致验签失败。再次切换会以 `already native` 回滚。这项演练只覆盖 Registry，没有调用 Flap 发币，没有广播交易，也没有改变主网状态。[演练代码](rehearse.mjs) · [演练结果](rehearsal.json)

## 自己复验

使用 Git 和 Node.js 22，在终端运行以下命令。无需安装项目依赖或连接钱包。

```sh
git clone https://github.com/pqverify/pq-launch-verify.git
cd pq-launch-verify
node verify.mjs 0xce116a7e137bcc72f32f721a8004b7603a037777 --json
```

将示例地址换成任意 PQ Launch V1 代币地址。`launchMode` 记录发行时的模式，`registryModeNow` 表示当前新发行使用的模式。要同时确认发行记录与原生复验，查看 `VERIFIED` 并确认 **`mainnetNative` 下的两项均为 `PASS`**。即使前两个模式字段仍显示 `EVM`，原生复验也可以通过。

要复现首币实验，再运行以下两条命令。

```sh
node labs/pre-to-native/replay.mjs --pinned
node labs/pre-to-native/replay.mjs
```

`--pinned` 复查本报告的固定区块、区块哈希和返回值。最后一条命令查询近期区块。实时模式退出码 `3` 表示主网没有原生验签结论。只有 **BSC native** 一行显示 `BOTH_PASS_AND_CONTROLS_REJECT`，才表示主网原生接口对这份样本和对照组的复验全部通过。Registry 当前模式单独列出，供判断新发行走哪条路径。

<details>
<summary>离线检查、RPC 设置和切换模拟命令</summary>

`node labs/pre-to-native/replay.mjs --offline` 在本机验证公开的双签，核对输入指纹和保存的返回值，无法证明当前链上状态。联网模式会先通过 CA 核对发行来源。若节点不保留历史状态或无法查询原始交易，可在本机设置 `BSC_RPC_URL` 和 `CHAPEL_RPC_URL`。

切换演练需要支持 `eth_simulateV1` 的 Chapel 节点。在独立的仓库副本里执行以下命令。

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund solc@0.8.26
node labs/pre-to-native/rehearse.mjs --pinned
```

脚本会核对编译输入、ABI、合约元数据和两个验签器的代码哈希。在内存里生成临时测试密钥，比较模拟得到的状态变化。无需提供任何密钥。要比对主网部署，可运行 `node scripts/contracts.mjs`。

</details>

**验证范围**限于平台对本次发行的授权。这个结果不能证明后续 ERC-20 转账或用户钱包具有同样的保护，也不能代表所有输入的验证结果。[BNB Chain 网络进度](https://docs.bnbchain.org/post-quantum/phase-0/overview/#network-availability) · [隐私说明](../../docs/PRIVACY.md)
