# PQ Launch Pre｜首币双签发行公开验证报告

**BSC 主网 · 区块 141740444 · 2026 年 12 月 27 日 UTC**

[机器可读证据](first-launch.json) · [公开验签样本](../testvectors/mainnet.json) · [协议清单](../protocols/bsc-mainnet/v1.json) · [复验规则](../docs/PROTOCOL.md)

## 结论

首枚测试币的两份后量子签名在创建代币前已经过主网合约校验。发行调用记录显示，两个 EVM 验签器先后返回 1，注册合约随后返回 1，Flap 才创建目标代币。单独改变任何一份签名，注册合约的返回值都从 1 变为 0。

同一组原始公钥、32 字节摘要和签名在 Chapel 测试网的原生接口也通过了验证。主网区块 141740765 的原生接口返回空数据，该区块没有原生通过的证据。

| 核验对象 | 公开值 |
| --- | --- |
| 代币 CA | `0xce116a7e137bcc72f32f721a8004b7603a037777` |
| 发行协议 | `PQFlap.Launcher.v1`，链 ID 56，发行密钥版本 0 |
| 摘要 | `0xd13e450218fe4ea4b61ffe13f2cbcdc0a259dd3ff51ef6cf02e31c6de889fc90` |
| 算法 | ML-DSA-65 与 SLH-DSA-SHA2-128s，两份均须有效 |
| 发行时的模式 | EVM |

## 首币与合约地址

两组独立 RPC 查询均确认 `tokens(0)` 返回本报告的 CA，`tokenCount()` 返回 1。复验脚本将第二次观测固定在区块 **141740646**。这是该 Launcher 的第一个代币，索引 0 与交易在区块中的排序无关。

| 合约 | BSC 主网地址 |
| --- | --- |
| PQLauncher | [`0x1125f4e46065fb260293ec8ac5e3d7ca25593283`](https://bscscan.com/address/0x1125f4e46065fb260293ec8ac5e3d7ca25593283) |
| PQRegistry | [`0xbf2d16f6db0827214870d4fc397930505f4a9192`](https://bscscan.com/address/0xbf2d16f6db0827214870d4fc397930505f4a9192) |
| SLH-DSA-SHA2-128s | [`0xaa9b58ff401a68c546c6367549f37a8e91d45011`](https://bscscan.com/address/0xaa9b58ff401a68c546c6367549f37a8e91d45011) |
| ML-DSA-65 | [`0xaf966d966d97883a8bb52f57a8933ac36fb77126`](https://bscscan.com/address/0xaf966d966d97883a8bb52f57a8933ac36fb77126) |

## 为什么可以在 Hooke 主网激活前执行

BSC 的 EVM 可以运行开发者部署的验签代码。此次发行调用两个独立合约，SLH 和 ML 两个调用帧分别实耗 773,265 和 3,509,932 Gas。Hooke 提供的原生接口由执行客户端实现，降低单次验证的成本。参见 [BNB Chain Phase 0 的原生与 EVM 成本对比](https://docs.bnbchain.org/post-quantum/phase-0/overview/)。

[合约复验](../docs/contract-check.md)在主网区块 141740800 对照了两份验签器运行时代码，并重建了 Launcher 和 Registry 的完整运行时代码。四份均与该区块的链上字节一致。

## 1. 两个验签器是否确实参与了这笔发行

表格按调用结束顺序排列。`calls[1]` 是两次验签的父调用。原始交易和完整节点日志可由支持历史追踪的节点按 CA 重新获取。

| 调用位置 | 合约或函数 | 调用方式 | 输入字节数 | 返回 |
| --- | --- | --- | ---: | --- |
| `calls[1].calls[0]` | SLH-DSA-SHA2-128s | STATICCALL | 8,196 | 32 字节的 1 |
| `calls[1].calls[1]` | ML-DSA-65 | STATICCALL | 5,293 | 32 字节的 1 |
| `calls[1]` | PQRegistry.check | STATICCALL | 13,572 | 32 字节的 1 |
| `calls[2]` | Flap.newTokenV6 | CALL | 1,156 | 目标 CA |

[Launcher 源码](../contracts/src/Launcher.sol)在调用 Flap 前要求 `registry.check` 成功，并核对 Flap 返回的 CA。[注册合约](../contracts/src/PQRegistry.sol)验证当前公钥版本及两把公钥的哈希，对两项结果取逻辑与。原始回执能确认代币创建成功，内部调用的顺序则取自该交易的 `callTracer`。已按交易中的原始公钥、签名和摘要重建两次验签及父调用的输入，均与获取的链上调用轨迹逐字节一致。

## 2. 少一份有效签名能不能发

主网区块 **141740765**，3 个 RPC 端点对下列 10 项只读调用给出一致结果。横线表示该项未调用。所有数字均为 32 字节返回值。

| 输入 | ML 验签器 | SLH 验签器 | 注册合约 |
| --- | ---: | ---: | ---: |
| 原始数据 | 1 | 1 | 1 |
| 只改 ML 签名的一位 | 0 | — | 0 |
| 只改 SLH 签名的一位 | — | 0 | 0 |
| 只改摘要的一位 | 0 | 0 | 0 |

签名对照只对对应签名首字节执行 `XOR 0x01`。摘要对照只对摘要末字节执行 `XOR 0x01`。公钥保持不变。全部以 `eth_call` 执行，没有重新发币。

## 3. 相同数据在 BNB Chain 原生接口上的结果

| 网络与区块 | 0x71 原始 | 0x71 改摘要 | 0x72 原始 | 0x72 改摘要 |
| --- | --- | --- | --- | --- |
| Chapel 150866939，两个端点 | 1 | 0 | 1 | 0 |
| Chapel 150866946，再次复验 | 1 | 0 | 1 | 0 |
| BSC 主网 141740765 | `0x` | `0x` | `0x` | `0x` |

测试网使用主网发行时的原始摘要，保留其链 ID 56。只在测试网复验签名，没有在测试网重新发行。两条路径各按其接口编码，公钥、摘要和签名的内容相同。[BNB Chain 接口定义](https://docs.bnbchain.org/post-quantum/phase-0/integration/)

`1` 表示完整 32 字节的整数 1，`0` 表示完整 32 字节的整数 0。`0x` 是零字节，不能确认验签器执行过。只检查 `STATICCALL` 的成功标记会遗漏这一区别。

## 4. 自己复验

在仓库根目录使用 Node.js 22。

```sh
node verify.mjs 0xce116a7e137bcc72f32f721a8004b7603a037777
node --test test/verify.test.mjs
node replay.mjs
```

第一条从 CA 重新取链上数据，第二条离线检查签名与对照输入，第三条固定区块核对首币与代币数量，再复查 22 个验签回包。`MATCH_EMPTY_SNAPSHOT` 只表示重现空返回。需要核对调用顺序时，用 `BSC_TRACE_RPC_URL` 设置支持历史追踪的主网 RPC，再运行 `node replay.mjs --trace`。用 `node replay.mjs --live` 检查当前状态。

**证据范围**　这份报告覆盖一个测试样本和列明的对照。它能说明该笔发行使用了双签，以及两种实现对这些样本的判断一致。它不能证明所有可能输入上的实现等价、任何人的资产不会被盗或项目已获官方认证。SDK 校验与只读调用仍依赖所选节点返回的数据。

**隐私范围**　省略个人钱包、首买金额、完整交易、RPC 配置和本地记录。CA 和区块属于公开索引，读者仍可自行查到链上发送方。[披露说明](../docs/PRIVACY.md)
