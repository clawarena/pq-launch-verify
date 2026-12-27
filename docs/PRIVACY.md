# 公开材料的隐私边界

封面将币名替换为“首笔发行”并遮挡 CA 中段。README、命令行示例和主网报告保留完整新 CA，便于公众独立验证。知道 CA 的人可以查到发行交易、发送地址、金额和关联活动。公开版减少重复披露，无法使公开链上的记录匿名。

| 范围 | 处理方式 |
| --- | --- |
| 报告 | 保留样本 CA、协议合约、区块、发行摘要、调用顺序、输入哈希、核验状态和返回值 |
| 签名向量 | 主网样本只收录 CA、摘要、公钥及签名。独立离线样本以示例消息取代 CA |
| 协议清单 | 保留合约地址、部署交易哈希、代码哈希和公钥哈希。部署交易同样可关联部署人 |
| 省略项 | 创建者与部署者钱包字段、首买金额、完整构造参数、交易与回执原文、完整调用轨迹、私有 RPC、本机路径、密钥和运行日志 |

## 本地使用

- `node --test test/verify.test.mjs` 和 `node scripts/check.mjs` 在离线环境运行。其余查询需要向 RPC 发送公开的链上查询数据。节点运营者可能看到请求方 IP、查询地址与时间。
- `verify.mjs` 输出经过字段筛选。若把自己的钱包地址误当 CA 输入，地址仍会出现在结果中。分享前核对查询对象。
- `src/index.ts` 的底层 `verify()` 返回完整结构，可能包括创建者、首买参数、交易、元数据与错误文本。不要直接发布底层返回值、网页调试输出或终端日志。
- 自定义节点只在本机环境中设置。不要把带凭据的地址提交到仓库、工单、截图或命令示例。这里没有收集私钥或助记词的流程。
- 仓库中的第三方署名与开源许可按原文保留。

## English

The public report minimizes disclosure. The CA, block, deployment hashes and contract addresses remain linkable to public transactions and senders. The vector contains only public verification material. RPC providers can see requests and network metadata. Keep credentials local and share the filtered CLI report only after checking the input address. Raw SDK output includes additional fields and should be kept private.
