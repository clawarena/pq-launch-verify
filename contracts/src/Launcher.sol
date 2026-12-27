// SPDX-License-Identifier: MIT
// Prototype. Not audited, do not deploy to a live network.
pragma solidity 0.8.26;

import {IPortalTypes, IPortalCommonTypes} from "flap/IPortal.sol";
import {PQRegistry, Sigs} from "./PQRegistry.sol";

interface ILaunchPortal {
    function newTokenV6(IPortalTypes.NewTokenV6Params calldata params) external payable returns (address token);
    function getQuoteTokenConfiguration(address quoteToken) external view returns (QuoteConfig memory);
}
// Plain integers on purpose: live curve ids exceed the enum range of the published interface
struct QuoteConfig { uint8 enabled; uint8 defaultCurve; uint8 alternativeCurve; uint8 nativeToQuoteSwapType; uint8 dexId; }

/**
 * Verifies two post-quantum signatures, then creates a Flap tax token in the same transaction.
 * No vault: after the Flap protocol fee net tax goes to holders by default or to a signed wallet.
 * Every launch parameter a creator can choose is covered by both signatures.
 * The signatures are not copied into storage: they are part of the launch transaction's calldata, and the
 * record keeps the block number so anyone can find that transaction from the token address alone.
 * Only plain wallets may call, which guarantees the calldata is the top-level transaction input.
 */
contract PQLauncher {
    struct Request {
        address token;       // predicted from the salt
        string name;
        string symbol;
        string meta;
        bytes32 salt;
        address quoteToken;
        uint96 firstBuy;
        uint16 taxRate;      // buy and sell, basis points
        uint64 deadline;
        uint32 keyVersion;
    }
    struct Record { bytes32 digest; uint64 deadline; uint32 keyVersion; address quote; uint64 blockNumber; PQRegistry.Mode mode; uint16 taxRate; address creator; uint96 firstBuy; }

    address public constant PORTAL = 0xe2cE6ab80874Fa9Fa2aAE65D277Dd6B8e65C9De0;
    uint256 public constant MINIMUM_SHARE = 10_000e18;
    uint8 private constant LAUNCH_ROLE = 0;

    PQRegistry public immutable registry;
    address public immutable quoteAdmin;
    mapping(address => bool) public quoteAllowed;
    address[] public tokens;
    mapping(address => Record) private records;
    uint256 private lock;

    event Launched(address indexed token, address indexed creator, bytes32 digest, uint32 keyVersion, PQRegistry.Mode mode);
    event QuoteSet(address indexed quote, bool allowed);

    constructor(PQRegistry registry_, address quoteAdmin_, address[] memory quotes) {
        registry = registry_; quoteAdmin = quoteAdmin_;
        for (uint256 i; i < quotes.length; ++i) { quoteAllowed[quotes[i]] = true; emit QuoteSet(quotes[i], true); }
    }

    /// Opens or closes a quote token. Has no power over existing tokens or funds.
    function setQuote(address quote, bool allowed) external {
        require(msg.sender == quoteAdmin, "admin");
        quoteAllowed[quote] = allowed;
        emit QuoteSet(quote, allowed);
    }

    /// BNB, plus screened quotes that Flap has enabled
    function isQuoteTokenSupported(address q) public view returns (bool) {
        return q == address(0) || (quoteAllowed[q] && ILaunchPortal(PORTAL).getQuoteTokenConfiguration(q).enabled == 1);
    }

    /// The 32 bytes both algorithms sign. The salt is bound through the token address it produces.
    function digestOf(Request calldata r, address creator) public view returns (bytes32) {
        PQRegistry.KeySet memory k = registry.keySet(LAUNCH_ROLE, r.keyVersion);
        bytes32 text = keccak256(abi.encode(keccak256(bytes(r.name)), keccak256(bytes(r.symbol)), keccak256(bytes(r.meta))));
        bytes32 terms = keccak256(abi.encode(r.quoteToken, r.firstBuy, r.taxRate, r.deadline, r.keyVersion));
        return keccak256(abi.encode(keccak256("PQFlap.Launcher.v1"), block.chainid, address(this), k.slh, k.ml, creator, r.token, text, terms));
    }

    /// Both signatures must cover the selected wallet. Default launches retain the V1 digest.
    function digestForWallet(Request calldata r, address creator, address wallet) public view returns (bytes32) {
        require(wallet != address(0), "wallet");
        return keccak256(abi.encode(keccak256("PQFlap.Launcher.wallet.v1"), digestOf(r, creator), wallet));
    }

    function launch(Request calldata r, Sigs calldata g) external payable returns (address token) {
        return _launch(r, g, address(0));
    }

    function launchToWallet(Request calldata r, Sigs calldata g, address wallet) external payable returns (address token) {
        require(wallet != address(0), "wallet");
        return _launch(r, g, wallet);
    }

    function _launch(Request calldata r, Sigs calldata g, address wallet) private returns (address token) {
        require(lock == 0, "reentry"); lock = 1;
        require(msg.sender == tx.origin && msg.sender.code.length == 0, "wallet only");
        require(block.timestamp <= r.deadline, "expired");
        require(r.taxRate == 100 || r.taxRate == 200 || r.taxRate == 300, "tax");
        require(isQuoteTokenSupported(r.quoteToken), "quote");
        bytes32 digest = wallet == address(0) ? digestOf(r, msg.sender) : digestForWallet(r, msg.sender, wallet);
        require(registry.check(LAUNCH_ROLE, r.keyVersion, digest, g), "pq");

        bool native = r.quoteToken == address(0);
        require(msg.value == (native ? r.firstBuy : 0), "value");
        uint256 nativeBefore = address(this).balance - msg.value;
        uint256 quoteBefore;
        if (!native && r.firstBuy > 0) {
            quoteBefore = _balance(r.quoteToken);
            _call(r.quoteToken, abi.encodeWithSelector(0x23b872dd, msg.sender, address(this), uint256(r.firstBuy)));
            _call(r.quoteToken, abi.encodeWithSelector(0x095ea7b3, PORTAL, uint256(r.firstBuy)));
        }

        token = ILaunchPortal(PORTAL).newTokenV6{value: msg.value}(_params(r, wallet));
        require(token == r.token, "token");
        records[token] = Record(digest, r.deadline, r.keyVersion, r.quoteToken, uint64(block.number), registry.mode(), r.taxRate, msg.sender, r.firstBuy);
        tokens.push(token);
        emit Launched(token, msg.sender, digest, r.keyVersion, registry.mode());

        // first buy and any refund go back to the creator
        uint256 bought = _balance(token);
        if (bought > 0) _call(token, abi.encodeWithSelector(0xa9059cbb, msg.sender, bought));
        if (!native && r.firstBuy > 0) {
            uint256 left = _balance(r.quoteToken) - quoteBefore;
            _call(r.quoteToken, abi.encodeWithSelector(0x095ea7b3, PORTAL, uint256(0)));
            if (left > 0) _call(r.quoteToken, abi.encodeWithSelector(0xa9059cbb, msg.sender, left));
        }
        uint256 refund = address(this).balance - nativeBefore;
        if (refund > 0) { (bool ok,) = msg.sender.call{value: refund}(""); require(ok, "refund"); }
        lock = 0;
    }

    function _params(Request calldata r, address wallet) private view returns (IPortalTypes.NewTokenV6Params memory p) {
        p.name = r.name; p.symbol = r.symbol; p.meta = r.meta; p.salt = r.salt;
        p.dexThresh = IPortalCommonTypes.DexThreshType(1);
        p.migratorType = IPortalTypes.MigratorType(1);
        p.quoteToken = r.quoteToken; p.quoteAmt = r.firstBuy;
        p.buyTaxRate = r.taxRate; p.sellTaxRate = r.taxRate;
        p.taxDuration = 3153600000;
        if (wallet == address(0)) {
            p.beneficiary = msg.sender;
            p.dividendBps = 10_000;
            p.minimumShareBalance = MINIMUM_SHARE;
            p.dividendToken = r.quoteToken;
        } else {
            p.beneficiary = wallet;
            p.mktBps = 10_000;
        }
        p.tokenVersion = IPortalTypes.TokenVersion(6);
    }

    function tokenCount() external view returns (uint256) { return tokens.length; }

    function record(address token) external view returns (Record memory) { return records[token]; }

    function _balance(address token) private view returns (uint256 v) {
        (bool ok, bytes memory d) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        require(ok && d.length >= 32, "balance");
        v = abi.decode(d, (uint256));
    }

    function _call(address token, bytes memory data) private {
        (bool ok, bytes memory d) = token.call(data);
        require(ok && token.code.length > 0 && (d.length == 0 || abi.decode(d, (bool))), "token call");
    }

    receive() external payable {}
}
