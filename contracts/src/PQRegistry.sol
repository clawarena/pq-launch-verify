// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SSTORE2} from "./SSTORE2.sol";

/// Both signatures. Public keys are passed in with the call and checked against their hashes.
struct Sigs { bytes pkS; bytes sigS; bytes pkM; bytes sigM; }

/**
 * Platform key registry and entry point for dual post-quantum verification. Not upgradeable, no owner.
 *
 * Two verification paths are fixed at deployment:
 *   EVM    standalone verifier contracts (address and code hash pinned)
 *   NATIVE BEP-736 precompiles 0x71 / 0x72 (addresses hard-coded)
 * The admin dual signature can switch to NATIVE once. Both paths are checked in the switching
 * transaction and must agree. No function can disable verification, skip an algorithm, change a
 * verifier address or downgrade.
 *
 * Both algorithms must always pass. Every low-level call requires success, exactly 32 bytes and value 1.
 */
contract PQRegistry {
    enum Mode { EVM, NATIVE }

    uint8 public constant LAUNCH = 0;
    uint8 public constant ADMIN = 1;
    uint8 public constant BUYBACK = 2;

    address public constant NATIVE_ML = address(0x71);
    address public constant NATIVE_SLH = address(0x72);

    uint256 private constant SLH_PK = 32;
    uint256 private constant ML_PK = 1952;
    uint256 private constant SLH_SIG = 7856;
    uint256 private constant ML_SIG = 3309;

    struct KeySet { bytes32 slh; bytes32 ml; address pubkeys; uint64 activatedBlock; uint64 retiredBlock; }

    address public immutable slhEvm;
    address public immutable mlEvm;
    bytes32 public immutable slhEvmCodehash;
    bytes32 public immutable mlEvmCodehash;

    Mode public mode;
    uint64 public nativeActivatedBlock;
    uint256 public adminNonce;
    mapping(uint8 => KeySet[]) private history;
    mapping(bytes32 => bool) public usedKey;

    event KeyActivated(uint8 indexed role, uint32 indexed version, bytes32 slh, bytes32 ml, address pubkeys);
    event NativeVerificationActivated(uint256 blockNumber, Mode mode, uint32 adminVersion, bytes32 activationDigest);

    /// @param launchKeys slhPk(32) || mlPk(1952)
    /// @param adminKeys  slhPk(32) || mlPk(1952)
    /// @param buybackKeys slhPk(32) || mlPk(1952)
    constructor(address slhEvm_, address mlEvm_, bytes memory launchKeys, bytes memory adminKeys, bytes memory buybackKeys) {
        require(slhEvm_.code.length > 0 && mlEvm_.code.length > 0, "evm verifier");
        slhEvm = slhEvm_; mlEvm = mlEvm_;
        slhEvmCodehash = slhEvm_.codehash; mlEvmCodehash = mlEvm_.codehash;
        _push(LAUNCH, launchKeys);
        _push(ADMIN, adminKeys);
        _push(BUYBACK, buybackKeys);
    }

    // ---------------------------------------------------------------- keys

    function _push(uint8 role, bytes memory pubkeys) private {
        require(pubkeys.length == SLH_PK + ML_PK, "pubkey length");
        bytes32 s; bytes32 m;
        assembly {
            s := keccak256(add(pubkeys, 32), 32)
            m := keccak256(add(pubkeys, 64), 1952)
        }
        require(!usedKey[s] && !usedKey[m], "key reused");
        usedKey[s] = true; usedKey[m] = true;
        address pointer = SSTORE2.write(pubkeys);
        history[role].push(KeySet(s, m, pointer, uint64(block.number), 0));
        emit KeyActivated(role, uint32(history[role].length - 1), s, m, pointer);
    }

    function currentVersion(uint8 role) public view returns (uint32) { return uint32(history[role].length - 1); }
    function keySet(uint8 role, uint32 version) public view returns (KeySet memory) { return history[role][version]; }

    /// Raw public keys of any historical version
    function publicKeys(uint8 role, uint32 version) external view returns (bytes memory pkS, bytes memory pkM) {
        bytes memory all = SSTORE2.read(history[role][version].pubkeys);
        pkS = new bytes(SLH_PK); pkM = new bytes(ML_PK);
        for (uint256 i; i < SLH_PK; ++i) pkS[i] = all[i];
        assembly { mcopy(add(pkM, 32), add(all, 64), 1952) }
    }

    // ---------------------------------------------------------------- verification paths

    function _lengthsOk(Sigs calldata g) private pure returns (bool) {
        return g.pkS.length == SLH_PK && g.sigS.length == SLH_SIG && g.pkM.length == ML_PK && g.sigM.length == ML_SIG;
    }

    function _call(address target, bytes memory input) private view returns (bool answered, uint256 value) {
        (bool ok, bytes memory r) = target.staticcall(input);
        if (!ok || r.length != 32) return (false, 0);
        return (true, abi.decode(r, (uint256)));
    }

    function _isOne(address target, bytes memory input) private view returns (bool) {
        (bool answered, uint256 v) = _call(target, input);
        return answered && v == 1;
    }

    /// An explicit "invalid" answer: call succeeded, 32 bytes, value 0. Empty return does not count.
    function _isZero(address target, bytes memory input) private view returns (bool) {
        (bool answered, uint256 v) = _call(target, input);
        return answered && v == 0;
    }

    /// EVM path. The eth-act verifier expects pk || signature || message
    function verifyEvm(bytes32 digest, Sigs calldata g) public view returns (bool ml, bool slh) {
        if (!_lengthsOk(g) || slhEvm.codehash != slhEvmCodehash || mlEvm.codehash != mlEvmCodehash) return (false, false);
        slh = _isOne(slhEvm, abi.encodeWithSelector(bytes4(0x3187b2d4), g.pkS, bytes(""), abi.encodePacked(digest), g.sigS));
        ml = _isOne(mlEvm, abi.encodePacked(g.pkM, g.sigM, digest));
    }

    /// Native path. BEP-736 expects pk || message || signature. Callable by anyone before and after
    /// the switch, so historical signatures can be re-verified.
    function verifyNative(bytes32 digest, Sigs calldata g) public view returns (bool ml, bool slh) {
        if (!_lengthsOk(g)) return (false, false);
        ml = _isOne(NATIVE_ML, abi.encodePacked(g.pkM, digest, g.sigM));
        slh = _isOne(NATIVE_SLH, abi.encodePacked(g.pkS, digest, g.sigS));
    }

    /// Verifies under the active mode; both algorithms are required
    function verify(bytes32 digest, Sigs calldata g) public view returns (bool) {
        (bool ml, bool slh) = mode == Mode.EVM ? verifyEvm(digest, g) : verifyNative(digest, g);
        return ml && slh;
    }

    /// Execution accepts the current key version only
    function check(uint8 role, uint32 version, bytes32 digest, Sigs calldata g) public view returns (bool) {
        if (version != currentVersion(role)) return false;
        KeySet storage k = history[role][version];
        if (keccak256(g.pkS) != k.slh || keccak256(g.pkM) != k.ml) return false;
        return verify(digest, g);
    }

    // ---------------------------------------------------------------- rotation

    function rotationDigest(uint8 role, bytes32 newSlh, bytes32 newMl) public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("PQPad.Rotate.v1"), block.chainid, address(this), role, currentVersion(role), newSlh, newMl, adminNonce));
    }

    function rotate(uint8 role, Sigs calldata admin, Sigs calldata next) external {
        require(role <= BUYBACK, "role");
        bytes32 d = rotationDigest(role, keccak256(next.pkS), keccak256(next.pkM));
        require(check(ADMIN, currentVersion(ADMIN), d, admin), "admin pq");
        require(verify(d, next), "possession");
        adminNonce++;
        history[role][currentVersion(role)].retiredBlock = uint64(block.number);
        _push(role, abi.encodePacked(next.pkS, next.pkM));
    }

    // ---------------------------------------------------------------- native switch

    function activationDigest() public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("PQPad.ActivateNative.v1"), block.chainid, address(this), currentVersion(ADMIN), adminNonce));
    }

    /**
     * One-time, one-way switch. Never relies on dates, block numbers or extcodesize, only on what the
     * two precompiles actually answer:
     * a correct signature is accepted by both paths; a tampered digest is rejected by both paths;
     * the native side must explicitly return 0 for a tampered signature, one byte short, one byte
     * long and empty input.
     */
    function activateNative(Sigs calldata g) external {
        require(mode == Mode.EVM, "already native");
        KeySet storage k = history[ADMIN][currentVersion(ADMIN)];
        require(keccak256(g.pkS) == k.slh && keccak256(g.pkM) == k.ml, "admin key");
        bytes32 d = activationDigest();

        (bool ml, bool slh) = verifyEvm(d, g);
        require(ml && slh, "admin pq");
        (ml, slh) = verifyNative(d, g);
        require(ml && slh, "native valid");

        bytes32 bad = d ^ bytes32(uint256(1));
        (ml, slh) = verifyEvm(bad, g);
        require(!ml && !slh, "evm accepts bad");
        _requireNativeRejects(NATIVE_ML, g.pkM, d, bad, g.sigM);
        _requireNativeRejects(NATIVE_SLH, g.pkS, d, bad, g.sigS);

        mode = Mode.NATIVE;
        nativeActivatedBlock = uint64(block.number);
        adminNonce++;
        emit NativeVerificationActivated(block.number, Mode.NATIVE, currentVersion(ADMIN), d);
    }

    function _requireNativeRejects(address target, bytes calldata pk, bytes32 d, bytes32 bad, bytes calldata sig) private view {
        require(_isZero(target, abi.encodePacked(pk, bad, sig)), "native bad message");
        bytes memory mutated = sig;
        mutated[0] = bytes1(uint8(mutated[0]) ^ 1);
        require(_isZero(target, abi.encodePacked(pk, d, mutated)), "native bad signature");
        require(_isZero(target, abi.encodePacked(pk, d, sig[:sig.length - 1])), "native short");
        require(_isZero(target, abi.encodePacked(pk, d, sig, bytes1(0))), "native long");
        require(_isZero(target, ""), "native empty");
    }
}
