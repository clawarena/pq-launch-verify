// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// Stores a large write-once blob as contract code: it stays in chain state, readable from any full
/// node, with no dependency on historical transactions or logs.
library SSTORE2 {
    function write(bytes memory data) internal returns (address pointer) {
        bytes memory code = abi.encodePacked(hex"600B5981380380925939F3", hex"00", data);
        assembly { pointer := create(0, add(code, 32), mload(code)) }
        require(pointer != address(0), "sstore2");
    }

    function read(address pointer) internal view returns (bytes memory data) {
        uint256 size = pointer.code.length;
        require(size > 0, "sstore2 empty");
        data = new bytes(size - 1);
        assembly { extcodecopy(pointer, add(data, 32), 1, sub(size, 1)) }
    }
}
