// SPDX-License-Identifier: MIT
// .hum runtime gate for Solidity (Sol). Enforces a compiled .hum
// policy registered by the owner, same decision order as the Python
// authoring simulator and the Ruby adapter:
//   unknown_tool -> bad_args -> guard_failed -> cap_exceeded ->
//   approval_required -> err:<code>/undeclared_error -> ok
// A guard only narrows; it never replaces owner approval. Approval
// is exact-args (argsHash) and single-use. Nothing here deploys or
// moves value; gate() only decides, audits, and consumes approval.
// (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE.
pragma solidity ^0.8.26;

contract HumGate {
    // Value kinds / param types
    uint8 internal constant K_MISSING = 0;
    uint8 internal constant K_NUMBER = 1; // int256; scale decimals off-chain
    uint8 internal constant K_BOOL = 2;
    uint8 internal constant K_STRING = 3; // hash + length
    uint8 internal constant K_ARRAY = 4;  // length
    uint8 internal constant K_OBJECT = 5;
    uint8 internal constant K_ANY = 6;

    uint8 internal constant EFFECT_READ = 0;
    uint8 internal constant EFFECT_WRITE = 1;
    uint8 internal constant EFFECT_CHANNEL = 2;

    // Guard ops
    uint8 internal constant OP_TRUTHY = 0;
    uint8 internal constant OP_EQ = 1;
    uint8 internal constant OP_NE = 2;
    uint8 internal constant OP_LE = 3;
    uint8 internal constant OP_GE = 4;
    uint8 internal constant OP_LT = 5;
    uint8 internal constant OP_GT = 6;
    uint8 internal constant OP_IN = 7;

    struct Value {
        uint8 kind;
        int256 num;
        bool boolean;
        bytes32 hash;   // keccak256 of string bytes for K_STRING
        uint256 length; // string/array length for caps
    }

    struct Param {
        bytes32 nameHash;
        uint8 typeKind;
        bool required;
        bool hasDefault;
        Value defaultValue;
    }

    struct Guard {
        uint8 paramIdx;
        bool sourceState; // left side from authoritative stateValues
        uint8 op;
        uint8 rhsKind;    // 0 literal, 1 state[rhsIdx], 2 args[rhsIdx]
        uint8 rhsIdx;
        Value literal;
        Value[] values;   // OP_IN allowlist
    }

    struct Cap {
        uint8 kind; // 0 max, 1 allowlist (calls caps: see README)
        uint8 paramIdx;
        int256 max;
        Value[] values;
    }

    struct Tool {
        bool exists;
        uint8 effect;
        bytes32 policyHash;
        Param[] params;
        Guard[] guards;
        Cap[] caps;
        bool hasErrors;
        bool anyError; // bare `| err`
        bytes32[] errorCodes; // keccak256 of code strings
        bytes32 onErr;        // tool id hash to route to, or 0
    }

    address public owner;
    mapping(bytes32 => Tool) internal tools;
    mapping(bytes32 => bool) public approvals; // keccak(tool,argsHash)
    uint256 public auditSeq;
    bytes32 public auditHead;

    event ToolRegistered(bytes32 indexed tool, bytes32 policyHash);
    event Approved(bytes32 indexed tool, bytes32 argsHash);
    event Audit(uint256 seq, bytes32 indexed tool, string code,
                bytes32 argsHash, bytes32 head);
    event ErrorRouted(bytes32 indexed tool, bytes32 indexed onErr,
                      bytes32 errorCode);

    modifier onlyOwner() {
        require(msg.sender == owner, "owner only");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function registerTool(
        bytes32 toolId,
        uint8 effect,
        bytes32 policyHash,
        Param[] calldata params,
        Guard[] calldata guards,
        Cap[] calldata caps,
        bool hasErrors,
        bool anyError,
        bytes32[] calldata errorCodes,
        bytes32 onErr
    ) external onlyOwner {
        Tool storage t = tools[toolId];
        require(!t.exists, "tool exists; register a new id for new policy");
        t.exists = true;
        t.effect = effect;
        t.policyHash = policyHash;
        for (uint256 i = 0; i < params.length; i++) t.params.push(params[i]);
        for (uint256 i = 0; i < guards.length; i++) {
            Guard storage g = t.guards.push();
            g.paramIdx = guards[i].paramIdx;
            g.sourceState = guards[i].sourceState;
            g.op = guards[i].op;
            g.rhsKind = guards[i].rhsKind;
            g.rhsIdx = guards[i].rhsIdx;
            g.literal = guards[i].literal;
            for (uint256 j = 0; j < guards[i].values.length; j++)
                g.values.push(guards[i].values[j]);
        }
        for (uint256 i = 0; i < caps.length; i++) {
            Cap storage c = t.caps.push();
            c.kind = caps[i].kind;
            c.paramIdx = caps[i].paramIdx;
            c.max = caps[i].max;
            for (uint256 j = 0; j < caps[i].values.length; j++)
                c.values.push(caps[i].values[j]);
        }
        t.hasErrors = hasErrors;
        t.anyError = anyError;
        for (uint256 i = 0; i < errorCodes.length; i++)
            t.errorCodes.push(errorCodes[i]);
        t.onErr = onErr;
        emit ToolRegistered(toolId, policyHash);
    }

    /// Owner approves one exact call: tool + argsHash, single-use.
    function approve(bytes32 toolId, bytes32 argsHash) external onlyOwner {
        approvals[keccak256(abi.encode(toolId, argsHash))] = true;
        emit Approved(toolId, argsHash);
    }

    function _audit(bytes32 toolId, string memory code, bytes32 argsHash)
        internal
    {
        auditHead = keccak256(
            abi.encode(auditHead, auditSeq, toolId, code, argsHash));
        emit Audit(auditSeq, toolId, code, argsHash, auditHead);
        auditSeq++;
    }

    function _strictEq(Value memory a, Value memory b)
        internal pure returns (bool)
    {
        if (a.kind != b.kind) return false;
        if (a.kind == K_NUMBER) return a.num == b.num;
        if (a.kind == K_BOOL) return a.boolean == b.boolean;
        if (a.kind == K_STRING) return a.hash == b.hash;
        return false;
    }

    function _guardHolds(
        Guard storage g,
        Value[] memory args,
        Value[] calldata stateValues
    ) internal view returns (bool) {
        Value memory left;
        if (g.sourceState) {
            if (g.paramIdx >= stateValues.length) return false;
            left = stateValues[g.paramIdx];
        } else {
            if (g.paramIdx >= args.length) return false;
            left = args[g.paramIdx];
        }
        if (left.kind == K_MISSING) return false;
        if (g.op == OP_TRUTHY)
            return left.kind == K_BOOL && left.boolean;
        if (g.op == OP_IN) {
            for (uint256 i = 0; i < g.values.length; i++)
                if (_strictEq(left, g.values[i])) return true;
            return false;
        }
        Value memory right;
        if (g.rhsKind == 1) {
            if (g.rhsIdx >= stateValues.length) return false;
            right = stateValues[g.rhsIdx];
        } else if (g.rhsKind == 2) {
            if (g.rhsIdx >= args.length) return false;
            right = args[g.rhsIdx];
        } else {
            right = g.literal;
        }
        if (right.kind == K_MISSING) return false;
        bool leftBool = left.kind == K_BOOL;
        bool rightBool = right.kind == K_BOOL;
        if (leftBool != rightBool) return false;
        if (g.op == OP_EQ) return _strictEq(left, right);
        if (g.op == OP_NE) return !_strictEq(left, right);
        // Ordering is numeric only on-chain (string ordering in the
        // Python/Ruby adapters is not reproduced; see README).
        if (left.kind != K_NUMBER || right.kind != K_NUMBER) return false;
        if (g.op == OP_LE) return left.num <= right.num;
        if (g.op == OP_GE) return left.num >= right.num;
        if (g.op == OP_LT) return left.num < right.num;
        if (g.op == OP_GT) return left.num > right.num;
        return false;
    }

    /// Decide one call. `values` aligns with registered params
    /// (K_MISSING for absent); `stateValues` is authoritative state
    /// supplied by the calling contract, never the requesting agent.
    /// `outcomeError` is keccak256(error code) or 0 for success.
    /// Returns (ok, code) with code matching the other adapters,
    /// except structured errors return ("err", errorCodeHash).
    function gate(
        bytes32 toolId,
        Value[] calldata values,
        Value[] calldata stateValues,
        bytes32 argsHash,
        bytes32 outcomeError
    ) external returns (bool ok, string memory code) {
        Tool storage t = tools[toolId];
        if (!t.exists) {
            _audit(toolId, "unknown_tool", argsHash);
            return (false, "unknown_tool");
        }
        // bad_args: arity, missing required, type mismatch.
        if (values.length != t.params.length) {
            _audit(toolId, "bad_args", argsHash);
            return (false, "bad_args");
        }
        Value[] memory args = new Value[](values.length);
        for (uint256 i = 0; i < values.length; i++) {
            args[i] = values[i];
            Param storage p = t.params[i];
            if (args[i].kind == K_MISSING) {
                if (p.required) {
                    _audit(toolId, "bad_args", argsHash);
                    return (false, "bad_args");
                }
                if (p.hasDefault) args[i] = p.defaultValue;
            } else if (p.typeKind != K_ANY && args[i].kind != p.typeKind) {
                _audit(toolId, "bad_args", argsHash);
                return (false, "bad_args");
            }
        }
        // Guards before caps, before approval.
        for (uint256 i = 0; i < t.guards.length; i++) {
            if (!_guardHolds(t.guards[i], args, stateValues)) {
                _audit(toolId, "guard_failed", argsHash);
                return (false, "guard_failed");
            }
        }
        for (uint256 i = 0; i < t.caps.length; i++) {
            Cap storage c = t.caps[i];
            if (c.paramIdx >= args.length) continue;
            Value memory v = args[c.paramIdx];
            if (v.kind == K_MISSING) continue;
            if (c.kind == 0) {
                int256 size = (v.kind == K_STRING || v.kind == K_ARRAY)
                    ? int256(v.length) : v.num;
                if ((v.kind == K_NUMBER || v.kind == K_STRING ||
                     v.kind == K_ARRAY) && size > c.max) {
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            } else if (c.kind == 1) {
                bool found = false;
                for (uint256 j = 0; j < c.values.length; j++)
                    if (_strictEq(v, c.values[j])) found = true;
                if (!found) {
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            }
        }
        if (t.effect == EFFECT_WRITE) {
            bytes32 key = keccak256(abi.encode(toolId, argsHash));
            if (!approvals[key]) {
                _audit(toolId, "approval_required", argsHash);
                return (false, "approval_required");
            }
            approvals[key] = false; // single-use
        }
        if (outcomeError != bytes32(0)) {
            bool declared = t.hasErrors && t.anyError;
            if (t.hasErrors && !t.anyError) {
                for (uint256 i = 0; i < t.errorCodes.length; i++)
                    if (t.errorCodes[i] == outcomeError) declared = true;
            }
            if (!declared) {
                _audit(toolId, "undeclared_error", argsHash);
                return (false, "undeclared_error");
            }
            _audit(toolId, "error", argsHash);
            if (t.onErr != bytes32(0))
                emit ErrorRouted(toolId, t.onErr, outcomeError);
            return (false, "err");
        }
        _audit(toolId, "allowed", argsHash);
        return (true, "ok");
    }
}
