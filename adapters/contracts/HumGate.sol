// SPDX-License-Identifier: MIT
// .hum runtime gate for Solidity (Sol). Enforces a compiled .hum
// policy registered by the owner, same decision order as the Python
// authoring simulator and the Ruby adapter:
//   unknown_tool -> bad_args -> guard_failed -> cap_exceeded ->
//   approval_required -> err:<code>/undeclared_error -> ok
// A guard only narrows; it never replaces owner approval. Approval is exact-args and single-use: argsHash is DERIVED on-chain
// from (toolId, caller, values) — never caller-supplied — and approval
// binds that caller. stateValues are trusted-only: written by the
// owner-designated stateProvider into storage, never passed by the
// requesting caller. Rate (calls) caps are enforced; unknown cap kinds
// revert at registration. policyHash is computed on-chain from the
// registered structs and must match the supplied hash. Decimals are
// exact coeff+scale (no float exists on-chain). Nothing here deploys or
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
    uint8 internal constant K_DECIMAL = 7; // exact: num=coeff, scale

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
        int8 scale;     // K_DECIMAL only: value = num * 10^-scale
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
        uint8 kind; // 0 max, 1 allowlist, 2 calls-rate (enforced)
        uint8 paramIdx;
        int256 max; // max value / max calls for kind 2
        Value[] values;
        int8 scale; // kind 0 decimal cap: max is coeff at this scale
        uint256 windowSeconds; // kind 2 only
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
        uint256 rateCount;
        uint256 rateWindowStart;
    }

    address public owner;
    mapping(bytes32 => Tool) internal tools;
    mapping(bytes32 => bool) public approvals; // keccak(tool,caller,argsHash)
    address public stateProvider; // trusted-only state writer
    Value[] internal storedState;
    uint256 public stateVersion;
    uint256 public auditSeq;
    bytes32 public auditHead;

    event ToolRegistered(bytes32 indexed tool, bytes32 policyHash);
    event Approved(bytes32 indexed tool, bytes32 argsHash);
    // Audit equivalence: same fields/order as Python/Ruby adapters
    // (seq,event,tool,code,args_sha256,prev); head = sha256 over the
    // canonical packed encoding below. Semantic equivalence is the
    // claim; byte-identical JSON hashing is not (see README).
    event Audit(uint256 seq, string eventKind, bytes32 indexed tool,
                string code, bytes32 argsHash, bytes32 prev, bytes32 head);
    event StateUpdated(uint256 version, address provider);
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
        require(effect <= EFFECT_CHANNEL, "bad effect");
        require(policyHash == computePolicyHash(toolId, effect, params,
            guards, caps, hasErrors, anyError, errorCodes, onErr),
            "policyHash mismatch: hash must commit to registered policy");
        for (uint256 i = 0; i < caps.length; i++) {
            require(caps[i].kind <= 2, "unknown cap kind: refused, not ignored");
            if (caps[i].kind == 2)
                require(caps[i].max > 0 && caps[i].windowSeconds > 0,
                        "rate cap needs max>0 and window>0");
        }
        for (uint256 i = 0; i < guards.length; i++) {
            require(guards[i].op <= OP_IN && guards[i].rhsKind <= 2,
                    "bad guard");
            _requireValidValue(guards[i].literal);
        }
        for (uint256 i = 0; i < params.length; i++)
            _requireValidValue(params[i].defaultValue);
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
            c.scale = caps[i].scale;
            c.windowSeconds = caps[i].windowSeconds;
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

    /// argsHash is derived, never supplied: binds tool, caller, values.
    function deriveArgsHash(bytes32 toolId, address caller,
        Value[] calldata values) public pure returns (bytes32) {
        return keccak256(abi.encode(toolId, caller, values));
    }

    /// Owner approves one exact call by one exact caller, single-use.
    /// Owner obtains argsHash from deriveArgsHash(tool, caller, values).
    function approve(bytes32 toolId, bytes32 argsHash, address caller)
        external onlyOwner {
        approvals[keccak256(abi.encode(toolId, caller, argsHash))] = true;
        emit Approved(toolId, argsHash);
    }

    function setStateProvider(address provider) external onlyOwner {
        stateProvider = provider;
    }

    /// Trusted-only state: only stateProvider writes; gate() reads
    /// storage. A requesting caller cannot inject stateValues.
    function updateState(Value[] calldata values) external {
        require(msg.sender == stateProvider && stateProvider != address(0),
                "state provider only");
        delete storedState;
        for (uint256 i = 0; i < values.length; i++) {
            _requireValidValue(values[i]);
            storedState.push(values[i]);
        }
        stateVersion++;
        emit StateUpdated(stateVersion, msg.sender);
    }

    function _requireValidValue(Value calldata v) internal pure {
        require(v.kind <= K_DECIMAL, "bad value kind");
        if (v.kind == K_DECIMAL)
            require(v.scale >= -30 && v.scale <= 30, "decimal scale range");
    }

    function _hashValue(bytes32 h, Value calldata v)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(h, v.kind, v.num, v.boolean,
                                    v.hash, v.length, v.scale));
    }

    /// Policy integrity: hash commits to every registered field, so a
    /// supplied policyHash cannot describe different structs than stored.
    function computePolicyHash(bytes32 toolId, uint8 effect,
        Param[] calldata params, Guard[] calldata guards,
        Cap[] calldata caps, bool hasErrors, bool anyError,
        bytes32[] calldata errorCodes, bytes32 onErr)
        public pure returns (bytes32 h) {
        h = keccak256(abi.encode(toolId, effect, hasErrors, anyError, onErr));
        for (uint256 i = 0; i < params.length; i++) {
            h = keccak256(abi.encode(h, params[i].nameHash,
                params[i].typeKind, params[i].required, params[i].hasDefault));
            h = _hashValue(h, params[i].defaultValue);
        }
        for (uint256 i = 0; i < guards.length; i++) {
            h = keccak256(abi.encode(h, guards[i].paramIdx,
                guards[i].sourceState, guards[i].op, guards[i].rhsKind,
                guards[i].rhsIdx));
            h = _hashValue(h, guards[i].literal);
            for (uint256 j = 0; j < guards[i].values.length; j++)
                h = _hashValue(h, guards[i].values[j]);
        }
        for (uint256 i = 0; i < caps.length; i++) {
            h = keccak256(abi.encode(h, caps[i].kind, caps[i].paramIdx,
                caps[i].max, caps[i].scale, caps[i].windowSeconds));
            for (uint256 j = 0; j < caps[i].values.length; j++)
                h = _hashValue(h, caps[i].values[j]);
        }
        for (uint256 i = 0; i < errorCodes.length; i++)
            h = keccak256(abi.encode(h, errorCodes[i]));
    }

    function _audit(bytes32 toolId, string memory code, bytes32 argsHash)
        internal
    {
        string memory eventKind = keccak256(bytes(code)) ==
            keccak256(bytes("allowed")) ? "allowed" :
            keccak256(bytes(code)) == keccak256(bytes("error"))
            ? "error" : "refused";
        bytes32 prev = auditHead;
        auditHead = sha256(abi.encodePacked(prev, auditSeq, eventKind,
                                           toolId, code, argsHash));
        emit Audit(auditSeq, eventKind, toolId, code, argsHash, prev,
                   auditHead);
        auditSeq++;
    }

    function _strictEq(Value memory a, Value memory b)
        internal pure returns (bool)
    {
        if (a.kind != b.kind) return false;
        if (a.kind == K_NUMBER) return a.num == b.num;
        if (a.kind == K_BOOL) return a.boolean == b.boolean;
        if (a.kind == K_STRING) return a.hash == b.hash;
        if (a.kind == K_DECIMAL) return _decimalCmp(a, b) == 0;
        return false;
    }

    /// Exact decimal compare, no float: cross-scale by coeff scaling.
    /// Returns -1/0/1, or 2 if scaling would overflow (fail closed).
    function _decimalCmp(Value memory a, Value memory b)
        internal pure returns (int256) {
        int256 d = int256(a.scale) - int256(b.scale);
        int256 ac = a.num; int256 bc = b.num;
        if (d > 0) { if (!_scaleUp(bc, uint256(d))) return 2;
                     bc *= int256(10 ** uint256(d)); }
        if (d < 0) { if (!_scaleUp(ac, uint256(-d))) return 2;
                     ac *= int256(10 ** uint256(-d)); }
        if (ac < bc) return -1;
        if (ac > bc) return 1;
        return 0;
    }
    function _scaleUp(int256 coeff, uint256 digits)
        internal pure returns (bool) {
        if (digits > 60) return false;
        int256 limit = type(int256).max / int256(10 ** digits);
        return coeff <= limit && coeff >= -limit;
    }

    function _guardHolds(
        Guard storage g,
        Value[] memory args
    ) internal view returns (bool) {
        Value memory left;
        if (g.sourceState) {
            if (g.paramIdx >= storedState.length) return false;
            left = storedState[g.paramIdx];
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
            if (g.rhsIdx >= storedState.length) return false;
            right = storedState[g.rhsIdx];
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
        // Type compatibility first: != across kinds is NOT true, it
        // fails closed (a string is not "not equal" to a number here).
        if (left.kind != right.kind) return false;
        if (g.op == OP_EQ) return _strictEq(left, right);
        if (g.op == OP_NE) return !_strictEq(left, right);
        if (left.kind == K_DECIMAL) {
            int256 c = _decimalCmp(left, right);
            if (c == 2) return false;
            if (g.op == OP_LE) return c <= 0;
            if (g.op == OP_GE) return c >= 0;
            if (g.op == OP_LT) return c < 0;
            if (g.op == OP_GT) return c > 0;
            return false;
        }
        // Ordering is numeric/decimal only on-chain (string ordering
        // in the Python/Ruby adapters is not reproduced; see README).
        if (left.kind != K_NUMBER) return false;
        if (g.op == OP_LE) return left.num <= right.num;
        if (g.op == OP_GE) return left.num >= right.num;
        if (g.op == OP_LT) return left.num < right.num;
        if (g.op == OP_GT) return left.num > right.num;
        return false;
    }

    /// Decide one call. `values` aligns with registered params
    /// (K_MISSING for absent); authoritative state comes only from
    /// storedState (trusted stateProvider). argsHash is derived from
    /// (toolId, msg.sender, values). `outcomeError` is
    /// keccak256(error code) or 0 for success.
    /// Returns (ok, code) with code matching the other adapters,
    /// except structured errors return ("err", errorCodeHash).
    function gate(
        bytes32 toolId,
        Value[] calldata values,
        bytes32 outcomeError
    ) external returns (bool ok, string memory code) {
        bytes32 argsHash = deriveArgsHash(toolId, msg.sender, values);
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
            } else if (args[i].kind == K_DECIMAL &&
                       (args[i].scale < -30 || args[i].scale > 30)) {
                _audit(toolId, "bad_args", argsHash);
                return (false, "bad_args");
            } else if (p.typeKind != K_ANY && args[i].kind != p.typeKind) {
                _audit(toolId, "bad_args", argsHash);
                return (false, "bad_args");
            }
        }
        // Guards before caps, before approval.
        for (uint256 i = 0; i < t.guards.length; i++) {
            if (!_guardHolds(t.guards[i], args)) {
                _audit(toolId, "guard_failed", argsHash);
                return (false, "guard_failed");
            }
        }
        for (uint256 i = 0; i < t.caps.length; i++) {
            Cap storage c = t.caps[i];
            if (c.kind == 2) { // calls-rate cap, enforced
                if (block.timestamp >= t.rateWindowStart + c.windowSeconds) {
                    t.rateWindowStart = block.timestamp; t.rateCount = 0;
                }
                if (t.rateCount >= uint256(c.max)) {
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
                t.rateCount++; // admitted past caps; counts pre-approval
                continue;
            }
            if (c.paramIdx >= args.length) continue;
            Value memory v = args[c.paramIdx];
            if (v.kind == K_MISSING) continue;
            if (c.kind == 0 && v.kind == K_DECIMAL) {
                Value memory capVal = Value(K_DECIMAL, c.max, false,
                                            bytes32(0), 0, c.scale);
                int256 cmp = _decimalCmp(v, capVal);
                if (cmp == 2 || cmp > 0) {
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            } else if (c.kind == 0) {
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
            bytes32 key = keccak256(abi.encode(toolId, msg.sender, argsHash));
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
