// SPDX-License-Identifier: MIT
// .hum runtime gate for Solidity (Sol). Enforces a compiled .hum
// policy registered by the owner, same decision order as the Python
// authoring simulator and the Ruby adapter:
//   unknown_tool -> bad_args -> guard_failed -> cap_exceeded ->
//   approval_required -> err:<code>/undeclared_error -> ok
// A guard only narrows; it never replaces owner approval. Approval is
// derived from the registered policy: a write tool MUST register an
// approvalMode (1 each-time, 2 exact-args, 3 exact-args single-use)
// or registration reverts; read/channel tools must register mode 0.
// argsHash is DERIVED on-chain from (toolId, caller, values) — never
// caller-supplied — and approval binds that caller and expires after
// a bounded number of blocks (block.number is monotonic; wall time
// cannot extend it). Single-use modes consume the approval.
// stateValues are trusted-only: written by the owner-designated
// stateProvider into storage, never passed by the requesting caller;
// a tool may bound state staleness in blocks (maxStateAgeBlocks) and
// gateWithStateVersion refuses a snapshot older than the caller's
// prepared version (stale_snapshot). Rate (calls) caps are enforced
// per cap with independent counters, refunded on approval refusal;
// unknown cap kinds revert at registration. Struct defaults are
// complete and canonical: unused Value fields must be zero (den=1),
// a param without a default must carry the canonical missing value,
// required+hasDefault reverts, and every index/length is bounds
// checked at registration. policyHash is computed on-chain from the
// registered structs (including approvalMode and maxStateAgeBlocks)
// and must match the supplied hash. Numbers are exact: K_DECIMAL is
// coeff+scale, K_RATIONAL is num/den (Logos invariant, e.g. 1/3);
// there is no float and no NaN on-chain — den=0 / out-of-range scale
// is the non-finite analogue and reverts/refuses. Nothing here
// deploys or moves value; gate() only decides, audits, consumes.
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
    uint8 internal constant K_RATIONAL = 8; // exact Logos: num/den

    // Approval modes (from compiled policy; see policy_translation.py)
    uint8 internal constant APPROVAL_NONE = 0;
    uint8 internal constant APPROVAL_EACH_TIME = 1;
    uint8 internal constant APPROVAL_EXACT_ARGS = 2;
    uint8 internal constant APPROVAL_EXACT_SINGLE = 3;

    uint256 internal constant MAX_PARAMS = 64;
    uint256 internal constant MAX_GUARDS = 64;
    uint256 internal constant MAX_CAPS = 64;
    uint256 internal constant MAX_ERROR_CODES = 64;
    uint256 internal constant MAX_VALUES = 64;
    uint256 internal constant MAX_APPROVAL_TTL_BLOCKS = 100000;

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
        int256 den;     // K_RATIONAL only: value = num/den, den > 0;
                        // canonical 1 for every other kind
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
        int256 den; // kind 0 rational cap: max is num/den (den>0);
                    // canonical 1 otherwise
        uint256 windowSeconds; // kind 2 only
    }

    struct RateState {
        uint256[] hits; // sliding window timestamps, as Python/Ruby
    }

    struct Tool {
        bool exists;
        uint8 effect;
        uint8 approvalMode;
        uint256 maxStateAgeBlocks; // 0 = no staleness bound declared
        bytes32 policyHash;
        Param[] params;
        Guard[] guards;
        Cap[] caps;
        bool hasErrors;
        bool anyError; // bare `| err`
        bytes32[] errorCodes; // keccak256 of code strings
        bytes32 onErr;        // tool id hash to route to, or 0
        bytes32 translationHash; // policy_translation.py hash, bound
                                 // into policyHash at registration
        RateState[] rate;     // parallel to caps; only kind-2 entries used
    }

    address public owner;
    mapping(bytes32 => Tool) internal tools;
    mapping(bytes32 => uint256) public approvalExpiryBlock;
    // keccak(tool,caller,argsHash) -> last block the approval is valid
    address public stateProvider; // trusted-only state writer
    Value[] internal storedState;
    uint256 public stateVersion;
    uint256 public stateBlock; // block.number of last updateState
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
        uint8 approvalMode,
        uint256 maxStateAgeBlocks,
        bytes32 policyHash,
        Param[] calldata params,
        Guard[] calldata guards,
        Cap[] calldata caps,
        bool hasErrors,
        bool anyError,
        bytes32[] calldata errorCodes,
        bytes32 onErr,
        bytes32 translationHash
    ) external onlyOwner {
        require(effect <= EFFECT_CHANNEL, "bad effect");
        // Auth from policy: writes must bind an approval mode,
        // non-writes must not claim one.
        require(approvalMode <= APPROVAL_EXACT_SINGLE, "bad approval mode");
        if (effect == EFFECT_WRITE)
            require(approvalMode != APPROVAL_NONE,
                    "write tool needs approvalMode from policy");
        else
            require(approvalMode == APPROVAL_NONE,
                    "approvalMode only on write tools");
        require(params.length <= MAX_PARAMS && guards.length <= MAX_GUARDS
                && caps.length <= MAX_CAPS
                && errorCodes.length <= MAX_ERROR_CODES,
                "struct length bounds");
        require(translationHash != bytes32(0),
                "translationHash required: structs must be bound to "
                "the policy translation proof");
        require(policyHash == computePolicyHash(toolId, effect,
            approvalMode, maxStateAgeBlocks, params,
            guards, caps, hasErrors, anyError, errorCodes, onErr,
            translationHash),
            "policyHash mismatch: hash must commit to registered policy");
        for (uint256 i = 0; i < caps.length; i++) {
            require(caps[i].kind <= 2, "unknown cap kind: refused, not ignored");
            require(caps[i].values.length <= MAX_VALUES, "cap values bound");
            for (uint256 j = 0; j < caps[i].values.length; j++)
                _requireValidValue(caps[i].values[j]);
            if (caps[i].kind == 2) {
                require(caps[i].max > 0 && caps[i].max <= 10000
                        && caps[i].windowSeconds > 0
                        && caps[i].windowSeconds <= 315360000,
                        "rate cap needs 0<max<=10000 and window>0");
                require(caps[i].paramIdx == 0 && caps[i].scale == 0
                        && caps[i].den == 1 && caps[i].values.length == 0,
                        "rate cap fields must be canonical");
            } else {
                require(caps[i].paramIdx < params.length,
                        "cap paramIdx out of bounds");
                require(caps[i].windowSeconds == 0,
                        "windowSeconds only on rate caps");
                if (caps[i].kind == 0)
                    require(caps[i].scale >= -30 && caps[i].scale <= 30
                            && caps[i].den > 0 && caps[i].values.length == 0,
                            "max cap scale/den bounds");
                else
                    require(caps[i].values.length > 0 && caps[i].max == 0
                            && caps[i].scale == 0 && caps[i].den == 1,
                            "allowlist cap must be complete/canonical");
            }
        }
        for (uint256 i = 0; i < guards.length; i++) {
            require(guards[i].op <= OP_IN && guards[i].rhsKind <= 2,
                    "bad guard");
            require(guards[i].values.length <= MAX_VALUES,
                    "guard values bound");
            if (!guards[i].sourceState)
                require(guards[i].paramIdx < params.length,
                        "guard paramIdx out of bounds");
            else
                require(guards[i].paramIdx < MAX_PARAMS,
                        "guard state idx bound");
            if (guards[i].rhsKind == 2)
                require(guards[i].rhsIdx < params.length,
                        "guard rhsIdx out of bounds");
            if (guards[i].op == OP_IN)
                require(guards[i].values.length > 0,
                        "in guard needs values");
            else
                require(guards[i].values.length == 0,
                        "values only on in guards");
            _requireValidValue(guards[i].literal);
            for (uint256 j = 0; j < guards[i].values.length; j++)
                _requireValidValue(guards[i].values[j]);
        }
        for (uint256 i = 0; i < params.length; i++) {
            require(params[i].typeKind >= K_NUMBER
                    && params[i].typeKind <= K_RATIONAL,
                    "bad param type kind");
            _requireValidValue(params[i].defaultValue);
            if (params[i].hasDefault) {
                require(!params[i].required,
                        "required param cannot carry a default");
                require(params[i].defaultValue.kind != K_MISSING
                        && (params[i].typeKind == K_ANY
                            || params[i].defaultValue.kind
                               == params[i].typeKind),
                        "default must match declared type");
            } else {
                // Complete defaults: no hidden data in an unused slot.
                require(_isCanonicalMissing(params[i].defaultValue),
                        "no-default param must carry canonical missing");
            }
        }
        Tool storage t = tools[toolId];
        require(!t.exists, "tool exists; register a new id for new policy");
        t.exists = true;
        t.effect = effect;
        t.approvalMode = approvalMode;
        t.maxStateAgeBlocks = maxStateAgeBlocks;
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
            c.den = caps[i].den;
            c.windowSeconds = caps[i].windowSeconds;
            for (uint256 j = 0; j < caps[i].values.length; j++)
                c.values.push(caps[i].values[j]);
        }
        t.hasErrors = hasErrors;
        t.anyError = anyError;
        for (uint256 i = 0; i < errorCodes.length; i++)
            t.errorCodes.push(errorCodes[i]);
        t.onErr = onErr;
        t.translationHash = translationHash;
        for (uint256 i = 0; i < caps.length; i++) t.rate.push();
        emit ToolRegistered(toolId, policyHash);
    }

    /// argsHash is derived, never supplied: binds tool, caller, values.
    function deriveArgsHash(bytes32 toolId, address caller,
        Value[] calldata values) public pure returns (bytes32) {
        return keccak256(abi.encode(toolId, caller, values));
    }

    /// Owner approves one exact call by one exact caller. The policy
    /// approvalMode decides single-use vs reusable; expiry is a
    /// bounded block count (monotonic), never wall time. Owner
    /// obtains argsHash from deriveArgsHash(tool, caller, values).
    function approve(bytes32 toolId, bytes32 argsHash, address caller,
                     uint256 ttlBlocks) external onlyOwner {
        require(tools[toolId].exists, "unknown tool");
        require(tools[toolId].approvalMode != APPROVAL_NONE,
                "tool needs no approval");
        require(argsHash != bytes32(0) && caller != address(0),
                "bad approval target");
        require(ttlBlocks > 0 && ttlBlocks <= MAX_APPROVAL_TTL_BLOCKS,
                "approval ttl bounds");
        approvalExpiryBlock[keccak256(abi.encode(toolId, caller, argsHash))]
            = block.number + ttlBlocks;
        emit Approved(toolId, argsHash);
    }

    function setStateProvider(address provider) external onlyOwner {
        require(provider != address(0), "zero state provider");
        stateProvider = provider;
    }

    /// Trusted-only state: only stateProvider writes; gate() reads
    /// storage. A requesting caller cannot inject stateValues.
    function updateState(Value[] calldata values) external {
        require(msg.sender == stateProvider && stateProvider != address(0),
                "state provider only");
        require(values.length <= MAX_PARAMS, "state length bound");
        delete storedState;
        for (uint256 i = 0; i < values.length; i++) {
            _requireValidValue(values[i]);
            storedState.push(values[i]);
        }
        stateVersion++;
        stateBlock = block.number;
        emit StateUpdated(stateVersion, msg.sender);
    }

    function _isCanonicalMissing(Value calldata v) internal pure
        returns (bool) {
        return v.kind == K_MISSING && v.num == 0 && !v.boolean
            && v.hash == bytes32(0) && v.length == 0 && v.scale == 0
            && v.den == 1;
    }

    /// Complete/canonical Value: unused fields zero, den canonical.
    /// den=0 (rational) and out-of-range scale (decimal) are the
    /// non-finite analogues — refused, never compared.
    function _requireValidValue(Value calldata v) internal pure {
        require(v.kind <= K_RATIONAL, "bad value kind");
        if (v.kind == K_MISSING) {
            require(_isCanonicalMissing(v), "non-canonical missing");
        } else if (v.kind == K_NUMBER) {
            require(!v.boolean && v.hash == bytes32(0) && v.length == 0
                    && v.scale == 0 && v.den == 1, "non-canonical number");
        } else if (v.kind == K_BOOL) {
            require(v.num == 0 && v.hash == bytes32(0) && v.length == 0
                    && v.scale == 0 && v.den == 1, "non-canonical bool");
        } else if (v.kind == K_STRING || v.kind == K_ARRAY) {
            require(v.num == 0 && !v.boolean && v.scale == 0
                    && v.den == 1, "non-canonical string/array");
        } else if (v.kind == K_DECIMAL) {
            require(v.scale >= -30 && v.scale <= 30
                    && !v.boolean && v.hash == bytes32(0)
                    && v.length == 0 && v.den == 1,
                    "decimal scale/canonical");
        } else if (v.kind == K_RATIONAL) {
            require(v.den > 0 && !v.boolean && v.hash == bytes32(0)
                    && v.length == 0 && v.scale == 0,
                    "rational den/canonical");
        }
    }

    function _validValueMemory(Value memory v) internal pure
        returns (bool) {
        if (v.kind > K_RATIONAL) return false;
        if (v.kind == K_DECIMAL && (v.scale < -30 || v.scale > 30))
            return false;
        if (v.kind == K_RATIONAL && v.den <= 0) return false;
        if (v.kind != K_RATIONAL && v.den != 1) return false;
        return true;
    }

    function _hashValue(bytes32 h, Value calldata v)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(h, v.kind, v.num, v.boolean,
                                    v.hash, v.length, v.scale, v.den));
    }

    /// Policy integrity: hash commits to every registered field, so a
    /// supplied policyHash cannot describe different structs than stored.
    function computePolicyHash(bytes32 toolId, uint8 effect,
        uint8 approvalMode, uint256 maxStateAgeBlocks,
        Param[] calldata params, Guard[] calldata guards,
        Cap[] calldata caps, bool hasErrors, bool anyError,
        bytes32[] calldata errorCodes, bytes32 onErr,
        bytes32 translationHash)
        public pure returns (bytes32 h) {
        h = keccak256(abi.encode(toolId, effect, approvalMode,
                                 maxStateAgeBlocks, hasErrors, anyError,
                                 onErr, translationHash));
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
                caps[i].max, caps[i].scale, caps[i].den,
                caps[i].windowSeconds));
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

    function _isNumeric(uint8 kind) internal pure returns (bool) {
        return kind == K_NUMBER || kind == K_DECIMAL
            || kind == K_RATIONAL;
    }

    function _strictEq(Value memory a, Value memory b)
        internal pure returns (bool)
    {
        // Numeric kinds compare exactly across kinds (1 == 1.00 == 1/1);
        // every other cross-kind pair is unequal AND incompatible.
        if (_isNumeric(a.kind) && _isNumeric(b.kind))
            return _numericCmp(a, b) == 0;
        if (a.kind != b.kind) return false;
        if (a.kind == K_BOOL) return a.boolean == b.boolean;
        if (a.kind == K_STRING) return a.hash == b.hash;
        return false;
    }

    /// Exact rational form (num, den>0) of a numeric Value, or
    /// ok=false when scaling would overflow (fail closed).
    function _toRational(Value memory v) internal pure
        returns (bool ok, int256 num, int256 den) {
        if (v.kind == K_NUMBER) return (true, v.num, 1);
        if (v.kind == K_RATIONAL) {
            if (v.den <= 0) return (false, 0, 1);
            return (true, v.num, v.den);
        }
        if (v.kind == K_DECIMAL) {
            if (v.scale < -30 || v.scale > 30) return (false, 0, 1);
            if (v.scale >= 0)
                return (true, v.num, int256(10 ** uint256(int256(v.scale))));
            if (!_scaleUp(v.num, uint256(-int256(v.scale))))
                return (false, 0, 1);
            return (true, v.num * int256(10 ** uint256(-int256(v.scale))), 1);
        }
        return (false, 0, 1);
    }

    /// Exact numeric compare across number/decimal/rational by
    /// cross-multiplication. Returns -1/0/1, or 2 on overflow/invalid
    /// (fail closed — never a wrapped comparison).
    function _numericCmp(Value memory a, Value memory b)
        internal pure returns (int256) {
        (bool okA, int256 an, int256 ad) = _toRational(a);
        (bool okB, int256 bn, int256 bd) = _toRational(b);
        if (!okA || !okB) return 2;
        // Sign shortcut avoids overflow for opposite signs.
        if (an == 0 && bn == 0) return 0;
        if (an >= 0 && bn < 0) return 1;
        if (an < 0 && bn >= 0) return -1;
        if (!_mulFits(an, bd) || !_mulFits(bn, ad)) return 2;
        int256 lhs = an * bd;
        int256 rhs = bn * ad;
        if (lhs < rhs) return -1;
        if (lhs > rhs) return 1;
        return 0;
    }

    function _mulFits(int256 a, int256 b) internal pure returns (bool) {
        if (a == 0 || b == 0) return true;
        if (a == type(int256).min || b == type(int256).min) return false;
        int256 aa = a < 0 ? -a : a;
        int256 bb = b < 0 ? -b : b;
        return aa <= type(int256).max / bb;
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
        // Type compatibility first: != across incompatible kinds is
        // NOT true, it fails closed (a string is not "not equal" to
        // a number here). Numeric kinds are mutually compatible and
        // compare exactly (number/decimal/rational).
        bool numeric = _isNumeric(left.kind) && _isNumeric(right.kind);
        if (!numeric && left.kind != right.kind) return false;
        if (g.op == OP_EQ) return _strictEq(left, right);
        if (g.op == OP_NE) {
            // Overflow-invalid numeric pair satisfies neither == nor !=.
            if (numeric && _numericCmp(left, right) == 2) return false;
            return !_strictEq(left, right);
        }
        // Ordering is numeric only on-chain (string ordering in the
        // Python/Ruby adapters is not reproduced; see README).
        if (!numeric) return false;
        int256 c = _numericCmp(left, right);
        if (c == 2) return false;
        if (g.op == OP_LE) return c <= 0;
        if (g.op == OP_GE) return c >= 0;
        if (g.op == OP_LT) return c < 0;
        if (g.op == OP_GT) return c > 0;
        return false;
    }

    function _refundRate(Tool storage t, uint256[] memory reserved,
                         uint256 reservedCount) internal {
        for (uint256 i = 0; i < reservedCount; i++) {
            uint256[] storage hits = t.rate[reserved[i]].hits;
            if (hits.length > 0) hits.pop();
        }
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
        return _gate(toolId, values, outcomeError, 0, false);
    }

    /// Gate with a prepared state version: if stored state is older
    /// than the version the call was prepared against, the snapshot
    /// is stale and the call refuses stale_snapshot.
    function gateWithStateVersion(
        bytes32 toolId,
        Value[] calldata values,
        bytes32 outcomeError,
        uint256 preparedStateVersion
    ) external returns (bool ok, string memory code) {
        return _gate(toolId, values, outcomeError,
                     preparedStateVersion, true);
    }

    function _gate(
        bytes32 toolId,
        Value[] calldata values,
        bytes32 outcomeError,
        uint256 preparedStateVersion,
        bool checkStateVersion
    ) internal returns (bool ok, string memory code) {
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
        // Stale snapshot: prepared version ahead of stored state, or
        // state older than the policy-declared block bound.
        if (checkStateVersion && stateVersion < preparedStateVersion) {
            _audit(toolId, "stale_snapshot", argsHash);
            return (false, "stale_snapshot");
        }
        if (t.maxStateAgeBlocks > 0 && stateVersion > 0
                && block.number - stateBlock > t.maxStateAgeBlocks) {
            _audit(toolId, "stale_snapshot", argsHash);
            return (false, "stale_snapshot");
        }
        Value[] memory args = new Value[](values.length);
        for (uint256 i = 0; i < values.length; i++) {
            args[i] = values[i];
            Param storage p = t.params[i];
            if (!_validValueMemory(args[i])) {
                _audit(toolId, "bad_args", argsHash);
                return (false, "bad_args");
            }
            if (args[i].kind == K_MISSING) {
                if (p.required) {
                    _audit(toolId, "bad_args", argsHash);
                    return (false, "bad_args");
                }
                if (p.hasDefault) args[i] = p.defaultValue;
            } else if (p.typeKind != K_ANY && args[i].kind != p.typeKind
                       && !(_isNumeric(p.typeKind)
                            && _isNumeric(args[i].kind))) {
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
        // Rate slots reserved at the cap stage, refunded if approval
        // is then refused (the tool never ran). Each rate cap has an
        // independent counter/window.
        uint256[] memory reserved = new uint256[](t.caps.length);
        uint256 reservedCount = 0;
        for (uint256 i = 0; i < t.caps.length; i++) {
            Cap storage c = t.caps[i];
            if (c.kind == 2) { // calls-rate cap, sliding window
                // Same semantics as Python/Ruby: hits with
                // t > now - window count; boundary hit expires.
                RateState storage r = t.rate[i];
                uint256 live = 0;
                for (uint256 j = 0; j < r.hits.length; j++)
                    if (r.hits[j] + c.windowSeconds > block.timestamp)
                        r.hits[live++] = r.hits[j];
                while (r.hits.length > live) r.hits.pop();
                if (live >= uint256(c.max)) {
                    _refundRate(t, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
                r.hits.push(block.timestamp);
                reserved[reservedCount++] = i;
                continue;
            }
            if (c.paramIdx >= args.length) {
                _refundRate(t, reserved, reservedCount);
                _audit(toolId, "cap_exceeded", argsHash);
                return (false, "cap_exceeded");
            }
            Value memory v = args[c.paramIdx];
            if (v.kind == K_MISSING) continue;
            if (c.kind == 0 && _isNumeric(v.kind)) {
                // Exact cap: rational when den != 1 or scale set,
                // else plain number. Overflow refuses, never wraps.
                Value memory capVal = c.den != 1
                    ? Value(K_RATIONAL, c.max, false, bytes32(0), 0, 0,
                            c.den)
                    : Value(K_DECIMAL, c.max, false, bytes32(0), 0,
                            c.scale, 1);
                int256 cmp = _numericCmp(v, capVal);
                if (cmp == 2 || cmp > 0) {
                    _refundRate(t, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            } else if (c.kind == 0) {
                if (v.kind != K_STRING && v.kind != K_ARRAY) {
                    _refundRate(t, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
                if (v.length > uint256(type(int256).max)
                        || int256(v.length) > c.max) {
                    _refundRate(t, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            } else if (c.kind == 1) {
                bool found = false;
                for (uint256 j = 0; j < c.values.length; j++)
                    if (_strictEq(v, c.values[j])) found = true;
                if (!found) {
                    _refundRate(t, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            }
        }
        if (t.effect == EFFECT_WRITE) {
            bytes32 key = keccak256(abi.encode(toolId, msg.sender, argsHash));
            uint256 expiry = approvalExpiryBlock[key];
            if (expiry == 0 || block.number > expiry) {
                _refundRate(t, reserved, reservedCount);
                _audit(toolId, "approval_required", argsHash);
                return (false, "approval_required");
            }
            // Policy mode decides consumption: exact-args reusable
            // until expiry; each-time / exact-args single-use consume.
            if (t.approvalMode != APPROVAL_EXACT_ARGS)
                approvalExpiryBlock[key] = 0;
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
