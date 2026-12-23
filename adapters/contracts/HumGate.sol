// SPDX-License-Identifier: MIT
// .hum runtime gate for Solidity (Sol). Enforces a compiled .hum
// policy registered by the owner, same decision order as the Python
// authoring simulator and the Ruby adapter:
//   unknown_tool -> bad_args -> stale_snapshot -> guard_failed ->
//   cap_exceeded -> approval_required ->
//   err:<code>/undeclared_error -> ok
// (Type/canonical validation is part of bad_args and runs BEFORE the
// stale check, so a wrong-typed call is never a staleness verdict.)
// A guard only narrows; it never replaces owner approval. Approval is
// derived from the registered policy exactly as in Python/Ruby: a
// write-effect tool OR a .san-register tool (any effect — a .san read
// or channel included) MUST register an approvalMode (1 each-time,
// 2 exact-args, 3 exact-args single-use) or registration reverts;
// every other tool must register mode 0. The register is an explicit
// registered field (registerKind), committed into policyHash.
// argsHash is DERIVED on-chain from (toolId, caller, values) — never
// caller-supplied — and approval binds that caller AND the state
// version it was issued for (round 7): approve() binds the current
// stateVersion, approveAtStateVersion() a named one; a state update
// therefore kills approvals issued against the old snapshot, for
// stateless tools too. Expiry is a bounded number of blocks
// (block.number is monotonic; wall time cannot extend it).
// Single-use modes consume the approval.
// stateValues are trusted-only: written by the owner-designated
// stateProvider into storage, never passed by the requesting caller;
// a tool may bound state staleness in blocks (maxStateAgeBlocks —
// if set and state was never written, the call refuses
// stale_snapshot rather than treating "never" as fresh) and
// A state-dependent call — non-read effect, .san register, or an
// approval binding, unless the registered policy declares
// stateless (the compiler's
// [stateless] clause; stateless + state guards/age reverts as a
// contradiction) — may ONLY enter through the versioned entry
// points: plain gate()/gateWithErrorCode() refuse it
// stale_snapshot, so two approved deductions against one balance
// cannot both run unversioned. gateWithStateVersion requires the
// prepared version to be EXACTLY the current stateVersion (older
// and newer both refuse) and consumes that version single-use
// DOMAIN-WIDE (this contract is the domain, mirroring Python
// SnapshotStore store_id / Ruby SnapshotStore: one snapshot spends
// once across every tool, not once per tool) once a
// state-dependent call actually runs (allowed / declared err /
// undeclared_error); refusals before the tool runs (guard/cap/
// approval) do not consume it, so an approval retry against the
// same snapshot still works, and a versioned READ verifies
// exact-current without consuming or being blocked by a spent
// version. After a spend, the stateProvider must updateState
// (even with identical content) to issue the next version. Rate
// (calls) caps are PER-CALLER budgets (round 7): independent O(1)
// ring counters per (tool, cap, msg.sender), so one caller cannot
// exhaust another's budget — a deliberate divergence from the
// global Python/Ruby counters, which have no caller identity;
// per-address is not per-human (Sybil addresses get fresh
// budgets, at their own gas cost). Refunded on approval refusal;
// unknown
// cap kinds revert at registration. Struct defaults are
// complete and canonical: unused Value fields must be zero (den=1),
// a param without a default must carry the canonical missing value,
// required+hasDefault reverts, and every index/length is bounds
// checked at registration. policyHash is computed on-chain from the
// registered structs (including registerKind, approvalMode and
// maxStateAgeBlocks) and must match the supplied hash. Numbers are exact: K_DECIMAL is
// coeff+scale, K_RATIONAL is num/den (Logos invariant, e.g. 1/3);
// there is no float and no NaN on-chain — den=0 / out-of-range scale
// is the non-finite analogue and reverts/refuses. An integer
// (K_NUMBER) param accepts a decimal/rational only when its exact
// value is integral (4/2, 2.0 pass; 3/2, 1.5 are bad_args).
// String/array/object/any values carry identity as (hash, length)
// and compare by both for ==/!=/in/allowlist; ORDERING (<, <=, >,
// >=) is numeric-only on-chain — a string ordering guard fails
// closed (guard_failed) instead of comparing lexicographically as
// Python/Ruby do. That divergence is deliberate and documented:
// hashes do not order. Structured errors: the string entry points
// (gateWithErrorCode / gateWithStateVersionAndErrorCode) return and
// audit "err:<code>"; the legacy hash entry points cannot recover
// the code string from its hash, so they return "err" and carry the
// code hash in the Audit event's errorCodeHash field. Nothing here
// deploys or moves value; gate() only decides, audits, consumes.
// (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE.
pragma solidity ^0.8.26;

contract HumGate {
    // Value kinds / param types
    uint8 internal constant K_MISSING = 0;
    uint8 internal constant K_NUMBER = 1; // int256; scale decimals off-chain
    uint8 internal constant K_BOOL = 2;
    uint8 internal constant K_STRING = 3; // hash + length
    uint8 internal constant K_ARRAY = 4;  // hash + length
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

    // Registers (REGISTERS order in hum.py). .san requires owner
    // approval whatever the effect; the others require it only via
    // a write effect. There is no register-less tool on-chain.
    uint8 internal constant REGISTER_SAN = 0;  // .san
    uint8 internal constant REGISTER_KUN = 1;  // .kun
    uint8 internal constant REGISTER_CHAN = 2; // .chan
    uint8 internal constant REGISTER_HUM = 3;  // .hum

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
        bytes32 hash;   // identity hash for K_STRING/K_ARRAY/
                        // K_OBJECT/K_ANY (keccak256 of the canonical
                        // encoding); must be nonzero for those kinds
        uint256 length; // string/array length for caps; canonical
                        // length/member count for object/any.
                        // (hash, length) together are the identity
                        // compared by ==/!=/in/allowlist.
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

    // Sliding-window rate counter as a fixed ring of capacity
    // cap.max (<= 10000), O(1) work and O(max) storage per call —
    // no scan/prune pass over up to 10000 hits. Exactness: hits are
    // appended in nondecreasing block.timestamp order, so when the
    // ring is full the oldest hit decides: expired => live < max,
    // admit by overwriting it; live => every hit is live, refuse.
    // When count < max, live <= count < max, admit. A refund just
    // drops the newest hit (count--); an overwritten expired hit
    // stays gone, which is correct because it was already expired.
    struct RateState {
        uint256[] hits; // ring slots, length grows to cap.max
        uint256 head;   // index of oldest hit when count > 0
        uint256 count;  // hits stored, <= cap.max
    }

    // Scalar registration header, bundled: the flat parameter list
    // overflowed the compiler stack once registerKind joined it.
    struct ToolHeader {
        bytes32 toolId;
        uint8 effect;
        uint8 registerKind;
        uint8 approvalMode;
        uint256 maxStateAgeBlocks;
        bytes32 policyHash;
        bool hasErrors;
        bool anyError;
        bytes32 onErr;
        bytes32 translationHash;
        bool stateless; // [stateless] clause: no snapshot required;
                        // committed into policyHash. Appended last
                        // so existing header field order is stable.
    }

    struct Tool {
        bool exists;
        uint8 effect;
        uint8 registerKind; // REGISTER_*; .san forces approval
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
        bool stateless;
    }

    address public owner;
    mapping(bytes32 => Tool) internal tools;
    mapping(bytes32 => uint256) public approvalExpiryBlock;
    // keccak(tool,caller,argsHash,stateVersion) -> last block the
    // approval is valid. The version in the key IS the binding: an
    // approval minted at version N is simply not found at N+1.
    address public stateProvider; // trusted-only state writer
    Value[] internal storedState;
    uint256 public stateVersion;
    uint256 public stateBlock; // block.number of last updateState
    // stateVersion -> consumed domain-wide by a state-dependent
    // call that ran against exactly that version. Keyed by the
    // version alone: this contract is one snapshot domain.
    mapping(uint256 => bool) public stateVersionConsumed;
    // keccak(toolId, capIndex, caller) -> that caller's rate ring.
    // Storage grows per distinct caller (bounded ring per budget);
    // the caller pays the gas for their own budget.
    mapping(bytes32 => RateState) internal rateByCaller;
    uint256 public auditSeq;
    bytes32 public auditHead;

    event ToolRegistered(bytes32 indexed tool, bytes32 policyHash);
    event Approved(bytes32 indexed tool, bytes32 argsHash);
    event ApprovedAtStateVersion(bytes32 indexed tool, bytes32 argsHash,
                                 uint256 stateVersion);
    // Audit equivalence: same fields/order as Python/Ruby adapters
    // (seq,event,tool,code,args_sha256,prev); head = sha256 over the
    // canonical packed encoding below. Semantic equivalence is the
    // claim; byte-identical JSON hashing is not (see README).
    // code is "err:<code>" on the string entry points; errorCodeHash
    // carries keccak256(code) for structured errors on every path
    // (the only place the code survives the legacy hash entry
    // points), bytes32(0) otherwise.
    event Audit(uint256 seq, string eventKind, bytes32 indexed tool,
                string code, bytes32 argsHash, bytes32 errorCodeHash,
                bytes32 prev, bytes32 head);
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
        ToolHeader calldata h,
        Param[] calldata params,
        Guard[] calldata guards,
        Cap[] calldata caps,
        bytes32[] calldata errorCodes
    ) external onlyOwner {
        require(h.effect <= EFFECT_CHANNEL, "bad effect");
        require(h.registerKind <= REGISTER_HUM, "bad register");
        // Register declares the effect (.kun read, .chan channel):
        // a mismatch is a downgrade and cannot register. .san is
        // approval-bound whatever its effect; .hum composes.
        if (h.registerKind == REGISTER_KUN)
            require(h.effect == EFFECT_READ,
                    ".kun register means read effect");
        if (h.registerKind == REGISTER_CHAN)
            require(h.effect == EFFECT_CHANNEL,
                    ".chan register means channel effect");
        // Auth from policy, same derivation as Python/Ruby
        // (_approval_required): write effect OR .san register
        // requires an approval mode — a .san read/channel is gated
        // exactly like a write — and no other tool may claim one.
        require(h.approvalMode <= APPROVAL_EXACT_SINGLE, "bad approval mode");
        if (h.effect == EFFECT_WRITE || h.registerKind == REGISTER_SAN)
            require(h.approvalMode != APPROVAL_NONE,
                    "write/.san tool needs approvalMode from policy");
        else
            require(h.approvalMode == APPROVAL_NONE,
                    "approvalMode only on write/.san tools");
        require(params.length <= MAX_PARAMS && guards.length <= MAX_GUARDS
                && caps.length <= MAX_CAPS
                && errorCodes.length <= MAX_ERROR_CODES,
                "struct length bounds");
        require(h.toolId != bytes32(0), "toolId required");
        // Canonical errors header: unused fields must be empty, so
        // the stored structs cannot claim an error path the gate
        // will not honor (or hide one it will).
        if (!h.hasErrors)
            require(!h.anyError && errorCodes.length == 0
                    && h.onErr == bytes32(0),
                    "no-errors tool must carry canonical errors header");
        if (h.anyError)
            require(errorCodes.length == 0,
                    "bare err takes no error codes");
        if (h.hasErrors && !h.anyError)
            require(errorCodes.length > 0,
                    "declared errors need codes or bare err");
        for (uint256 i = 0; i < errorCodes.length; i++)
            require(errorCodes[i] != bytes32(0),
                    "error code hash must be nonzero");
        if (h.stateless) {
            require(h.maxStateAgeBlocks == 0,
                    "stateless tool cannot bound state age");
            for (uint256 i = 0; i < guards.length; i++)
                require(!guards[i].sourceState && guards[i].rhsKind != 1,
                        "stateless tool cannot guard on state");
        }
        require(h.translationHash != bytes32(0),
                "translationHash required: structs must be bound to "
                "the policy translation proof");
        require(h.policyHash == computePolicyHash(h, params, guards,
            caps, errorCodes),
            "policyHash mismatch: hash must commit to registered policy");
        _validateCaps(caps, params);
        _validateGuards(guards, params.length);
        _validateParams(params);
        Tool storage t = tools[h.toolId];
        require(!t.exists, "tool exists; register a new id for new policy");
        t.exists = true;
        t.effect = h.effect;
        t.registerKind = h.registerKind;
        t.approvalMode = h.approvalMode;
        t.maxStateAgeBlocks = h.maxStateAgeBlocks;
        t.policyHash = h.policyHash;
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
        t.hasErrors = h.hasErrors;
        t.anyError = h.anyError;
        for (uint256 i = 0; i < errorCodes.length; i++)
            t.errorCodes.push(errorCodes[i]);
        t.onErr = h.onErr;
        t.translationHash = h.translationHash;
        t.stateless = h.stateless;
        emit ToolRegistered(h.toolId, h.policyHash);
    }

    function _validateCaps(Cap[] calldata caps,
                               Param[] calldata params) internal pure {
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
                if (caps[i].kind == 0) {
                    // A max cap is ONE exact form: plain (scale 0,
                    // den 1), decimal (scale set, den 1), or
                    // rational (scale 0, den > 1). Scale AND den
                    // both set is ambiguous — revert, never guess
                    // which form the translator meant.
                    require(caps[i].scale >= -30 && caps[i].scale <= 30
                            && caps[i].den > 0 && caps[i].values.length == 0
                            && (caps[i].scale == 0 || caps[i].den == 1),
                            "max cap scale/den bounds");
                    // A length cap (string/array param) has no
                    // numeric form: scale/den must be canonical.
                    uint8 pt = params[caps[i].paramIdx].typeKind;
                    if (pt == K_STRING || pt == K_ARRAY)
                        require(caps[i].scale == 0 && caps[i].den == 1,
                                "length cap scale/den must be canonical");
                }
                else
                    require(caps[i].values.length > 0 && caps[i].max == 0
                            && caps[i].scale == 0 && caps[i].den == 1,
                            "allowlist cap must be complete/canonical");
            }
    }
    }

    function _validateGuards(Guard[] calldata guards,
                                 uint256 paramsLength) internal pure {
        for (uint256 i = 0; i < guards.length; i++) {
            require(guards[i].op <= OP_IN && guards[i].rhsKind <= 2,
                    "bad guard");
            require(guards[i].values.length <= MAX_VALUES,
                    "guard values bound");
            if (!guards[i].sourceState)
                require(guards[i].paramIdx < paramsLength,
                        "guard paramIdx out of bounds");
            else
                require(guards[i].paramIdx < MAX_PARAMS,
                        "guard state idx bound");
            if (guards[i].rhsKind == 2)
                require(guards[i].rhsIdx < paramsLength,
                        "guard rhsIdx out of bounds");
            if (guards[i].rhsKind == 1)
                require(guards[i].rhsIdx < MAX_PARAMS,
                        "guard rhs state idx bound");
            if (guards[i].op == OP_IN)
                require(guards[i].values.length > 0,
                        "in guard needs values");
            else
                require(guards[i].values.length == 0,
                        "values only on in guards");
            // Canonical unused fields: truthy/in take no right side,
            // a state/args right side takes no literal, and a
            // literal right side takes no rhsIdx. Committed-but-
            // ignored fields would let the hash describe a guard
            // the gate does not enforce.
            if (guards[i].op == OP_TRUTHY || guards[i].op == OP_IN)
                require(guards[i].rhsKind == 0 && guards[i].rhsIdx == 0
                        && _isCanonicalMissing(guards[i].literal),
                        "truthy/in guard takes no right side");
            else if (guards[i].rhsKind == 0)
                require(guards[i].rhsIdx == 0,
                        "literal guard rhsIdx must be canonical");
            else
                require(_isCanonicalMissing(guards[i].literal),
                        "state/args guard literal must be canonical");
            _requireValidValue(guards[i].literal);
            for (uint256 j = 0; j < guards[i].values.length; j++)
                _requireValidValue(guards[i].values[j]);
    }
    }

    function _validateParams(Param[] calldata params) internal pure {
        for (uint256 i = 0; i < params.length; i++) {
            require(params[i].typeKind >= K_NUMBER
                    && params[i].typeKind <= K_RATIONAL,
                    "bad param type kind");
            require(params[i].nameHash != bytes32(0),
                    "param nameHash required");
            for (uint256 j = 0; j < i; j++)
                require(params[j].nameHash != params[i].nameHash,
                        "duplicate param name");
            _requireValidValue(params[i].defaultValue);
            if (params[i].hasDefault) {
                require(!params[i].required,
                        "required param cannot carry a default");
                // Defaults validate exactly like supplied args:
                // numeric kinds cross (an integer default for a
                // decimal param, an integral decimal/rational for
                // an integer param), everything else must match.
                Value memory dv = params[i].defaultValue;
                bool typeOk = params[i].typeKind == K_ANY
                    || dv.kind == params[i].typeKind
                    || (_isNumeric(params[i].typeKind)
                        && _isNumeric(dv.kind));
                require(dv.kind != K_MISSING && typeOk
                        && (params[i].typeKind != K_NUMBER
                            || _isIntegral(dv)),
                        "default must match declared type");
            } else {
                // Complete defaults: no hidden data in an unused slot.
                require(_isCanonicalMissing(params[i].defaultValue),
                        "no-default param must carry canonical missing");
            }
    }
    }

    /// argsHash is derived, never supplied: binds tool, caller, values.
    function deriveArgsHash(bytes32 toolId, address caller,
        Value[] calldata values) public pure returns (bytes32) {
        return keccak256(abi.encode(toolId, caller, values));
    }

    /// Owner approves one exact call by one exact caller, bound to
    /// the CURRENT stateVersion. The policy approvalMode decides
    /// single-use vs reusable; expiry is a bounded block count
    /// (monotonic), never wall time. Owner obtains argsHash from
    /// deriveArgsHash(tool, caller, values).
    function approve(bytes32 toolId, bytes32 argsHash, address caller,
                     uint256 ttlBlocks) external onlyOwner {
        _approve(toolId, argsHash, caller, ttlBlocks, stateVersion);
        emit Approved(toolId, argsHash);
    }

    /// Approve bound to a NAMED state version (e.g. pre-approving
    /// the next snapshot the provider is about to issue). The
    /// approval is usable only while stateVersion equals it.
    function approveAtStateVersion(bytes32 toolId, bytes32 argsHash,
                     address caller, uint256 ttlBlocks,
                     uint256 boundStateVersion) external onlyOwner {
        _approve(toolId, argsHash, caller, ttlBlocks, boundStateVersion);
        emit ApprovedAtStateVersion(toolId, argsHash, boundStateVersion);
    }

    function _approve(bytes32 toolId, bytes32 argsHash, address caller,
                      uint256 ttlBlocks, uint256 boundStateVersion)
        internal
    {
        require(tools[toolId].exists, "unknown tool");
        require(tools[toolId].approvalMode != APPROVAL_NONE,
                "tool needs no approval");
        require(argsHash != bytes32(0) && caller != address(0),
                "bad approval target");
        require(ttlBlocks > 0 && ttlBlocks <= MAX_APPROVAL_TTL_BLOCKS,
                "approval ttl bounds");
        approvalExpiryBlock[keccak256(abi.encode(
            toolId, caller, argsHash, boundStateVersion))]
            = block.number + ttlBlocks;
    }

    /// Approval key for a call executing at the current version.
    function approvalKey(bytes32 toolId, address caller,
                         bytes32 argsHash) public view returns (bytes32) {
        return keccak256(abi.encode(toolId, caller, argsHash, stateVersion));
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
        } else if (v.kind == K_STRING || v.kind == K_ARRAY
                   || v.kind == K_OBJECT || v.kind == K_ANY) {
            // Identity kinds: (hash, length) is the value, every
            // other field canonical-zero, and the hash must be
            // present — a zero hash would make distinct values
            // compare equal by length alone.
            require(v.num == 0 && !v.boolean && v.scale == 0
                    && v.den == 1 && v.hash != bytes32(0),
                    "non-canonical string/array/object/any");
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

    /// Memory twin of _requireValidValue: gate() args get the SAME
    /// complete/canonical check as registered structs — every kind,
    /// unused fields zero, identity hash present. A non-canonical
    /// arg is bad_args, never a value a guard/cap compares.
    function _validValueMemory(Value memory v) internal pure
        returns (bool) {
        if (v.kind > K_RATIONAL) return false;
        if (v.kind == K_MISSING)
            return v.num == 0 && !v.boolean && v.hash == bytes32(0)
                && v.length == 0 && v.scale == 0 && v.den == 1;
        if (v.kind == K_NUMBER)
            return !v.boolean && v.hash == bytes32(0) && v.length == 0
                && v.scale == 0 && v.den == 1;
        if (v.kind == K_BOOL)
            return v.num == 0 && v.hash == bytes32(0) && v.length == 0
                && v.scale == 0 && v.den == 1;
        if (v.kind == K_STRING || v.kind == K_ARRAY
                || v.kind == K_OBJECT || v.kind == K_ANY)
            return v.num == 0 && !v.boolean && v.scale == 0
                && v.den == 1 && v.hash != bytes32(0);
        if (v.kind == K_DECIMAL)
            return v.scale >= -30 && v.scale <= 30 && !v.boolean
                && v.hash == bytes32(0) && v.length == 0 && v.den == 1;
        // K_RATIONAL
        return v.den > 0 && !v.boolean && v.hash == bytes32(0)
            && v.length == 0 && v.scale == 0;
    }

    function _hashValue(bytes32 h, Value calldata v)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(h, v.kind, v.num, v.boolean,
                                    v.hash, v.length, v.scale, v.den));
    }

    /// Policy integrity: hash commits to every registered field, so a
    /// supplied policyHash cannot describe different structs than stored.
    function computePolicyHash(ToolHeader calldata hdr,
        Param[] calldata params, Guard[] calldata guards,
        Cap[] calldata caps, bytes32[] calldata errorCodes)
        public pure returns (bytes32 h) {
        // policyHash itself is excluded (it is the output); every
        // other header field, registerKind included, is committed.
        h = keccak256(abi.encode(hdr.toolId, hdr.effect,
                                 hdr.registerKind, hdr.approvalMode,
                                 hdr.maxStateAgeBlocks, hdr.hasErrors,
                                 hdr.anyError, hdr.onErr,
                                 hdr.translationHash, hdr.stateless));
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
        _auditErr(toolId, code, argsHash, bytes32(0));
    }

    function _auditErr(bytes32 toolId, string memory code,
                       bytes32 argsHash, bytes32 errorCodeHash) internal {
        bytes memory c = bytes(code);
        // Declared structured error only: "err" / "err:<code>".
        // undeclared_error also records errorCodeHash but stays a
        // refusal, matching Python/Ruby audit event kinds.
        bool isErr = keccak256(c) == keccak256(bytes("err"))
            || (c.length >= 4 && c[0] == "e" && c[1] == "r"
                && c[2] == "r" && c[3] == ":");
        string memory eventKind = keccak256(c) ==
            keccak256(bytes("allowed")) ? "allowed" :
            isErr ? "error" : "refused";
        bytes32 prev = auditHead;
        auditHead = sha256(abi.encodePacked(prev, auditSeq, eventKind,
                                           toolId, code, argsHash,
                                           errorCodeHash));
        emit Audit(auditSeq, eventKind, toolId, code, argsHash,
                   errorCodeHash, prev, auditHead);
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
        // Identity kinds (string/array/object/any): identical
        // (hash, length) IS equal — == passes, != fails, in and
        // allowlist match. Both fields must agree: same hash with
        // a different length is a different (or forged) value.
        if (a.kind == K_STRING || a.kind == K_ARRAY
                || a.kind == K_OBJECT || a.kind == K_ANY)
            return a.hash == b.hash && a.length == b.length;
        return false; // K_MISSING never equals anything
    }

    /// Exact integrality of a numeric Value: number always; decimal
    /// iff scale <= 0 or coeff is a multiple of 10^scale; rational
    /// iff den divides num. Non-numeric / invalid is not integral.
    function _isIntegral(Value memory v) internal pure returns (bool) {
        if (v.kind == K_NUMBER) return true;
        if (v.kind == K_RATIONAL)
            return v.den > 0 && v.num % v.den == 0;
        if (v.kind == K_DECIMAL) {
            if (v.scale < -30 || v.scale > 30) return false;
            if (v.scale <= 0) return true;
            return v.num % int256(10 ** uint256(int256(v.scale))) == 0;
        }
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
        // Ordering is numeric only on-chain. Python/Ruby compare
        // strings lexicographically; a hash+length identity cannot
        // order, so string/array/object/any/bool ordering guards
        // fail closed here (guard_failed) rather than guessing.
        // Equality/inequality/in on those kinds DO work (_strictEq).
        if (!numeric) return false;
        int256 c = _numericCmp(left, right);
        if (c == 2) return false;
        if (g.op == OP_LE) return c <= 0;
        if (g.op == OP_GE) return c >= 0;
        if (g.op == OP_LT) return c < 0;
        if (g.op == OP_GT) return c > 0;
        return false;
    }

    function _rateKey(bytes32 toolId, uint256 capIndex, address caller)
        internal pure returns (bytes32)
    {
        return keccak256(abi.encode(toolId, capIndex, caller));
    }

    function _refundRate(bytes32 toolId, uint256[] memory reserved,
                         uint256 reservedCount) internal {
        for (uint256 i = 0; i < reservedCount; i++) {
            RateState storage r =
                rateByCaller[_rateKey(toolId, reserved[i], msg.sender)];
            if (r.count > 0) r.count--; // drop the newest hit
        }
    }

    /// Reserve one rate slot in O(1) (ring; see RateState). Same
    /// window semantics as Python/Ruby: a hit counts while
    /// hit + window > now; the boundary hit expires.
    function _reserveRate(RateState storage r, Cap storage c)
        internal returns (bool) {
        uint256 capacity = uint256(c.max); // 1..10000 at registration
        if (r.count < capacity) {
            uint256 idx = (r.head + r.count) % capacity;
            if (idx == r.hits.length) r.hits.push(block.timestamp);
            else r.hits[idx] = block.timestamp;
            r.count++;
            return true;
        }
        // Full ring: oldest decides (timestamps nondecreasing).
        if (r.hits[r.head] + c.windowSeconds <= block.timestamp) {
            r.hits[r.head] = block.timestamp;
            r.head = (r.head + 1) % capacity;
            return true;
        }
        return false;
    }

    /// Decide one call. `values` aligns with registered params
    /// (K_MISSING for absent); authoritative state comes only from
    /// storedState (trusted stateProvider). argsHash is derived from
    /// (toolId, msg.sender, values). `outcomeError` is
    /// keccak256(error code) or 0 for success.
    /// Returns (ok, code) with code matching the other adapters,
    /// except a declared structured error returns "err" here (the
    /// code string cannot be recovered from its hash; it is in the
    /// Audit event's errorCodeHash). Prefer gateWithErrorCode,
    /// which returns and audits "err:<code>" like Python/Ruby.
    function gate(
        bytes32 toolId,
        Value[] calldata values,
        bytes32 outcomeError
    ) external returns (bool ok, string memory code) {
        return _gate(toolId, values, outcomeError, "", 0, false);
    }

    /// Gate with a prepared state version: the prepared version must
    /// be EXACTLY the current stateVersion and (for state-dependent
    /// tools) unconsumed domain-wide, or the call refuses
    /// stale_snapshot (see header).
    function gateWithStateVersion(
        bytes32 toolId,
        Value[] calldata values,
        bytes32 outcomeError,
        uint256 preparedStateVersion
    ) external returns (bool ok, string memory code) {
        return _gate(toolId, values, outcomeError, "",
                     preparedStateVersion, true);
    }

    /// String-outcome gate: `outcomeErrorCode` is "" for success or
    /// the structured error code; a declared error returns and
    /// audits "err:<code>".
    function gateWithErrorCode(
        bytes32 toolId,
        Value[] calldata values,
        string calldata outcomeErrorCode
    ) external returns (bool ok, string memory code) {
        bytes32 h = bytes(outcomeErrorCode).length == 0
            ? bytes32(0) : keccak256(bytes(outcomeErrorCode));
        return _gate(toolId, values, h, outcomeErrorCode, 0, false);
    }

    function gateWithStateVersionAndErrorCode(
        bytes32 toolId,
        Value[] calldata values,
        string calldata outcomeErrorCode,
        uint256 preparedStateVersion
    ) external returns (bool ok, string memory code) {
        bytes32 h = bytes(outcomeErrorCode).length == 0
            ? bytes32(0) : keccak256(bytes(outcomeErrorCode));
        return _gate(toolId, values, h, outcomeErrorCode,
                     preparedStateVersion, true);
    }

    /// Python round-7 definition exactly: non-read effect, .san
    /// register, or an approval binding, unless stateless. A read
    /// with state guards / an age bound is NOT state-dependent:
    /// it reads current storage, spends nothing, and the age
    /// bound refuses stale state on every entry point.
    function _stateDependent(Tool storage t) internal view returns (bool) {
        if (t.stateless) return false;
        return t.effect != EFFECT_READ || t.registerKind == REGISTER_SAN
            || t.approvalMode != APPROVAL_NONE;
    }

    function _gate(
        bytes32 toolId,
        Value[] calldata values,
        bytes32 outcomeError,
        string memory outcomeErrorCode,
        uint256 preparedStateVersion,
        bool checkStateVersion
    ) internal returns (bool ok, string memory code) {
        bytes32 argsHash = deriveArgsHash(toolId, msg.sender, values);
        Tool storage t = tools[toolId];
        if (!t.exists) {
            _audit(toolId, "unknown_tool", argsHash);
            return (false, "unknown_tool");
        }
        // bad_args FIRST: arity, canonical form, missing required,
        // type mismatch — before stale/guards/caps/approval, so a
        // wrong-typed call is never a staleness/guard verdict the
        // caller can probe. An over-long outcome error code is
        // malformed input, also bad_args (audit-bloat bound).
        if (values.length != t.params.length
                || bytes(outcomeErrorCode).length > 64) {
            _audit(toolId, "bad_args", argsHash);
            return (false, "bad_args");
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
            } else if (p.typeKind == K_NUMBER
                       && !_isIntegral(args[i])) {
                // Integer param: a non-integral decimal/rational
                // (1.5, 3/2) is bad_args, never truncated/rounded.
                _audit(toolId, "bad_args", argsHash);
                return (false, "bad_args");
            }
        }
        // Stale snapshot, after type validation: prepared version
        // must be EXACTLY current (older = superseded, newer =
        // never existed) and unconsumed domain-wide; a declared
        // maxStateAgeBlocks refuses never-written state outright.
        bool stateDependent = _stateDependent(t);
        if (!checkStateVersion && stateDependent) {
            _audit(toolId, "stale_snapshot", argsHash);
            return (false, "stale_snapshot");
        }
        // Exact-current for every versioned call; domain consumption
        // blocks only state-dependent calls (a read spends nothing).
        if (checkStateVersion
                && (preparedStateVersion != stateVersion
                    || (stateDependent
                        && stateVersionConsumed[stateVersion]))) {
            _audit(toolId, "stale_snapshot", argsHash);
            return (false, "stale_snapshot");
        }
        if (t.maxStateAgeBlocks > 0
                && (stateVersion == 0 || block.number < stateBlock
                    || block.number - stateBlock > t.maxStateAgeBlocks)) {
            _audit(toolId, "stale_snapshot", argsHash);
            return (false, "stale_snapshot");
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
            if (c.kind == 2) { // calls-rate cap, sliding window ring
                if (!_reserveRate(rateByCaller[_rateKey(toolId, i, msg.sender)], c)) {
                    _refundRate(toolId, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
                reserved[reservedCount++] = i;
                continue;
            }
            if (c.paramIdx >= args.length) {
                _refundRate(toolId, reserved, reservedCount);
                _audit(toolId, "cap_exceeded", argsHash);
                return (false, "cap_exceeded");
            }
            Value memory v = args[c.paramIdx];
            if (v.kind == K_MISSING) {
                // Absence does not satisfy a cap: omitting an
                // optional capped param (no default) is not a way
                // around the bound. Refund any rate slot reserved
                // earlier in this loop.
                _refundRate(toolId, reserved, reservedCount);
                _audit(toolId, "cap_exceeded", argsHash);
                return (false, "cap_exceeded");
            }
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
                    _refundRate(toolId, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            } else if (c.kind == 0) {
                // Length form only: a scaled/rational cap against a
                // non-numeric value (possible via an any param) has
                // no meaning — refuse, never compare raw max.
                if ((v.kind != K_STRING && v.kind != K_ARRAY)
                        || c.scale != 0 || c.den != 1) {
                    _refundRate(toolId, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
                if (v.length > uint256(type(int256).max)
                        || int256(v.length) > c.max) {
                    _refundRate(toolId, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            } else if (c.kind == 1) {
                bool found = false;
                for (uint256 j = 0; j < c.values.length; j++)
                    if (_strictEq(v, c.values[j])) found = true;
                if (!found) {
                    _refundRate(toolId, reserved, reservedCount);
                    _audit(toolId, "cap_exceeded", argsHash);
                    return (false, "cap_exceeded");
                }
            }
        }
        // Approval iff the policy bound a mode (write or .san, any
        // effect — registration enforces the equivalence).
        if (t.approvalMode != APPROVAL_NONE) {
            bytes32 key = approvalKey(toolId, msg.sender, argsHash);
            uint256 expiry = approvalExpiryBlock[key];
            if (expiry == 0 || block.number > expiry) {
                _refundRate(toolId, reserved, reservedCount);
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
            // The tool ran: consume the prepared state version
            // single-use domain-wide (declared or not).
            if (checkStateVersion && stateDependent)
                stateVersionConsumed[stateVersion] = true;
            if (!declared) {
                _auditErr(toolId, "undeclared_error", argsHash,
                          outcomeError);
                return (false, "undeclared_error");
            }
            string memory errCode = bytes(outcomeErrorCode).length > 0
                ? string.concat("err:", outcomeErrorCode) : "err";
            _auditErr(toolId, errCode, argsHash, outcomeError);
            if (t.onErr != bytes32(0))
                emit ErrorRouted(toolId, t.onErr, outcomeError);
            return (false, errCode);
        }
        if (checkStateVersion && stateDependent)
            stateVersionConsumed[stateVersion] = true;
        _audit(toolId, "allowed", argsHash);
        return (true, "ok");
    }
}
