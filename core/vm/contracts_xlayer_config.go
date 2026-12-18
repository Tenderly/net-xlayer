package vm

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"

	"github.com/holiman/uint256"
	"github.com/tenderly/net-xlayer/common"
	"github.com/tenderly/net-xlayer/core/tracing"
	"github.com/tenderly/net-xlayer/crypto"
	"github.com/tenderly/net-xlayer/params"
)

// XLayerConfig v2, active from ChainConfig.XLayerConfigV2Time. It matches the
// XLayerConfig of okx/optimism (rust/op-revm/src/xlayer_config.rs and
// rust/alloy-op-evm/src/xlayer_config_precompile.rs).
//
// The precompile stores at most two config records: oldConfig, the record that
// was effective before the latest update (or the chain baseline written by the
// first update), and newConfig, the latest submitted record. For block B the
// effective record is the one with the largest effectiveBlock <= B. When no
// record is effective, or the effective record has bit 0 clear, the chain's
// legacy feature flags apply.

var (
	// ErrXLayerConfigUnreadable is returned for every message of a block whose
	// stored XLayerConfig records cannot be decoded.
	ErrXLayerConfigUnreadable = errors.New("xlayer config state read failed")
)

// X Layer chain IDs.
const (
	xlayerDevnetChainID  = 195
	xlayerTestnetChainID = 1952
	xlayerMainnetChainID = 196
)

// Feature bits of a config record.
const (
	xlayerFeatureConfigEnabled         = 0 // explicit config; when clear, legacy flags apply
	xlayerFeatureGasless               = 1
	xlayerFeatureForceTxBlacklist      = 2
	xlayerFeatureMLDSA                 = 3
	xlayerFeatureSLHDSA                = 4
	xlayerFeatureEOASignPolicy         = 5
	xlayerFeatureEIP7702AuthorityGuard = 6
	xlayerFeatureEcrecoverPolicy       = 7

	// xlayerMaxFeatureID is the highest feature ID a record may carry. A record may set
	// features that have no effect here, so that they can be configured before nodes
	// implement them.
	xlayerMaxFeatureID = 254
	// xlayerMaxFeatureValues is the most bytes32 values one feature may carry.
	xlayerMaxFeatureValues = 32
	// xlayerMaxConfigWords is the most ABI words one encoded FeatureConfig[] may take.
	xlayerMaxConfigWords = 2048
)

// Gas charged per method. A call pays the method's amount, or the base amount
// when it is delegated or its selector is unknown.
const (
	xlayerConfigBaseGas             = 100
	xlayerConfigAuthorizedCallerGas = xlayerConfigBaseGas
	xlayerConfigFeatureEnabledGas   = 1_000
	xlayerConfigGetConfigGas        = 10_000
	xlayerConfigPendingConfigGas    = 50_000
	xlayerConfigSetConfigGas        = 500_000
)

var (
	xlayerSetConfigSelector         = [4]byte(crypto.Keccak256([]byte("setConfig(uint256,(uint256,bytes32[])[],uint256)"))[:4])
	xlayerGetConfigSelector         = [4]byte(crypto.Keccak256([]byte("getConfig()"))[:4])
	xlayerGetPendingConfigSelector  = [4]byte(crypto.Keccak256([]byte("getPendingConfig()"))[:4])
	xlayerGetFeatureEnabledSelector = [4]byte(crypto.Keccak256([]byte("getFeatureEnabled(uint256)"))[:4])
	xlayerAuthorizedCallerSelector  = [4]byte(crypto.Keccak256([]byte("authorizedCaller()"))[:4])
)

// L1 XLayerSystemConfig proxies. Only the L1-to-L2 alias of the chain's proxy
// may call setConfig, that is, only a deposit sent by that contract.
var (
	xlayerDevnetSystemConfig  = common.HexToAddress("0x093F5bdD0EaCd298a6775a85896928a07D6b2152")
	xlayerTestnetSystemConfig = common.HexToAddress("0x3B84de1AA65538B797008B661e2bA7Fe5329B196")
	xlayerMainnetSystemConfig = common.HexToAddress("0x3B84de1AA65538B797008B661e2bA7Fe5329B196")
)

// Revert reasons of the config precompile. The revert data is the plain
// UTF-8 reason, not an ABI-encoded Error(string).
var (
	errXLayerConfigZeroEffectiveBlock   = errors.New("effective block is zero")
	errXLayerConfigEffectiveBlockPast   = errors.New("effective block must be after current block")
	errXLayerConfigFeatureIDOutOfRange  = errors.New("feature id is out of range")
	errXLayerConfigDuplicateFeatureID   = errors.New("duplicate feature id")
	errXLayerConfigTooManyConfigWords   = errors.New("too many total config words")
	errXLayerConfigTooManyFeatureValues = errors.New("too many feature values")
	errXLayerConfigInvalidStored        = errors.New("invalid stored config")
)

// xlayerChainID returns the chain ID, or 0 when it does not fit in 64 bits.
func xlayerChainID(config *params.ChainConfig) uint64 {
	if config == nil || config.ChainID == nil || !config.ChainID.IsUint64() {
		return 0
	}
	return config.ChainID.Uint64()
}

func isXLayerChain(chainID uint64) bool {
	switch chainID {
	case xlayerDevnetChainID, xlayerTestnetChainID, xlayerMainnetChainID:
		return true
	}
	return false
}

// xlayerBaselineFlags returns the flags that the first update writes as
// oldConfig. Devnet follows testnet.
func xlayerBaselineFlags(chainID uint64) uint64 {
	switch chainID {
	case xlayerTestnetChainID, xlayerDevnetChainID:
		return 0x1f // config enabled, gasless, force tx blacklist, ML-DSA, SLH-DSA
	case xlayerMainnetChainID:
		return 0x07 // config enabled, gasless, force tx blacklist
	}
	return 0
}

// xlayerLegacyFlags returns the flags used while no explicit config applies.
func xlayerLegacyFlags(chainID uint64) uint64 {
	switch chainID {
	case xlayerTestnetChainID, xlayerDevnetChainID:
		return 0x1e // gasless, force tx blacklist, ML-DSA, SLH-DSA
	case xlayerMainnetChainID:
		return 0x06 // gasless, force tx blacklist
	}
	return 0
}

func xlayerSystemConfig(chainID uint64) common.Address {
	switch chainID {
	case xlayerDevnetChainID:
		return xlayerDevnetSystemConfig
	case xlayerTestnetChainID:
		return xlayerTestnetSystemConfig
	case xlayerMainnetChainID:
		return xlayerMainnetSystemConfig
	}
	return common.Address{}
}

// xlayerL1ToL2Alias applies the offset that OptimismPortal adds to a deposit
// sent by an L1 contract (AddressAliasHelper.applyL1ToL2Alias), modulo 2^160.
func xlayerL1ToL2Alias(l1 common.Address) common.Address {
	offset := new(big.Int).SetBytes(common.FromHex("0x1111000000000000000000000000000000001111"))
	sum := new(big.Int).Add(new(big.Int).SetBytes(l1.Bytes()), offset)
	return common.BigToAddress(sum)
}

// xlayerAuthorizedConfigCaller returns the only caller allowed to call
// setConfig on chainID, or the zero address when none is configured.
func xlayerAuthorizedConfigCaller(chainID uint64) common.Address {
	systemConfig := xlayerSystemConfig(chainID)
	if systemConfig == (common.Address{}) {
		return common.Address{}
	}
	return xlayerL1ToL2Alias(systemConfig)
}

// xlayerFeatureConfig holds the opaque bytes32 values of one feature.
type xlayerFeatureConfig struct {
	id     uint64
	values []common.Hash
}

// xlayerConfigRecord is one stored config. An effectiveBlock of zero marks an
// empty record.
type xlayerConfigRecord struct {
	flags          uint256.Int
	configs        []xlayerFeatureConfig
	effectiveBlock uint256.Int
}

func (r *xlayerConfigRecord) isEmpty() bool {
	return r.effectiveBlock.IsZero()
}

func (r *xlayerConfigRecord) isEffectiveAt(block *uint256.Int) bool {
	return !r.isEmpty() && !block.Lt(&r.effectiveBlock)
}

// xlayerBit reports whether bit is set in flags.
func xlayerBit(flags *uint256.Int, bit uint64) bool {
	return new(uint256.Int).Rsh(flags, uint(bit)).Uint64()&1 == 1
}

// featureEnabled reports whether bit is set and returns the values of its
// first FeatureConfig. Bits above xlayerMaxFeatureID are never enabled.
func (r *xlayerConfigRecord) featureEnabled(bit uint64) (bool, []common.Hash) {
	if bit > xlayerMaxFeatureID || !xlayerBit(&r.flags, bit) {
		return false, nil
	}
	for _, config := range r.configs {
		if config.id == bit {
			return true, config.values
		}
	}
	return true, nil
}

// policyAddress returns the policy contract configured for a policy feature:
// the low 20 bytes of its first value, or the zero address when the feature
// is off or carries no value.
func (r *xlayerConfigRecord) policyAddress(bit uint64) common.Address {
	enabled, values := r.featureEnabled(bit)
	if !enabled || len(values) == 0 {
		return common.Address{}
	}
	return common.BytesToAddress(values[0][12:])
}

func (r *xlayerConfigRecord) equal(other *xlayerConfigRecord) bool {
	if !r.flags.Eq(&other.flags) || !r.effectiveBlock.Eq(&other.effectiveBlock) || len(r.configs) != len(other.configs) {
		return false
	}
	for i := range r.configs {
		a, b := r.configs[i], other.configs[i]
		if a.id != b.id || len(a.values) != len(b.values) {
			return false
		}
		for j := range a.values {
			if a.values[j] != b.values[j] {
				return false
			}
		}
	}
	return true
}

// xlayerConfigState is the pair of stored records.
type xlayerConfigState struct {
	old, new xlayerConfigRecord
}

// effectiveRecord returns the record effective at block, or nil.
func (s *xlayerConfigState) effectiveRecord(block *uint256.Int) *xlayerConfigRecord {
	switch {
	case s.new.isEffectiveAt(block):
		return &s.new
	case s.old.isEffectiveAt(block):
		return &s.old
	}
	return nil
}

// pendingRecord returns newConfig while it waits for its effective block, or nil.
func (s *xlayerConfigState) pendingRecord(block *uint256.Int) *xlayerConfigRecord {
	if !s.new.isEmpty() && block.Lt(&s.new.effectiveBlock) {
		return &s.new
	}
	return nil
}

// snapshotAt returns the record effective at block, or an empty record.
func (s *xlayerConfigState) snapshotAt(block *uint256.Int) xlayerConfigRecord {
	if record := s.effectiveRecord(block); record != nil {
		return *record
	}
	return xlayerConfigRecord{}
}

// applyUpdate returns the state after an update submitted in block. All checks
// run before anything is written.
//
// The first update on an empty state writes the chain baseline as oldConfig,
// effective from block+1, so the block that carries the update keeps the
// legacy flags.
func (s *xlayerConfigState) applyUpdate(chainID uint64, block *uint256.Int, incoming xlayerConfigRecord) (xlayerConfigState, error) {
	if incoming.effectiveBlock.IsZero() {
		return xlayerConfigState{}, errXLayerConfigZeroEffectiveBlock
	}
	if !block.Lt(&incoming.effectiveBlock) {
		return xlayerConfigState{}, errXLayerConfigEffectiveBlockPast
	}
	if err := validateXLayerFeatureFlags(&incoming.flags); err != nil {
		return xlayerConfigState{}, err
	}
	if err := validateXLayerFeatureConfigs(incoming.configs); err != nil {
		return xlayerConfigState{}, err
	}
	var old xlayerConfigRecord
	switch {
	case s.old.isEmpty() && s.new.isEmpty():
		old.flags.SetUint64(xlayerBaselineFlags(chainID))
		if _, overflow := old.effectiveBlock.AddOverflow(block, uint256.NewInt(1)); overflow {
			old.effectiveBlock.SetAllOne()
		}
	case s.new.isEffectiveAt(block):
		old = s.new
	default:
		old = s.old
	}
	return xlayerConfigState{old: old, new: incoming}, nil
}

// validateXLayerFeatureFlags rejects flags above xlayerMaxFeatureID.
func validateXLayerFeatureFlags(flags *uint256.Int) error {
	if !new(uint256.Int).Rsh(flags, xlayerMaxFeatureID+1).IsZero() {
		return errXLayerConfigFeatureIDOutOfRange
	}
	return nil
}

// validateXLayerFeatureConfigs checks feature IDs and value counts.
func validateXLayerFeatureConfigs(configs []xlayerFeatureConfig) error {
	var seen [xlayerMaxFeatureID + 1]bool
	words := 0
	if len(configs) > 0 {
		words = 2
	}
	for _, config := range configs {
		if config.id > xlayerMaxFeatureID {
			return errXLayerConfigFeatureIDOutOfRange
		}
		if seen[config.id] {
			return errXLayerConfigDuplicateFeatureID
		}
		if len(config.values) > xlayerMaxFeatureValues {
			return errXLayerConfigTooManyFeatureValues
		}
		words += 4 + len(config.values)
		seen[config.id] = true
	}
	if words > xlayerMaxConfigWords {
		return errXLayerConfigTooManyConfigWords
	}
	return nil
}

// xlayerRecordSlots are the storage slots of one record in the config
// precompile account. The record header sits at keccak256(label) and the
// following two slots; the ABI words of its FeatureConfig[] start at
// keccak256(dataLabel).
type xlayerRecordSlots struct {
	flags, effectiveBlock, wordCount, data uint256.Int
}

func newXLayerRecordSlots(label, dataLabel string) xlayerRecordSlots {
	var slots xlayerRecordSlots
	slots.flags.SetBytes(crypto.Keccak256([]byte(label)))
	slots.effectiveBlock.Add(&slots.flags, uint256.NewInt(1))
	slots.wordCount.Add(&slots.flags, uint256.NewInt(2))
	slots.data.SetBytes(crypto.Keccak256([]byte(dataLabel)))
	return slots
}

var (
	xlayerOldConfigSlots = newXLayerRecordSlots("xlayer.config.v2.old", "xlayer.config.v2.old.configs")
	xlayerNewConfigSlots = newXLayerRecordSlots("xlayer.config.v2.new", "xlayer.config.v2.new.configs")
)

func (s *xlayerRecordSlots) dataSlot(index uint64) common.Hash {
	return new(uint256.Int).Add(&s.data, uint256.NewInt(index)).Bytes32()
}

// readXLayerConfigState reads oldConfig and newConfig from the config
// precompile account. A nil statedb reads as empty storage.
func readXLayerConfigState(statedb StateDB) (xlayerConfigState, error) {
	read := func(slot *uint256.Int) uint256.Int {
		var value uint256.Int
		if statedb != nil {
			value.SetBytes32(statedb.GetState(XLayerConfigAddress, slot.Bytes32()).Bytes())
		}
		return value
	}
	readRecord := func(slots *xlayerRecordSlots) (xlayerConfigRecord, error) {
		var record xlayerConfigRecord
		record.flags = read(&slots.flags)
		if err := validateXLayerFeatureFlags(&record.flags); err != nil {
			return record, errXLayerConfigInvalidStored
		}
		record.effectiveBlock = read(&slots.effectiveBlock)
		count := read(&slots.wordCount)
		if !count.IsUint64() || count.Uint64() > xlayerMaxConfigWords {
			return record, errXLayerConfigInvalidStored
		}
		words := make([]byte, 0, 32*count.Uint64())
		for i := uint64(0); i < count.Uint64(); i++ {
			slot := slots.dataSlot(i)
			if statedb != nil {
				word := statedb.GetState(XLayerConfigAddress, slot)
				words = append(words, word[:]...)
			} else {
				words = append(words, make([]byte, 32)...)
			}
		}
		configs, err := decodeXLayerStoredFeatureConfigs(words)
		if err != nil {
			return record, err
		}
		record.configs = configs
		return record, nil
	}
	var (
		state xlayerConfigState
		err   error
	)
	if state.old, err = readRecord(&xlayerOldConfigSlots); err != nil {
		return xlayerConfigState{}, err
	}
	if state.new, err = readRecord(&xlayerNewConfigSlots); err != nil {
		return xlayerConfigState{}, err
	}
	return state, nil
}

// decodeXLayerStoredFeatureConfigs decodes and validates the stored ABI words
// of a FeatureConfig[].
func decodeXLayerStoredFeatureConfigs(words []byte) ([]xlayerFeatureConfig, error) {
	if len(words) == 0 {
		return nil, nil
	}
	raw, ok := decodeXLayerFeatureConfigArray(words, 0)
	if !ok {
		return nil, errXLayerConfigInvalidStored
	}
	configs := make([]xlayerFeatureConfig, 0, len(raw))
	for _, entry := range raw {
		if !entry.id.IsUint64() {
			return nil, errXLayerConfigInvalidStored
		}
		configs = append(configs, xlayerFeatureConfig{id: entry.id.Uint64(), values: entry.values})
	}
	if validateXLayerFeatureConfigs(configs) != nil {
		return nil, errXLayerConfigInvalidStored
	}
	return configs, nil
}

// encodeXLayerStoredFeatureConfigs returns the storage words of an encoded FeatureConfig[]:
// abi.encode(configs), or nothing when there are no configs.
func encodeXLayerStoredFeatureConfigs(configs []xlayerFeatureConfig) []common.Hash {
	if len(configs) == 0 {
		return nil
	}
	encoded := append(xlayerWord(32), encodeXLayerFeatureConfigArray(configs)...)
	words := make([]common.Hash, len(encoded)/32)
	for i := range words {
		copy(words[i][:], encoded[32*i:])
	}
	return words
}

// xlayerBlockConfig is the XLayerConfig view of the block an EVM executes,
// loaded once when the EVM is created.
type xlayerBlockConfig struct {
	// snapshot is the record effective for the block. Its flags are the
	// chain's legacy flags when no explicit config applies.
	snapshot xlayerConfigRecord
	// mlDSA and slhDSA tell whether the post-quantum precompiles are active.
	mlDSA, slhDSA bool
	// eoaSignPolicy and authorityGuardPolicy are the policy contracts of the
	// EOA sign policy (bit 5) and the EIP-7702 authority guard (bit 6), or the
	// zero address when the feature is off.
	eoaSignPolicy, authorityGuardPolicy common.Address
	// ecrecover replaces ecrecover when the ecrecover policy (bit 7) is on.
	ecrecover *xlayerPolicyEcrecover
	// err, when set, is returned for every message of the block.
	err error
}

// loadXLayerBlockConfig selects the config effective for blockNumber from the
// records in statedb.
//
// It reads the records when the EVM is created. A record written in block B is
// never effective in B (its effective block must be after B, and the baseline
// that the first update writes starts at B+1), and an update never removes the
// record effective in B. So every EVM created for block B selects the same
// record, whether its state is taken before, inside or after block B.
//
// An explicit config (bit 0 set) alone decides the post-quantum precompiles.
// Otherwise the chain's legacy flags apply, and the precompiles also need the
// XLayerPQTime activation, as before this config existed.
//
// The EOA sign policy (bit 5), the EIP-7702 authority guard (bit 6) and the
// ecrecover policy (bit 7) take effect only with a non-zero policy contract
// in their first value (see contracts_xlayer_policy.go).
func loadXLayerBlockConfig(statedb StateDB, chainConfig *params.ChainConfig, blockNumber *big.Int, rules params.Rules) *xlayerBlockConfig {
	config := new(xlayerBlockConfig)
	chainID := xlayerChainID(chainConfig)
	if !isXLayerChain(chainID) {
		return config
	}
	state, err := readXLayerConfigState(statedb)
	if err != nil {
		config.err = fmt.Errorf("%w at block %v: %v", ErrXLayerConfigUnreadable, blockNumber, err)
		return config
	}
	snapshot := state.snapshotAt(xlayerBlockNumber(blockNumber))
	explicit := xlayerBit(&snapshot.flags, xlayerFeatureConfigEnabled)
	if !explicit {
		snapshot.flags.SetUint64(xlayerLegacyFlags(chainID))
	}
	config.snapshot = snapshot
	config.mlDSA = xlayerBit(&snapshot.flags, xlayerFeatureMLDSA) && (explicit || rules.IsXLayerPQ)
	config.slhDSA = xlayerBit(&snapshot.flags, xlayerFeatureSLHDSA) && (explicit || rules.IsXLayerPQ)
	config.eoaSignPolicy = snapshot.policyAddress(xlayerFeatureEOASignPolicy)
	config.authorityGuardPolicy = snapshot.policyAddress(xlayerFeatureEIP7702AuthorityGuard)
	if policy := snapshot.policyAddress(xlayerFeatureEcrecoverPolicy); policy != (common.Address{}) {
		config.ecrecover = &xlayerPolicyEcrecover{policy: policy}
	}
	return config
}

// precompileEnabled reports whether the precompile at addr is active in this
// block. Only the post-quantum precompiles depend on the config.
func (c *xlayerBlockConfig) precompileEnabled(addr common.Address) bool {
	switch addr {
	case XLayerMLDSAAddress:
		return c.mlDSA
	case XLayerSLHDSAAddress:
		return c.slhDSA
	}
	return true
}

// precompile returns the precompile that runs at addr in this block, given p,
// the one of the precompile set: none when the config turns it off, and the
// policy ecrecover in place of ecrecover when the ecrecover policy is on. The
// policy follows ecrecover when a state override moves it to another address.
func (c *xlayerBlockConfig) precompile(addr common.Address, p PrecompiledContract) (PrecompiledContract, bool) {
	if !c.precompileEnabled(addr) {
		return nil, false
	}
	if _, stock := p.(*ecrecover); stock && c.ecrecover != nil {
		return c.ecrecover, true
	}
	return p, true
}

func xlayerBlockNumber(number *big.Int) *uint256.Int {
	block := new(uint256.Int)
	if number != nil {
		block.SetFromBig(number)
	}
	return block
}

// xlayerConfigV2 is the XLayerConfig precompile from XLayerConfigV2Time on.
// The instance in the precompile set is unbound; the EVM binds a copy to each
// call through xlayerConfigFor.
type xlayerConfigV2 struct {
	evm      *EVM
	caller   common.Address
	static   bool
	indirect bool
}

var errXLayerConfigUnbound = errors.New("xlayer config precompile called without an EVM")

func (c *xlayerConfigV2) RequiredGas(input []byte) uint64 {
	if c.indirect || len(input) < 4 {
		return xlayerConfigBaseGas
	}
	switch [4]byte(input[:4]) {
	case xlayerSetConfigSelector:
		return xlayerConfigSetConfigGas
	case xlayerGetConfigSelector:
		return xlayerConfigGetConfigGas
	case xlayerGetPendingConfigSelector:
		return xlayerConfigPendingConfigGas
	case xlayerGetFeatureEnabledSelector:
		return xlayerConfigFeatureEnabledGas
	case xlayerAuthorizedCallerSelector:
		return xlayerConfigAuthorizedCallerGas
	}
	return xlayerConfigBaseGas
}

func (c *xlayerConfigV2) Run(input []byte) ([]byte, error) {
	if c.evm == nil {
		return nil, errXLayerConfigUnbound
	}
	if c.indirect {
		return xlayerConfigRevert("delegatecall/callcode not allowed")
	}
	if len(input) < 4 {
		return xlayerConfigRevert("invalid calldata")
	}
	args := input[4:]
	switch [4]byte(input[:4]) {
	case xlayerSetConfigSelector:
		flags, raw, effectiveBlock, ok := decodeXLayerSetConfigArgs(args)
		if !ok {
			return xlayerConfigRevert("invalid calldata")
		}
		if c.static {
			return xlayerConfigRevert("state-changing call in static context")
		}
		if err := c.authorize(); err != nil {
			return xlayerConfigRevert(err.Error())
		}
		if err := c.setConfig(flags, raw, effectiveBlock); err != nil {
			return xlayerConfigRevert(err.Error())
		}
		return nil, nil
	case xlayerGetConfigSelector:
		return encodeXLayerConfigRecord(&c.blockConfig().snapshot), nil
	case xlayerGetPendingConfigSelector:
		state, err := readXLayerConfigState(c.evm.StateDB)
		if err != nil {
			return xlayerConfigRevert(err.Error())
		}
		// An absent pending record encodes as zero flags, no configs and effective block 0.
		pending := state.pendingRecord(xlayerBlockNumber(c.evm.Context.BlockNumber))
		if pending == nil {
			pending = new(xlayerConfigRecord)
		}
		return encodeXLayerConfigRecord(pending), nil
	case xlayerGetFeatureEnabledSelector:
		if len(args) < 32 {
			return xlayerConfigRevert("invalid calldata")
		}
		var (
			bit     = new(uint256.Int).SetBytes32(args[:32])
			enabled bool
			values  []common.Hash
		)
		if bit.IsUint64() {
			enabled, values = c.blockConfig().snapshot.featureEnabled(bit.Uint64())
		}
		return encodeXLayerFeatureEnabled(enabled, values), nil
	case xlayerAuthorizedCallerSelector:
		return common.LeftPadBytes(xlayerAuthorizedConfigCaller(xlayerChainID(c.evm.chainConfig)).Bytes(), 32), nil
	}
	return xlayerConfigRevert("invalid calldata")
}

func (c *xlayerConfigV2) Name() string {
	return "XLAYER_CONFIG"
}

// blockConfig returns the block's config. A block whose config failed to load
// never executes a message, so the empty default is only seen by direct calls.
func (c *xlayerConfigV2) blockConfig() *xlayerBlockConfig {
	if c.evm.xlayerConfig == nil {
		return new(xlayerBlockConfig)
	}
	return c.evm.xlayerConfig
}

func (c *xlayerConfigV2) authorize() error {
	authorized := xlayerAuthorizedConfigCaller(xlayerChainID(c.evm.chainConfig))
	if authorized == (common.Address{}) {
		return errors.New("system config not configured")
	}
	if c.caller != authorized {
		return errors.New("caller is not XLayerSystemConfig alias")
	}
	return nil
}

// setConfig validates the whole update before it writes, so a rejected call
// leaves the state untouched.
func (c *xlayerConfigV2) setConfig(flags uint256.Int, raw []xlayerABIFeatureConfig, effectiveBlock uint256.Int) error {
	configs := make([]xlayerFeatureConfig, 0, len(raw))
	for _, entry := range raw {
		if !entry.id.IsUint64() {
			return errXLayerConfigFeatureIDOutOfRange
		}
		configs = append(configs, xlayerFeatureConfig{id: entry.id.Uint64(), values: entry.values})
	}
	incoming := xlayerConfigRecord{flags: flags, configs: configs, effectiveBlock: effectiveBlock}

	state, err := readXLayerConfigState(c.evm.StateDB)
	if err != nil {
		return err
	}
	next, err := state.applyUpdate(xlayerChainID(c.evm.chainConfig), xlayerBlockNumber(c.evm.Context.BlockNumber), incoming)
	if err != nil {
		return err
	}
	if !next.old.equal(&state.old) {
		if err := c.writeRecord(&xlayerOldConfigSlots, &next.old); err != nil {
			return err
		}
	}
	return c.writeRecord(&xlayerNewConfigSlots, &next.new)
}

// writeRecord stores record at slots and clears the trailing words of a longer
// previous record.
func (c *xlayerConfigV2) writeRecord(slots *xlayerRecordSlots, record *xlayerConfigRecord) error {
	words := encodeXLayerStoredFeatureConfigs(record.configs)
	previous := new(uint256.Int).SetBytes32(c.evm.StateDB.GetState(XLayerConfigAddress, slots.wordCount.Bytes32()).Bytes())
	if !previous.IsUint64() {
		return errXLayerConfigInvalidStored
	}
	count := max(previous.Uint64(), uint64(len(words)))
	for i := uint64(0); i < count; i++ {
		var word common.Hash
		if i < uint64(len(words)) {
			word = words[i]
		}
		c.write(slots.dataSlot(i), word)
	}
	c.write(slots.wordCount.Bytes32(), uint256.NewInt(uint64(len(words))).Bytes32())
	c.write(slots.flags.Bytes32(), record.flags.Bytes32())
	c.write(slots.effectiveBlock.Bytes32(), record.effectiveBlock.Bytes32())
	return nil
}

// write stores one slot of the config precompile account. Before the first
// write the account nonce goes from 0 to 1: an account with only storage is
// empty under EIP-161 and would be removed at the end of the transaction.
func (c *xlayerConfigV2) write(slot, value common.Hash) {
	if c.evm.StateDB.GetNonce(XLayerConfigAddress) == 0 {
		c.evm.StateDB.SetNonce(XLayerConfigAddress, 1, tracing.NonceChangeUnspecified)
	}
	c.evm.StateDB.SetState(XLayerConfigAddress, slot, value)
}

// ABI encoding and decoding of the precompile's types. Decoding follows the
// rules of the alloy-sol-types decoder that the reference implementation uses:
// offsets and lengths must fit in 64 bits and stay inside the buffer, and
// trailing data is ignored.

type xlayerABIFeatureConfig struct {
	id     uint256.Int
	values []common.Hash
}

func xlayerWord(value uint64) []byte {
	word := make([]byte, 32)
	new(big.Int).SetUint64(value).FillBytes(word)
	return word
}

// encodeXLayerFeatureConfigArray returns the tail of a FeatureConfig[]: the
// length, the element offsets and the elements.
func encodeXLayerFeatureConfigArray(configs []xlayerFeatureConfig) []byte {
	var head, body bytes.Buffer
	head.Write(xlayerWord(uint64(len(configs))))
	offset := uint64(32 * len(configs))
	for _, config := range configs {
		head.Write(xlayerWord(offset))
		body.Write(xlayerWord(config.id))
		body.Write(xlayerWord(64))
		body.Write(xlayerWord(uint64(len(config.values))))
		for _, value := range config.values {
			body.Write(value[:])
		}
		offset += uint64(32 * (3 + len(config.values)))
	}
	return append(head.Bytes(), body.Bytes()...)
}

// encodeXLayerConfigRecord returns abi.encode(featureFlags, featureConfigs, effectiveBlock).
func encodeXLayerConfigRecord(record *xlayerConfigRecord) []byte {
	flags := record.flags.Bytes32()
	effectiveBlock := record.effectiveBlock.Bytes32()
	encoded := append(flags[:], xlayerWord(96)...)
	encoded = append(encoded, effectiveBlock[:]...)
	return append(encoded, encodeXLayerFeatureConfigArray(record.configs)...)
}

// encodeXLayerFeatureEnabled returns abi.encode(enabled, configValues).
func encodeXLayerFeatureEnabled(enabled bool, values []common.Hash) []byte {
	flag := uint64(0)
	if enabled {
		flag = 1
	}
	encoded := append(xlayerWord(flag), xlayerWord(64)...)
	encoded = append(encoded, xlayerWord(uint64(len(values)))...)
	for _, value := range values {
		encoded = append(encoded, value[:]...)
	}
	return encoded
}

// xlayerABIWordAt returns the word at offset in buf.
func xlayerABIWordAt(buf []byte, offset uint64) ([]byte, bool) {
	if offset > uint64(len(buf)) || uint64(len(buf))-offset < 32 {
		return nil, false
	}
	return buf[offset : offset+32], true
}

// xlayerABIOffsetAt reads an offset or length at offset in buf: a word whose
// value fits in 64 bits.
func xlayerABIOffsetAt(buf []byte, offset uint64) (uint64, bool) {
	word, ok := xlayerABIWordAt(buf, offset)
	if !ok {
		return 0, false
	}
	for _, b := range word[:24] {
		if b != 0 {
			return 0, false
		}
	}
	return new(big.Int).SetBytes(word[24:]).Uint64(), true
}

// xlayerABITail follows the offset stored at offset in buf.
func xlayerABITail(buf []byte, offset uint64) ([]byte, bool) {
	target, ok := xlayerABIOffsetAt(buf, offset)
	if !ok || target > uint64(len(buf)) {
		return nil, false
	}
	return buf[target:], true
}

// decodeXLayerFeatureConfigArray decodes the FeatureConfig[] whose offset is
// stored at offset in buf.
func decodeXLayerFeatureConfigArray(buf []byte, offset uint64) ([]xlayerABIFeatureConfig, bool) {
	array, ok := xlayerABITail(buf, offset)
	if !ok {
		return nil, false
	}
	count, ok := xlayerABIOffsetAt(array, 0)
	if !ok {
		return nil, false
	}
	elements := array[32:]
	if count > uint64(len(elements))/32 {
		return nil, false
	}
	configs := make([]xlayerABIFeatureConfig, 0, count)
	for i := uint64(0); i < count; i++ {
		element, ok := xlayerABITail(elements, 32*i)
		if !ok {
			return nil, false
		}
		id, ok := xlayerABIWordAt(element, 0)
		if !ok {
			return nil, false
		}
		valuesTail, ok := xlayerABITail(element, 32)
		if !ok {
			return nil, false
		}
		length, ok := xlayerABIOffsetAt(valuesTail, 0)
		if !ok || length > uint64(len(valuesTail)-32)/32 {
			return nil, false
		}
		config := xlayerABIFeatureConfig{values: make([]common.Hash, length)}
		config.id.SetBytes32(id)
		for j := range config.values {
			copy(config.values[j][:], valuesTail[32+32*j:])
		}
		configs = append(configs, config)
	}
	return configs, true
}

// decodeXLayerSetConfigArgs decodes the arguments of
// setConfig(uint256 featureFlags, FeatureConfig[] featureConfigs, uint256 l2EffectiveBlock).
func decodeXLayerSetConfigArgs(args []byte) (flags uint256.Int, configs []xlayerABIFeatureConfig, effectiveBlock uint256.Int, ok bool) {
	flagsWord, ok := xlayerABIWordAt(args, 0)
	if !ok {
		return flags, nil, effectiveBlock, false
	}
	if configs, ok = decodeXLayerFeatureConfigArray(args, 32); !ok {
		return flags, nil, effectiveBlock, false
	}
	effectiveBlockWord, ok := xlayerABIWordAt(args, 64)
	if !ok {
		return flags, nil, effectiveBlock, false
	}
	flags.SetBytes32(flagsWord)
	effectiveBlock.SetBytes32(effectiveBlockWord)
	return flags, configs, effectiveBlock, true
}
