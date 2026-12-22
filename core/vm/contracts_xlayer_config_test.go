package vm

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"testing"

	"github.com/holiman/uint256"
	"github.com/tenderly/net-xlayer/accounts/abi"
	"github.com/tenderly/net-xlayer/common"
	"github.com/tenderly/net-xlayer/core/state"
	"github.com/tenderly/net-xlayer/core/types"
	"github.com/tenderly/net-xlayer/params"
)

// The vectors below follow the tests of okx/optimism
// rust/op-revm/src/xlayer_config.rs, rust/alloy-op-evm/src/xlayer_config_precompile.rs,
// rust/alloy-op-evm/src/xlayer_config_tests.rs and rust/alloy-op-evm/src/xlayer_precompiles.rs.

// xlayerV2TestABI is IXLayerConfig. The tests use the abi package as an
// independent encoder of calls and expected outputs.
var xlayerV2TestABI = func() abi.ABI {
	const featureConfigs = `{"name":"featureConfigs","type":"tuple[]","components":[{"name":"id","type":"uint256"},{"name":"configValues","type":"bytes32[]"}]}`
	const record = `[{"name":"featureFlags","type":"uint256"},` + featureConfigs + `,{"name":"effectiveBlock","type":"uint256"}]`
	parsed, err := abi.JSON(strings.NewReader(`[
		{"type":"function","name":"setConfig","stateMutability":"nonpayable","inputs":[
			{"name":"featureFlags","type":"uint256"},` + featureConfigs + `,{"name":"l2EffectiveBlock","type":"uint256"}],"outputs":[]},
		{"type":"function","name":"getConfig","stateMutability":"view","inputs":[],"outputs":` + record + `},
		{"type":"function","name":"getPendingConfig","stateMutability":"view","inputs":[],"outputs":` + record + `},
		{"type":"function","name":"getFeatureEnabled","stateMutability":"view","inputs":[{"name":"bit","type":"uint256"}],"outputs":[
			{"name":"enabled","type":"bool"},{"name":"configValues","type":"bytes32[]"}]},
		{"type":"function","name":"authorizedCaller","stateMutability":"view","inputs":[],"outputs":[{"name":"","type":"address"}]}
	]`))
	if err != nil {
		panic(err)
	}
	return parsed
}()

type xlayerTestFeatureConfig struct {
	Id           *big.Int
	ConfigValues [][32]byte
}

type xlayerTestRecord struct {
	flags          uint64
	configs        []xlayerFeatureConfig
	effectiveBlock uint64
}

func xlayerTestFlags(bits ...uint64) uint64 {
	var flags uint64
	for _, bit := range bits {
		flags |= 1 << bit
	}
	return flags
}

func (r xlayerTestRecord) record() xlayerConfigRecord {
	var record xlayerConfigRecord
	record.flags.SetUint64(r.flags)
	record.configs = r.configs
	record.effectiveBlock.SetUint64(r.effectiveBlock)
	return record
}

func xlayerABIConfigs(configs []xlayerFeatureConfig) []xlayerTestFeatureConfig {
	out := make([]xlayerTestFeatureConfig, len(configs))
	for i, config := range configs {
		out[i].Id = new(big.Int).SetUint64(config.id)
		out[i].ConfigValues = make([][32]byte, len(config.values))
		for j, value := range config.values {
			out[i].ConfigValues[j] = value
		}
	}
	return out
}

func xlayerTestPack(t *testing.T, method string, args ...interface{}) []byte {
	t.Helper()
	data, err := xlayerV2TestABI.Pack(method, args...)
	if err != nil {
		t.Fatalf("pack %s: %v", method, err)
	}
	return data
}

func xlayerTestOutput(t *testing.T, method string, args ...interface{}) []byte {
	t.Helper()
	data, err := xlayerV2TestABI.Methods[method].Outputs.Pack(args...)
	if err != nil {
		t.Fatalf("pack %s output: %v", method, err)
	}
	return data
}

func xlayerSetConfigData(t *testing.T, flags *big.Int, configs []xlayerFeatureConfig, effectiveBlock uint64) []byte {
	t.Helper()
	return xlayerTestPack(t, "setConfig", flags, xlayerABIConfigs(configs), new(big.Int).SetUint64(effectiveBlock))
}

func xlayerRecordOutput(t *testing.T, method string, r xlayerTestRecord) []byte {
	t.Helper()
	return xlayerTestOutput(t, method, new(big.Int).SetUint64(r.flags), xlayerABIConfigs(r.configs), new(big.Int).SetUint64(r.effectiveBlock))
}

func xlayerV2ChainConfig(chainID uint64, pqTime *uint64) *params.ChainConfig {
	config := *params.OptimismTestConfig
	config.ChainID = new(big.Int).SetUint64(chainID)
	config.XLayerPQTime = pqTime
	zero := uint64(0)
	config.XLayerConfigV2Time = &zero
	return &config
}

func newXLayerTestState(t *testing.T) *state.StateDB {
	t.Helper()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	return statedb
}

const xlayerTestTime = 1_000

func newXLayerTestEVM(statedb StateDB, config *params.ChainConfig, block uint64) *EVM {
	return NewEVM(BlockContext{
		BlockNumber: new(big.Int).SetUint64(block),
		Time:        xlayerTestTime,
		Random:      &common.Hash{},
		CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int) {},
	}, statedb, config, Config{})
}

func xlayerSeedRecord(statedb *state.StateDB, slots *xlayerRecordSlots, r xlayerTestRecord) {
	record := r.record()
	words := encodeXLayerStoredFeatureConfigs(record.configs)
	statedb.SetState(XLayerConfigAddress, slots.flags.Bytes32(), record.flags.Bytes32())
	statedb.SetState(XLayerConfigAddress, slots.effectiveBlock.Bytes32(), record.effectiveBlock.Bytes32())
	statedb.SetState(XLayerConfigAddress, slots.wordCount.Bytes32(), uint256.NewInt(uint64(len(words))).Bytes32())
	for i, word := range words {
		statedb.SetState(XLayerConfigAddress, slots.dataSlot(uint64(i)), word)
	}
}

// xlayerCommitSetConfig runs setConfig from the authorized caller in block and
// finalises the state as the end of a transaction does.
func xlayerCommitSetConfig(t *testing.T, statedb *state.StateDB, config *params.ChainConfig, block uint64, flags uint64, configs []xlayerFeatureConfig, effectiveBlock uint64) {
	t.Helper()
	evm := newXLayerTestEVM(statedb, config, block)
	caller := xlayerAuthorizedConfigCaller(config.ChainID.Uint64())
	data := xlayerSetConfigData(t, new(big.Int).SetUint64(flags), configs, effectiveBlock)
	if output, _, err := evm.Call(caller, XLayerConfigAddress, data, 2_000_000, new(uint256.Int)); err != nil {
		t.Fatalf("setConfig in block %d: %q %v", block, output, err)
	}
	statedb.Finalise(true)
}

func xlayerReadState(t *testing.T, statedb StateDB) xlayerConfigState {
	t.Helper()
	state, err := readXLayerConfigState(statedb)
	if err != nil {
		t.Fatalf("read config state: %v", err)
	}
	return state
}

func xlayerCall(evm *EVM, caller common.Address, data []byte, gas uint64) ([]byte, uint64, error) {
	output, remaining, err := evm.Call(caller, XLayerConfigAddress, data, gas, new(uint256.Int))
	return output, gas - remaining, err
}

func xlayerExpectRevert(t *testing.T, output []byte, err error, reason string) {
	t.Helper()
	if !errors.Is(err, ErrExecutionReverted) || string(output) != reason {
		t.Fatalf("got output %q err %v, want revert %q", output, err, reason)
	}
}

func xlayerExpectOutput(t *testing.T, output []byte, err error, want []byte) {
	t.Helper()
	if err != nil || !bytes.Equal(output, want) {
		t.Fatalf("got output %x err %v, want %x", output, err, want)
	}
}

func TestXLayerConfigV2Constants(t *testing.T) {
	for _, tt := range []struct {
		chainID          uint64
		baseline, legacy uint64
	}{
		{xlayerTestnetChainID, 0x1f, 0x1e},
		{xlayerDevnetChainID, 0x1f, 0x1e},
		{xlayerMainnetChainID, 0x07, 0x06},
		{10, 0, 0},
	} {
		if got := xlayerBaselineFlags(tt.chainID); got != tt.baseline {
			t.Errorf("chain %d baseline: got %#x, want %#x", tt.chainID, got, tt.baseline)
		}
		if got := xlayerLegacyFlags(tt.chainID); got != tt.legacy {
			t.Errorf("chain %d legacy: got %#x, want %#x", tt.chainID, got, tt.legacy)
		}
	}
	if got, want := xlayerBaselineFlags(xlayerTestnetChainID), xlayerTestFlags(0, 1, 2, 3, 4); got != want {
		t.Errorf("testnet baseline bits: got %#x, want %#x", got, want)
	}

	for _, tt := range []struct{ in, want common.Address }{
		{common.Address{}, common.HexToAddress("0x1111000000000000000000000000000000001111")},
		// Addition wraps modulo 2^160, like AddressAliasHelper.
		{common.HexToAddress("0xffffffffffffffffffffffffffffffffffffffff"), common.HexToAddress("0x1111000000000000000000000000000000001110")},
	} {
		if got := xlayerL1ToL2Alias(tt.in); got != tt.want {
			t.Errorf("alias of %v: got %v, want %v", tt.in, got, tt.want)
		}
	}
	alias := common.HexToAddress("0x4c95de1aa65538b797008b661e2ba7fe5329c2a7")
	for chainID, want := range map[uint64]common.Address{
		xlayerTestnetChainID: alias,
		xlayerMainnetChainID: alias,
		xlayerDevnetChainID:  xlayerL1ToL2Alias(common.HexToAddress("0x093F5bdD0EaCd298a6775a85896928a07D6b2152")),
		10:                   {},
	} {
		if got := xlayerAuthorizedConfigCaller(chainID); got != want {
			t.Errorf("chain %d authorized caller: got %v, want %v", chainID, got, want)
		}
	}

	// The record layout must match the reference implementation, so that
	// eth_getStorageAt answers the same.
	for _, tt := range []struct {
		slots                                  xlayerRecordSlots
		flags, effectiveBlock, wordCount, data string
	}{
		{
			xlayerOldConfigSlots,
			"0xc5459c34115197fe767f6d31c0755a95fafced6f8f849a06f7c27778f3bd124d",
			"0xc5459c34115197fe767f6d31c0755a95fafced6f8f849a06f7c27778f3bd124e",
			"0xc5459c34115197fe767f6d31c0755a95fafced6f8f849a06f7c27778f3bd124f",
			"0xd1d692652fdeea29d5a8cd0f0fa689278f8efae531daaa9dd3471b99aa969cb6",
		},
		{
			xlayerNewConfigSlots,
			"0x4e4d4af671dee36e5404c5415afcc571e7f77a9b7cdeef54de3fb70ef2b642d8",
			"0x4e4d4af671dee36e5404c5415afcc571e7f77a9b7cdeef54de3fb70ef2b642d9",
			"0x4e4d4af671dee36e5404c5415afcc571e7f77a9b7cdeef54de3fb70ef2b642da",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac2e",
		},
	} {
		for _, slot := range []struct {
			got  common.Hash
			want string
		}{
			{tt.slots.flags.Bytes32(), tt.flags},
			{tt.slots.effectiveBlock.Bytes32(), tt.effectiveBlock},
			{tt.slots.wordCount.Bytes32(), tt.wordCount},
			{tt.slots.dataSlot(0), tt.data},
		} {
			if slot.got != common.HexToHash(slot.want) {
				t.Errorf("slot: got %v, want %v", slot.got, slot.want)
			}
		}
	}

	for name, tt := range map[string]struct {
		got  [4]byte
		want string
	}{
		"setConfig":         {xlayerSetConfigSelector, "bc2dc9f3"},
		"getConfig":         {xlayerGetConfigSelector, "c3f909d4"},
		"getPendingConfig":  {xlayerGetPendingConfigSelector, "2f01b975"},
		"getFeatureEnabled": {xlayerGetFeatureEnabledSelector, "07eb7313"},
		"authorizedCaller":  {xlayerAuthorizedCallerSelector, "97dc97cb"},
	} {
		if common.Bytes2Hex(tt.got[:]) != tt.want || !bytes.Equal(tt.got[:], xlayerV2TestABI.Methods[name].ID) {
			t.Errorf("%s selector: got %x, want %s", name, tt.got, tt.want)
		}
	}
}

func TestXLayerConfigV2ApplyUpdate(t *testing.T) {
	block := uint256.NewInt(100)
	at := func(state xlayerConfigState, block uint64) xlayerConfigRecord {
		return state.snapshotAt(uint256.NewInt(block))
	}

	t.Run("first_update_writes_chain_baseline_from_next_block", func(t *testing.T) {
		for chainID, baseline := range map[uint64]uint64{xlayerTestnetChainID: 0x1f, xlayerMainnetChainID: 0x07} {
			c1 := xlayerTestRecord{flags: xlayerTestFlags(0, 5), effectiveBlock: 110}.record()
			var empty xlayerConfigState
			state, err := empty.applyUpdate(chainID, block, c1)
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if want := (xlayerTestRecord{flags: baseline, effectiveBlock: 101}).record(); !state.old.equal(&want) {
				t.Errorf("chain %d old: got %+v, want %+v", chainID, state.old, want)
			}
			if !state.new.equal(&c1) {
				t.Errorf("chain %d new: got %+v", chainID, state.new)
			}
			if snapshot := at(state, 100); !snapshot.isEmpty() || !snapshot.flags.IsZero() {
				t.Errorf("chain %d: the update block must keep the legacy flags, got %+v", chainID, snapshot)
			}
			for _, b := range []uint64{101, 109} {
				if snapshot := at(state, b); snapshot.flags.Uint64() != baseline {
					t.Errorf("chain %d block %d: got flags %v, want baseline", chainID, b, &snapshot.flags)
				}
			}
			if snapshot := at(state, 110); !snapshot.flags.Eq(&c1.flags) {
				t.Errorf("chain %d block 110: got flags %v", chainID, &snapshot.flags)
			}
			if state.pendingRecord(uint256.NewInt(109)) != &state.new || state.pendingRecord(uint256.NewInt(110)) != nil {
				t.Errorf("chain %d: pending record selection is wrong", chainID)
			}
		}
	})

	t.Run("first_update_effective_next_block_uses_new_record", func(t *testing.T) {
		c1 := xlayerTestRecord{flags: 1, effectiveBlock: 101}.record()
		var empty xlayerConfigState
		state, err := empty.applyUpdate(xlayerTestnetChainID, block, c1)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		if snapshot := at(state, 101); !snapshot.equal(&c1) {
			t.Errorf("got %+v, want %+v", snapshot, c1)
		}
	})

	t.Run("pending_update_overwrites_new_and_keeps_old", func(t *testing.T) {
		state := xlayerConfigState{
			old: xlayerTestRecord{flags: 0x1f, effectiveBlock: 101}.record(),
			new: xlayerTestRecord{flags: 1, effectiveBlock: 110}.record(),
		}
		c2 := xlayerTestRecord{flags: xlayerTestFlags(0, 3), effectiveBlock: 105}.record()
		next, err := state.applyUpdate(xlayerTestnetChainID, uint256.NewInt(103), c2)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		if !next.old.equal(&state.old) || !next.new.equal(&c2) {
			t.Errorf("got %+v", next)
		}
	})

	t.Run("effective_update_promotes_new_to_old", func(t *testing.T) {
		c1 := xlayerTestRecord{flags: xlayerTestFlags(0, 3), effectiveBlock: 110}.record()
		state := xlayerConfigState{old: xlayerTestRecord{flags: 0x1f, effectiveBlock: 101}.record(), new: c1}
		c2 := xlayerTestRecord{flags: 1, effectiveBlock: 120}.record()
		next, err := state.applyUpdate(xlayerTestnetChainID, uint256.NewInt(115), c2)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		if !next.old.equal(&c1) || !next.new.equal(&c2) {
			t.Fatalf("got %+v", next)
		}
		for _, b := range []uint64{115, 119} {
			if snapshot := at(next, b); !snapshot.flags.Eq(&c1.flags) {
				t.Errorf("block %d: got flags %v", b, &snapshot.flags)
			}
		}
		if snapshot := at(next, 120); !snapshot.flags.Eq(&c2.flags) {
			t.Errorf("block 120: got flags %v", &snapshot.flags)
		}
	})

	t.Run("invalid_updates_are_rejected", func(t *testing.T) {
		tooMany := make([]common.Hash, xlayerMaxFeatureValues+1)
		for _, tt := range []struct {
			name   string
			record xlayerTestRecord
			want   error
		}{
			{"zero_effective_block", xlayerTestRecord{}, errXLayerConfigZeroEffectiveBlock},
			{"current_block", xlayerTestRecord{effectiveBlock: 100}, errXLayerConfigEffectiveBlockPast},
			{"past_block", xlayerTestRecord{effectiveBlock: 99}, errXLayerConfigEffectiveBlockPast},
			{"config_id_above_max", xlayerTestRecord{configs: []xlayerFeatureConfig{{id: xlayerMaxFeatureID + 1}}, effectiveBlock: 101}, errXLayerConfigFeatureIDOutOfRange},
			{"duplicate_id", xlayerTestRecord{configs: []xlayerFeatureConfig{{}, {}}, effectiveBlock: 101}, errXLayerConfigDuplicateFeatureID},
			{"too_many_values", xlayerTestRecord{configs: []xlayerFeatureConfig{{id: 5, values: tooMany}}, effectiveBlock: 101}, errXLayerConfigTooManyFeatureValues},
		} {
			var empty xlayerConfigState
			if _, err := empty.applyUpdate(xlayerTestnetChainID, block, tt.record.record()); err != tt.want {
				t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
			}
		}
		// The flag above the highest feature ID does not fit in the uint64 flags of xlayerTestRecord.
		record := xlayerTestRecord{effectiveBlock: 101}.record()
		record.flags.Lsh(uint256.NewInt(1), xlayerMaxFeatureID+1)
		if _, err := new(xlayerConfigState).applyUpdate(xlayerTestnetChainID, block, record); err != errXLayerConfigFeatureIDOutOfRange {
			t.Errorf("flag_above_max: got %v", err)
		}
	})
}

func TestXLayerConfigV2Storage(t *testing.T) {
	t.Run("reads_both_records_and_selects_by_block", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		policy := common.BytesToHash(bytes.Repeat([]byte{0x42}, 20))
		old := xlayerTestRecord{flags: 0x1f, effectiveBlock: 101}
		current := xlayerTestRecord{flags: xlayerTestFlags(0, 5), configs: []xlayerFeatureConfig{{id: 5, values: []common.Hash{policy}}}, effectiveBlock: 110}
		xlayerSeedRecord(statedb, &xlayerOldConfigSlots, old)
		xlayerSeedRecord(statedb, &xlayerNewConfigSlots, current)

		state := xlayerReadState(t, statedb)
		if want := old.record(); !state.old.equal(&want) {
			t.Errorf("old: got %+v", state.old)
		}
		if want := current.record(); !state.new.equal(&want) {
			t.Errorf("new: got %+v", state.new)
		}
		if snapshot := state.snapshotAt(uint256.NewInt(100)); !snapshot.isEmpty() {
			t.Errorf("block 100: got %+v", snapshot)
		}
		baseline := state.snapshotAt(uint256.NewInt(105))
		if enabled, _ := baseline.featureEnabled(xlayerFeatureMLDSA); !enabled {
			t.Error("block 105: ML-DSA must be enabled by the baseline")
		}
		if enabled, _ := baseline.featureEnabled(xlayerFeatureEOASignPolicy); enabled {
			t.Error("block 105: EOA sign policy must be off")
		}
		latest := state.snapshotAt(uint256.NewInt(110))
		if enabled, _ := latest.featureEnabled(xlayerFeatureMLDSA); enabled {
			t.Error("block 110: ML-DSA must be off")
		}
		if enabled, values := latest.featureEnabled(xlayerFeatureEOASignPolicy); !enabled || len(values) != 1 || values[0] != policy {
			t.Errorf("block 110: EOA sign policy got %v %v", enabled, values)
		}
	})

	t.Run("exact_storage_words", func(t *testing.T) {
		value := common.HexToHash("0x55")
		words := encodeXLayerStoredFeatureConfigs([]xlayerFeatureConfig{{id: 5, values: []common.Hash{value}}})
		want := []common.Hash{
			common.HexToHash("0x20"), // offset of the array
			common.HexToHash("0x01"), // length
			common.HexToHash("0x20"), // offset of element 0
			common.HexToHash("0x05"), // id
			common.HexToHash("0x40"), // offset of configValues
			common.HexToHash("0x01"), // configValues length
			value,
		}
		if len(words) != len(want) {
			t.Fatalf("got %d words, want %d", len(words), len(want))
		}
		for i := range want {
			if words[i] != want[i] {
				t.Errorf("word %d: got %v, want %v", i, words[i], want[i])
			}
		}
		if words := encodeXLayerStoredFeatureConfigs(nil); len(words) != 0 {
			t.Errorf("empty configs: got %d words", len(words))
		}
	})

	t.Run("feature_config_encoding_round_trips", func(t *testing.T) {
		configs := []xlayerFeatureConfig{
			{id: 7, values: []common.Hash{common.BytesToHash(bytes.Repeat([]byte{7}, 32))}},
			{id: 5, values: []common.Hash{common.BytesToHash(bytes.Repeat([]byte{5}, 32)), {}}},
		}
		var encoded []byte
		for _, word := range encodeXLayerStoredFeatureConfigs(configs) {
			encoded = append(encoded, word[:]...)
		}
		decoded, err := decodeXLayerStoredFeatureConfigs(encoded)
		got := xlayerConfigRecord{configs: decoded}
		if want := (xlayerConfigRecord{configs: configs}); err != nil || !got.equal(&want) {
			t.Errorf("got %+v %v", decoded, err)
		}
	})

	t.Run("supports_all_current_feature_ids", func(t *testing.T) {
		var configs []xlayerFeatureConfig
		for id := uint64(0); id <= xlayerMaxFeatureID; id++ {
			configs = append(configs, xlayerFeatureConfig{id: id, values: []common.Hash{common.BytesToHash(bytes.Repeat([]byte{byte(id)}, 32))}})
		}
		flags := new(uint256.Int).Lsh(uint256.NewInt(1), xlayerMaxFeatureID+1)
		flags.SubUint64(flags, 1)
		if validateXLayerFeatureFlags(flags) != nil || validateXLayerFeatureConfigs(configs) != nil {
			t.Fatal("all current feature IDs must validate")
		}
		words := encodeXLayerStoredFeatureConfigs(configs)
		if len(words) > xlayerMaxConfigWords {
			t.Fatalf("%d words", len(words))
		}
	})

	t.Run("malformed_stored_configs_fail_closed", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		slots := xlayerNewConfigSlots
		statedb.SetState(XLayerConfigAddress, slots.effectiveBlock.Bytes32(), common.HexToHash("0x01"))
		statedb.SetState(XLayerConfigAddress, slots.wordCount.Bytes32(), common.HexToHash("0x01"))
		statedb.SetState(XLayerConfigAddress, slots.dataSlot(0), common.HexToHash("0xdead"))
		if _, err := readXLayerConfigState(statedb); err != errXLayerConfigInvalidStored {
			t.Errorf("bad offset: got %v", err)
		}
		statedb.SetState(XLayerConfigAddress, slots.wordCount.Bytes32(), common.MaxHash)
		if _, err := readXLayerConfigState(statedb); err != errXLayerConfigInvalidStored {
			t.Errorf("huge word count: got %v", err)
		}
	})

	t.Run("unsupported_stored_feature_flags_fail_closed", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		statedb.SetState(XLayerConfigAddress, xlayerNewConfigSlots.flags.Bytes32(), common.Hash{0x80})
		if _, err := readXLayerConfigState(statedb); err != errXLayerConfigInvalidStored {
			t.Errorf("got %v", err)
		}
	})
}

func TestXLayerConfigV2BlockConfig(t *testing.T) {
	zero := uint64(0)
	load := func(statedb StateDB, chainID uint64, pqTime *uint64, block uint64) *xlayerBlockConfig {
		return newXLayerTestEVM(statedb, xlayerV2ChainConfig(chainID, pqTime), block).xlayerConfig
	}

	t.Run("empty_state_uses_chain_legacy_defaults", func(t *testing.T) {
		for chainID, wantPQ := range map[uint64]bool{xlayerDevnetChainID: true, xlayerTestnetChainID: true, xlayerMainnetChainID: false} {
			config := load(newXLayerTestState(t), chainID, &zero, 100)
			if config.err != nil || config.snapshot.flags.Uint64() != xlayerLegacyFlags(chainID) {
				t.Fatalf("chain %d: got %+v", chainID, config)
			}
			for bit, want := range map[uint64]bool{
				xlayerFeatureConfigEnabled: false, xlayerFeatureGasless: true, xlayerFeatureForceTxBlacklist: true,
				xlayerFeatureMLDSA: wantPQ, xlayerFeatureSLHDSA: wantPQ,
				xlayerFeatureEOASignPolicy: false, xlayerFeatureEIP7702AuthorityGuard: false, xlayerFeatureEcrecoverPolicy: false,
			} {
				if enabled, _ := config.snapshot.featureEnabled(bit); enabled != want {
					t.Errorf("chain %d bit %d: got %v, want %v", chainID, bit, enabled, want)
				}
			}
			if config.mlDSA != wantPQ || config.slhDSA != wantPQ {
				t.Errorf("chain %d: post-quantum precompiles got %v/%v, want %v", chainID, config.mlDSA, config.slhDSA, wantPQ)
			}
		}
	})

	t.Run("legacy_defaults_keep_the_pq_activation_time", func(t *testing.T) {
		later := uint64(xlayerTestTime + 1)
		for _, pqTime := range []*uint64{nil, &later} {
			config := load(newXLayerTestState(t), xlayerTestnetChainID, pqTime, 100)
			if config.mlDSA || config.slhDSA {
				t.Errorf("pq time %v: post-quantum precompiles must stay off", pqTime)
			}
		}
		// An explicit record decides alone.
		statedb := newXLayerTestState(t)
		xlayerSeedRecord(statedb, &xlayerNewConfigSlots, xlayerTestRecord{flags: xlayerTestFlags(0, 3), effectiveBlock: 1})
		if config := load(statedb, xlayerMainnetChainID, nil, 100); !config.mlDSA || config.slhDSA {
			t.Errorf("explicit ML-DSA record: got %v/%v", config.mlDSA, config.slhDSA)
		}
	})

	t.Run("stored_config_is_selected_by_block_number", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		policy := common.BytesToHash(bytes.Repeat([]byte{0x42}, 20))
		var configs []xlayerFeatureConfig
		for _, id := range []uint64{5, 6, 7} {
			configs = append(configs, xlayerFeatureConfig{id: id, values: []common.Hash{policy}})
		}
		xlayerSeedRecord(statedb, &xlayerOldConfigSlots, xlayerTestRecord{flags: 0x1f, effectiveBlock: 101})
		xlayerSeedRecord(statedb, &xlayerNewConfigSlots, xlayerTestRecord{flags: xlayerTestFlags(0, 7), configs: configs, effectiveBlock: 110})

		if config := load(statedb, xlayerTestnetChainID, &zero, 100); config.snapshot.flags.Uint64() != 0x1e || !config.snapshot.isEmpty() || config.err != nil {
			t.Errorf("block 100: got %+v", config)
		}
		baseline := load(statedb, xlayerTestnetChainID, &zero, 109)
		if baseline.snapshot.flags.Uint64() != 0x1f || !baseline.mlDSA || !baseline.slhDSA || baseline.err != nil {
			t.Errorf("block 109: got %+v", baseline)
		}
		current := load(statedb, xlayerTestnetChainID, &zero, 110)
		if current.mlDSA || current.slhDSA {
			t.Errorf("block 110: post-quantum precompiles must be off")
		}
		if enabled, values := current.snapshot.featureEnabled(xlayerFeatureEcrecoverPolicy); !enabled || len(values) != 1 || values[0] != policy {
			t.Errorf("block 110: ecrecover policy got %v %v", enabled, values)
		}
		// Values of a feature whose bit is clear are never exposed.
		if enabled, values := current.snapshot.featureEnabled(xlayerFeatureEOASignPolicy); enabled || values != nil {
			t.Errorf("block 110: EOA sign policy got %v %v", enabled, values)
		}
		// Only the ecrecover policy is on.
		if current.err != nil || current.ecrecover == nil || current.ecrecover.policy != common.BytesToAddress(policy[12:]) ||
			current.eoaSignPolicy != (common.Address{}) || current.authorityGuardPolicy != (common.Address{}) {
			t.Errorf("block 110: got %+v", current)
		}
	})

	t.Run("global_switch_off_uses_chain_legacy_defaults", func(t *testing.T) {
		for chainID, wantPQ := range map[uint64]bool{xlayerDevnetChainID: true, xlayerTestnetChainID: true, xlayerMainnetChainID: false} {
			statedb := newXLayerTestState(t)
			xlayerSeedRecord(statedb, &xlayerNewConfigSlots, xlayerTestRecord{flags: xlayerTestFlags(3, 7), effectiveBlock: 1})
			config := load(statedb, chainID, &zero, 1)
			if config.snapshot.flags.Uint64() != xlayerLegacyFlags(chainID) || config.mlDSA != wantPQ || config.slhDSA != wantPQ || config.err != nil {
				t.Errorf("chain %d: got %+v", chainID, config)
			}
		}
	})

	t.Run("mainnet_baseline_enables_gasless_and_blacklist", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		xlayerSeedRecord(statedb, &xlayerOldConfigSlots, xlayerTestRecord{flags: 0x07, effectiveBlock: 101})
		config := load(statedb, xlayerMainnetChainID, &zero, 101)
		if config.snapshot.flags.Uint64() != 0x07 || config.mlDSA || config.slhDSA {
			t.Errorf("got %+v", config)
		}
	})

	t.Run("non_xlayer_chain_ignores_config_storage", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		xlayerSeedRecord(statedb, &xlayerNewConfigSlots, xlayerTestRecord{flags: xlayerTestFlags(0, 3), effectiveBlock: 1})
		config := load(statedb, 10, &zero, 1)
		if !config.snapshot.flags.IsZero() || !config.snapshot.isEmpty() || config.mlDSA || config.err != nil {
			t.Errorf("got %+v", config)
		}
	})

	t.Run("malformed_config_storage_is_fatal", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		statedb.SetState(XLayerConfigAddress, xlayerNewConfigSlots.wordCount.Bytes32(), common.HexToHash("0x01"))
		statedb.SetState(XLayerConfigAddress, xlayerNewConfigSlots.dataSlot(0), common.HexToHash("0x07"))
		if config := load(statedb, xlayerDevnetChainID, &zero, 1); !errors.Is(config.err, ErrXLayerConfigUnreadable) {
			t.Errorf("got %v", config.err)
		}
	})

	t.Run("policy_features_need_a_policy_contract", func(t *testing.T) {
		address := common.HexToAddress("0x5555555555555555555555555555555555555555")
		policy := common.BytesToHash(address.Bytes())
		// Only the low 20 bytes name the contract, so this value is the zero address.
		var highBytesOnly common.Hash
		highBytesOnly[0] = 0xff
		policies := func(config *xlayerBlockConfig) [3]common.Address {
			var ecrecover common.Address
			if config.ecrecover != nil {
				ecrecover = config.ecrecover.policy
			}
			return [3]common.Address{config.eoaSignPolicy, config.authorityGuardPolicy, ecrecover}
		}
		for _, tt := range []struct {
			name   string
			flags  uint64
			bit    uint64
			values []common.Hash
			want   [3]common.Address
		}{
			{"eoa_sign_policy", xlayerTestFlags(0, 5), xlayerFeatureEOASignPolicy, []common.Hash{policy}, [3]common.Address{address}},
			{"eip7702_authority_guard", xlayerTestFlags(0, 6), xlayerFeatureEIP7702AuthorityGuard, []common.Hash{policy}, [3]common.Address{1: address}},
			{"ecrecover_policy", xlayerTestFlags(0, 7), xlayerFeatureEcrecoverPolicy, []common.Hash{policy}, [3]common.Address{2: address}},
			{"no_values", xlayerTestFlags(0, 5), xlayerFeatureEOASignPolicy, nil, [3]common.Address{}},
			{"zero_address", xlayerTestFlags(0, 7), xlayerFeatureEcrecoverPolicy, []common.Hash{highBytesOnly}, [3]common.Address{}},
			{"bit_clear", xlayerTestFlags(0), xlayerFeatureEOASignPolicy, []common.Hash{policy}, [3]common.Address{}},
		} {
			statedb := newXLayerTestState(t)
			xlayerSeedRecord(statedb, &xlayerNewConfigSlots, xlayerTestRecord{
				flags:          tt.flags,
				configs:        []xlayerFeatureConfig{{id: tt.bit, values: tt.values}},
				effectiveBlock: 1,
			})
			evm := newXLayerTestEVM(statedb, xlayerV2ChainConfig(xlayerTestnetChainID, &zero), 1)
			if err := evm.XLayerConfigErr(); err != nil {
				t.Errorf("%s: got error %v", tt.name, err)
			}
			if got := policies(evm.xlayerConfig); got != tt.want {
				t.Errorf("%s: got policies %v, want %v", tt.name, got, tt.want)
			}
		}
	})
}

func TestXLayerConfigV2Precompile(t *testing.T) {
	zero := uint64(0)
	devnet := xlayerV2ChainConfig(xlayerDevnetChainID, &zero)
	alias := xlayerAuthorizedConfigCaller(xlayerDevnetChainID)
	const gas = uint64(5_000_000)
	getConfig := xlayerTestPack(t, "getConfig")
	getPendingConfig := xlayerTestPack(t, "getPendingConfig")
	featureEnabled := func(bit *big.Int) []byte { return xlayerTestPack(t, "getFeatureEnabled", bit) }
	setConfig := func(flags uint64, configs []xlayerFeatureConfig, effectiveBlock uint64) []byte {
		return xlayerSetConfigData(t, new(big.Int).SetUint64(flags), configs, effectiveBlock)
	}
	staticCall := func(evm *EVM, data []byte) ([]byte, error) {
		output, _, err := evm.StaticCall(common.Address{}, XLayerConfigAddress, data, gas)
		return output, err
	}

	t.Run("empty_state_returns_chain_defaults", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		output, err := staticCall(evm, getConfig)
		// Known answer: flags 0x1e, offset 0x60, effective block 0, no configs.
		xlayerExpectOutput(t, output, err, xlayerConfigWords(0x1e, 0x60, 0, 0))
		output, err = staticCall(evm, getPendingConfig)
		xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getPendingConfig", xlayerTestRecord{}))
		output, err = staticCall(evm, featureEnabled(big.NewInt(xlayerFeatureConfigEnabled)))
		xlayerExpectOutput(t, output, err, xlayerConfigWords(0, 0x40, 0))
		output, err = staticCall(evm, featureEnabled(big.NewInt(xlayerFeatureMLDSA)))
		xlayerExpectOutput(t, output, err, xlayerConfigWords(1, 0x40, 0))
	})

	t.Run("feature_enabled_out_of_range_bits", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		for _, bit := range []*big.Int{big.NewInt(8), big.NewInt(255), new(big.Int).Lsh(big.NewInt(1), 64), abi.MaxUint256} {
			output, err := staticCall(evm, featureEnabled(bit))
			xlayerExpectOutput(t, output, err, xlayerConfigWords(0, 0x40, 0))
		}
		output, err := staticCall(evm, xlayerGetFeatureEnabledSelector[:])
		xlayerExpectRevert(t, output, err, "invalid calldata")
	})

	t.Run("only_the_aliased_system_config_can_set_config", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		// The unaliased L1 address is not trusted on L2.
		for _, caller := range []common.Address{xlayerDevnetSystemConfig, common.BytesToAddress(bytes.Repeat([]byte{1}, 20))} {
			output, _, err := xlayerCall(evm, caller, setConfig(1, nil, 110), gas)
			xlayerExpectRevert(t, output, err, "caller is not XLayerSystemConfig alias")
		}
		output, _, err := xlayerCall(evm, alias, setConfig(1, nil, 110), gas)
		xlayerExpectOutput(t, output, err, nil)

		output, err = staticCall(evm, xlayerTestPack(t, "authorizedCaller"))
		xlayerExpectOutput(t, output, err, common.LeftPadBytes(alias.Bytes(), 32))
	})

	t.Run("unconfigured_networks_reject_updates", func(t *testing.T) {
		for _, chainID := range []uint64{1, 10} {
			evm := newXLayerTestEVM(newXLayerTestState(t), xlayerV2ChainConfig(chainID, &zero), 100)
			output, _, err := xlayerCall(evm, alias, setConfig(1, nil, 110), gas)
			xlayerExpectRevert(t, output, err, "system config not configured")
			output, err = staticCall(evm, xlayerTestPack(t, "authorizedCaller"))
			xlayerExpectOutput(t, output, err, make([]byte, 32))
		}
	})

	t.Run("configured_testnet_and_mainnet_accept_their_l1_alias", func(t *testing.T) {
		for _, chainID := range []uint64{xlayerTestnetChainID, xlayerMainnetChainID} {
			evm := newXLayerTestEVM(newXLayerTestState(t), xlayerV2ChainConfig(chainID, &zero), 100)
			caller := common.HexToAddress("0x4c95de1aa65538b797008b661e2ba7fe5329c2a7")
			output, _, err := xlayerCall(evm, caller, setConfig(1, nil, 110), gas)
			xlayerExpectOutput(t, output, err, nil)
		}
	})

	t.Run("invalid_updates_revert_without_writing_state", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		evm := newXLayerTestEVM(statedb, devnet, 100)
		maxID := xlayerTestPack(t, "setConfig", big.NewInt(1), []xlayerTestFeatureConfig{{Id: abi.MaxUint256}}, big.NewInt(110))
		for _, tt := range []struct {
			data   []byte
			reason string
		}{
			{setConfig(1, nil, 0), "effective block is zero"},
			{setConfig(1, nil, 100), "effective block must be after current block"},
			{setConfig(1, nil, 99), "effective block must be after current block"},
			{setConfig(1, []xlayerFeatureConfig{{id: xlayerMaxFeatureID + 1}}, 110), "feature id is out of range"},
			{maxID, "feature id is out of range"},
			{setConfig(1, []xlayerFeatureConfig{{id: 5}, {id: 5}}, 110), "duplicate feature id"},
			{setConfig(1, []xlayerFeatureConfig{{id: 5, values: make([]common.Hash, xlayerMaxFeatureValues+1)}}, 110), "too many feature values"},
			{xlayerSetConfigData(t, new(big.Int).Lsh(big.NewInt(1), xlayerMaxFeatureID+1), nil, 110), "feature id is out of range"},
		} {
			output, used, err := xlayerCall(evm, alias, tt.data, gas)
			xlayerExpectRevert(t, output, err, tt.reason)
			if used != xlayerConfigSetConfigGas {
				t.Errorf("%s: used %d gas", tt.reason, used)
			}
		}
		statedb.Finalise(true)
		if state := xlayerReadState(t, statedb); !state.old.isEmpty() || !state.new.isEmpty() {
			t.Errorf("state changed: %+v", state)
		}
		if statedb.Exist(XLayerConfigAddress) {
			t.Error("rejected updates must not leave the precompile account behind")
		}
	})

	t.Run("feature_id_conversion_comes_before_block_checks", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		data := xlayerTestPack(t, "setConfig", big.NewInt(1), []xlayerTestFeatureConfig{{Id: new(big.Int).Lsh(big.NewInt(1), 64)}}, big.NewInt(0))
		output, _, err := xlayerCall(evm, alias, data, gas)
		xlayerExpectRevert(t, output, err, "feature id is out of range")
		output, _, err = xlayerCall(evm, alias, setConfig(1, []xlayerFeatureConfig{{id: xlayerMaxFeatureID + 1}}, 0), gas)
		xlayerExpectRevert(t, output, err, "effective block is zero")
	})

	t.Run("supports_all_current_feature_ids", func(t *testing.T) {
		var configs []xlayerFeatureConfig
		for id := uint64(0); id <= xlayerMaxFeatureID; id++ {
			configs = append(configs, xlayerFeatureConfig{id: id, values: []common.Hash{common.BytesToHash(bytes.Repeat([]byte{byte(id)}, 32))}})
		}
		flags := xlayerTestFlags(0, 1, 2, 3, 4, 5, 6, 7, 8, 63) // 8 and 63 have no effect
		statedb := newXLayerTestState(t)
		xlayerCommitSetConfig(t, statedb, devnet, 100, flags, configs, 110)
		evm := newXLayerTestEVM(statedb, devnet, 110)
		output, err := staticCall(evm, getConfig)
		xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getConfig", xlayerTestRecord{flags: flags, configs: configs, effectiveBlock: 110}))
		output, err = staticCall(evm, featureEnabled(big.NewInt(8)))
		xlayerExpectOutput(t, output, err, xlayerTestOutput(t, "getFeatureEnabled", true, xlayerABIConfigs(configs)[8].ConfigValues))
		// Bits 5 to 7 carry policy contracts, which run in this block.
		if err := evm.XLayerConfigErr(); err != nil {
			t.Errorf("got error %v", err)
		}
	})

	t.Run("static_and_delegated_mutations_revert", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		data := setConfig(1, nil, 110)
		output, used, err := evm.StaticCall(alias, XLayerConfigAddress, data, gas)
		xlayerExpectRevert(t, output, err, "state-changing call in static context")
		if gas-used != xlayerConfigSetConfigGas {
			t.Errorf("static: used %d gas", gas-used)
		}
		for name, call := range map[string]func() ([]byte, uint64, error){
			"delegatecall": func() ([]byte, uint64, error) {
				return evm.DelegateCall(alias, alias, XLayerConfigAddress, data, gas, new(uint256.Int))
			},
			"callcode": func() ([]byte, uint64, error) {
				return evm.CallCode(alias, XLayerConfigAddress, data, gas, new(uint256.Int))
			},
		} {
			output, remaining, err := call()
			xlayerExpectRevert(t, output, err, "delegatecall/callcode not allowed")
			if gas-remaining != xlayerConfigBaseGas {
				t.Errorf("%s: used %d gas", name, gas-remaining)
			}
		}
	})

	t.Run("invalid_calldata_reverts_without_aborting_the_transaction", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		for _, tt := range []struct {
			data []byte
			gas  uint64
		}{
			{[]byte{0xde, 0xad, 0xbe, 0xef}, xlayerConfigBaseGas},
			{nil, xlayerConfigBaseGas},
			{[]byte{0xbc, 0x2d, 0xc9}, xlayerConfigBaseGas},
			{xlayerSetConfigSelector[:], xlayerConfigSetConfigGas},
			// An offset whose value does not fit in 64 bits.
			{append(append(xlayerSetConfigSelector[:], xlayerConfigWords(1)...), append(bytes.Repeat([]byte{0xff}, 32), xlayerConfigWords(110)...)...), xlayerConfigSetConfigGas},
		} {
			output, used, err := xlayerCall(evm, alias, tt.data, gas)
			xlayerExpectRevert(t, output, err, "invalid calldata")
			if used != tt.gas {
				t.Errorf("input %x: used %d gas, want %d", tt.data, used, tt.gas)
			}
		}
		// Trailing data after the arguments is ignored.
		output, err := staticCall(evm, append(getConfig, 0x01))
		xlayerExpectOutput(t, output, err, xlayerConfigWords(0x1e, 0x60, 0, 0))
	})

	t.Run("interface_calls_charge_fixed_gas", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		for _, tt := range []struct {
			caller common.Address
			data   []byte
			gas    uint64
		}{
			{common.Address{}, xlayerTestPack(t, "authorizedCaller"), xlayerConfigAuthorizedCallerGas},
			{common.Address{}, getConfig, xlayerConfigGetConfigGas},
			{common.Address{}, featureEnabled(big.NewInt(3)), xlayerConfigFeatureEnabledGas},
			{common.Address{}, getPendingConfig, xlayerConfigPendingConfigGas},
			{common.BytesToAddress([]byte{1}), setConfig(1, nil, 110), xlayerConfigSetConfigGas},
		} {
			_, used, _ := xlayerCall(evm, tt.caller, tt.data, gas)
			if used != tt.gas {
				t.Errorf("input %x: used %d gas, want %d", tt.data[:4], used, tt.gas)
			}
		}
		if got := []uint64{xlayerConfigBaseGas, xlayerConfigFeatureEnabledGas, xlayerConfigGetConfigGas, xlayerConfigPendingConfigGas, xlayerConfigSetConfigGas}; got[0] != 100 || got[1] != 1_000 || got[2] != 10_000 || got[3] != 50_000 || got[4] != 500_000 {
			t.Errorf("gas table: %v", got)
		}
	})

	t.Run("fixed_interface_gas_honors_gas_limit", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), devnet, 100)
		_, remaining, err := evm.StaticCall(common.Address{}, XLayerConfigAddress, getPendingConfig, xlayerConfigPendingConfigGas-1)
		if !errors.Is(err, ErrOutOfGas) || remaining != 0 {
			t.Errorf("got remaining %d err %v", remaining, err)
		}
		_, remaining, err = evm.DelegateCall(alias, alias, XLayerConfigAddress, getConfig, xlayerConfigBaseGas-1, new(uint256.Int))
		if !errors.Is(err, ErrOutOfGas) || remaining != 0 {
			t.Errorf("delegatecall: got remaining %d err %v", remaining, err)
		}
	})

	t.Run("first_update_writes_storage_and_bumps_the_nonce", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		policy := common.HexToHash("0x55")
		xlayerCommitSetConfig(t, statedb, xlayerV2ChainConfig(xlayerTestnetChainID, &zero), 100,
			xlayerTestFlags(0, 3), []xlayerFeatureConfig{{id: 3, values: []common.Hash{policy}}}, 110)
		if nonce := statedb.GetNonce(XLayerConfigAddress); nonce != 1 {
			t.Errorf("nonce: got %d, want 1", nonce)
		}
		for slot, want := range map[string]string{
			"0xc5459c34115197fe767f6d31c0755a95fafced6f8f849a06f7c27778f3bd124d": "0x1f", // old flags: testnet baseline
			"0xc5459c34115197fe767f6d31c0755a95fafced6f8f849a06f7c27778f3bd124e": "0x65", // old effective block 101
			"0xc5459c34115197fe767f6d31c0755a95fafced6f8f849a06f7c27778f3bd124f": "0x00", // old word count
			"0x4e4d4af671dee36e5404c5415afcc571e7f77a9b7cdeef54de3fb70ef2b642d8": "0x09", // new flags
			"0x4e4d4af671dee36e5404c5415afcc571e7f77a9b7cdeef54de3fb70ef2b642d9": "0x6e", // new effective block 110
			"0x4e4d4af671dee36e5404c5415afcc571e7f77a9b7cdeef54de3fb70ef2b642da": "0x07", // new word count
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac2e": "0x20",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac2f": "0x01",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac30": "0x20",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac31": "0x03",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac32": "0x40",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac33": "0x01",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac34": "0x55",
			"0x8c4c18f740ed86a38f0e497e96094805c69d16d3e93b33c3a77b29722f6aac35": "0x00",
		} {
			if got := statedb.GetState(XLayerConfigAddress, common.HexToHash(slot)); got != common.HexToHash(want) {
				t.Errorf("slot %s: got %v, want %s", slot, got, want)
			}
		}
		// A second update does not bump the nonce again.
		xlayerCommitSetConfig(t, statedb, xlayerV2ChainConfig(xlayerTestnetChainID, &zero), 105, 1, nil, 120)
		if nonce := statedb.GetNonce(XLayerConfigAddress); nonce != 1 {
			t.Errorf("nonce after second update: got %d, want 1", nonce)
		}
	})

	t.Run("timeline_follows_effective_blocks", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		policy := common.BytesToHash(bytes.Repeat([]byte{0x55}, 20))
		c1 := xlayerTestRecord{flags: xlayerTestFlags(0, 5), configs: []xlayerFeatureConfig{{id: 5, values: []common.Hash{policy}}}, effectiveBlock: 110}
		xlayerCommitSetConfig(t, statedb, devnet, 100, c1.flags, c1.configs, c1.effectiveBlock)

		// The block that carries the first update uses the legacy flags;
		// getPendingConfig already sees the update.
		evm := newXLayerTestEVM(statedb, devnet, 100)
		output, err := staticCall(evm, getConfig)
		xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getConfig", xlayerTestRecord{flags: 0x1e}))
		output, err = staticCall(evm, getPendingConfig)
		xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getPendingConfig", c1))

		for _, block := range []uint64{101, 109} {
			output, err := staticCall(newXLayerTestEVM(statedb, devnet, block), getConfig)
			xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getConfig", xlayerTestRecord{flags: 0x1f, effectiveBlock: 101}))
		}

		evm = newXLayerTestEVM(statedb, devnet, 110)
		output, err = staticCall(evm, getConfig)
		// Known answer: flags 0x21, offset 0x60, effective block 110, one config {5, [policy]}.
		want := append(xlayerConfigWords(0x21, 0x60, 110, 1, 0x20, 5, 0x40, 1), policy[:]...)
		xlayerExpectOutput(t, output, err, want)
		output, err = staticCall(evm, getPendingConfig)
		xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getPendingConfig", xlayerTestRecord{}))
		output, err = staticCall(evm, featureEnabled(big.NewInt(xlayerFeatureEOASignPolicy)))
		xlayerExpectOutput(t, output, err, append(xlayerConfigWords(1, 0x40, 1), policy[:]...))

		// C1 is effective at 115, so the next update promotes it to oldConfig.
		c2 := xlayerTestRecord{flags: xlayerTestFlags(0, 3), effectiveBlock: 120}
		xlayerCommitSetConfig(t, statedb, devnet, 115, c2.flags, nil, c2.effectiveBlock)
		state := xlayerReadState(t, statedb)
		if state.old.effectiveBlock.Uint64() != 110 || state.new.effectiveBlock.Uint64() != 120 {
			t.Fatalf("got %+v", state)
		}
		for _, block := range []uint64{115, 119} {
			output, err := staticCall(newXLayerTestEVM(statedb, devnet, block), getConfig)
			xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getConfig", c1))
		}
		output, err = staticCall(newXLayerTestEVM(statedb, devnet, 120), getConfig)
		xlayerExpectOutput(t, output, err, xlayerRecordOutput(t, "getConfig", c2))
	})

	t.Run("pending_update_overwrites_new_config", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		xlayerCommitSetConfig(t, statedb, devnet, 100, 1, nil, 110)
		xlayerCommitSetConfig(t, statedb, devnet, 105, 0b11, nil, 108)
		state := xlayerReadState(t, statedb)
		if state.old.flags.Uint64() != 0x1f || state.old.effectiveBlock.Uint64() != 101 || state.new.flags.Uint64() != 0b11 || state.new.effectiveBlock.Uint64() != 108 {
			t.Errorf("got %+v", state)
		}
	})

	t.Run("shorter_update_clears_stale_config_words", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		values := []common.Hash{common.BytesToHash(bytes.Repeat([]byte{1}, 32)), common.BytesToHash(bytes.Repeat([]byte{1}, 32)), common.BytesToHash(bytes.Repeat([]byte{1}, 32)), common.BytesToHash(bytes.Repeat([]byte{1}, 32))}
		xlayerCommitSetConfig(t, statedb, devnet, 100, 1, []xlayerFeatureConfig{{id: 5, values: values}}, 110)
		xlayerCommitSetConfig(t, statedb, devnet, 105, 1, nil, 108)
		if got := statedb.GetState(XLayerConfigAddress, xlayerNewConfigSlots.wordCount.Bytes32()); got != (common.Hash{}) {
			t.Errorf("word count: got %v", got)
		}
		for i := uint64(0); i < 12; i++ {
			if got := statedb.GetState(XLayerConfigAddress, xlayerNewConfigSlots.dataSlot(i)); got != (common.Hash{}) {
				t.Errorf("word %d: got %v", i, got)
			}
		}
	})

	t.Run("same_block_evms_share_one_snapshot", func(t *testing.T) {
		statedb := newXLayerTestState(t)
		xlayerCommitSetConfig(t, statedb, devnet, 100, 1, nil, 110)
		xlayerCommitSetConfig(t, statedb, devnet, 105, 0b11, nil, 108)
		before := newXLayerTestEVM(statedb, devnet, 106).xlayerConfig.snapshot
		xlayerCommitSetConfig(t, statedb, devnet, 106, 0b111, nil, 107)
		after := newXLayerTestEVM(statedb, devnet, 106).xlayerConfig.snapshot
		if !before.equal(&after) || before.flags.Uint64() != 0x1f {
			t.Errorf("before %+v, after %+v", before, after)
		}
	})
}

func TestXLayerConfigV2Gate(t *testing.T) {
	zero := uint64(0)
	caller := common.BytesToAddress([]byte("caller"))
	const gas = uint64(1_000_000)

	t.Run("before_activation_keeps_the_previous_precompile", func(t *testing.T) {
		later := uint64(xlayerTestTime + 1)
		for _, v2Time := range []*uint64{nil, &later} {
			config := xlayerV2ChainConfig(xlayerTestnetChainID, &zero)
			config.XLayerConfigV2Time = v2Time
			statedb := newXLayerTestState(t)
			// Unreadable records do not matter before the activation.
			statedb.SetState(XLayerConfigAddress, xlayerNewConfigSlots.flags.Bytes32(), common.Hash{0x80})
			evm := newXLayerTestEVM(statedb, config, 100)
			if evm.xlayerConfig != nil || evm.XLayerConfigErr() != nil {
				t.Fatalf("v2 time %v: config loaded", v2Time)
			}
			if _, ok := evm.precompiles[XLayerConfigAddress].(*xlayerConfig); !ok {
				t.Fatalf("v2 time %v: got %T", v2Time, evm.precompiles[XLayerConfigAddress])
			}
			output, _, err := evm.Call(caller, XLayerConfigAddress, xlayerSelector("owner()"), gas, new(uint256.Int))
			xlayerExpectOutput(t, output, err, make([]byte, 32))
			output, _, err = evm.Call(caller, XLayerConfigAddress, xlayerSetConfigData(t, big.NewInt(1), nil, 110), gas, new(uint256.Int))
			xlayerExpectRevert(t, output, err, "invalid calldata")
			if got, want := evm.ActivePrecompiles(evm.chainRules), ActivePrecompiles(evm.chainRules); len(got) != len(want) {
				t.Errorf("v2 time %v: active precompiles differ", v2Time)
			}
		}
	})

	t.Run("after_activation_uses_v2", func(t *testing.T) {
		evm := newXLayerTestEVM(newXLayerTestState(t), xlayerV2ChainConfig(xlayerTestnetChainID, &zero), 100)
		if _, ok := evm.precompiles[XLayerConfigAddress].(*xlayerConfigV2); !ok {
			t.Fatalf("got %T", evm.precompiles[XLayerConfigAddress])
		}
		output, _, err := evm.Call(caller, XLayerConfigAddress, xlayerSelector("owner()"), gas, new(uint256.Int))
		xlayerExpectRevert(t, output, err, "invalid calldata")
	})

	t.Run("precompile_sets", func(t *testing.T) {
		addresses := []common.Address{XLayerConfigAddress, XLayerMLDSAAddress, XLayerSLHDSAAddress}
		for _, tt := range []struct {
			name  string
			rules params.Rules
			want  PrecompiledContract
		}{
			{"jovian", params.Rules{IsOptimismJovian: true}, nil},
			{"pq_jovian", params.Rules{IsOptimismJovian: true, IsXLayerPQ: true}, &xlayerConfig{}},
			{"v2_jovian", params.Rules{IsOptimismJovian: true, IsXLayerConfigV2: true}, &xlayerConfigV2{}},
			{"v2_pq_karst", params.Rules{IsOptimismJovian: true, IsOsaka: true, IsXLayerPQ: true, IsXLayerConfigV2: true}, &xlayerConfigV2{}},
		} {
			contracts := activePrecompiledContracts(tt.rules)
			listed := make(map[common.Address]bool)
			for _, address := range ActivePrecompiles(tt.rules) {
				listed[address] = true
			}
			if len(listed) != len(contracts) {
				t.Errorf("%s: %d listed, %d contracts", tt.name, len(listed), len(contracts))
			}
			for _, address := range addresses {
				_, ok := contracts[address]
				if ok != (tt.want != nil) || listed[address] != ok {
					t.Errorf("%s: %v active=%v listed=%v", tt.name, address, ok, listed[address])
				}
			}
			if tt.want != nil && fmt.Sprintf("%T", contracts[XLayerConfigAddress]) != fmt.Sprintf("%T", tt.want) {
				t.Errorf("%s: config precompile %T", tt.name, contracts[XLayerConfigAddress])
			}
		}
	})
}

func TestXLayerConfigV2PQSelection(t *testing.T) {
	zero := uint64(0)
	later := uint64(xlayerTestTime + 1)
	caller := common.BytesToAddress([]byte("caller"))
	for _, tt := range []struct {
		name          string
		chainID       uint64
		pqTime        *uint64
		record        *xlayerTestRecord
		mlDSA, slhDSA bool
	}{
		{"testnet_legacy", xlayerTestnetChainID, &zero, nil, true, true},
		{"testnet_legacy_before_pq_time", xlayerTestnetChainID, &later, nil, false, false},
		{"mainnet_legacy", xlayerMainnetChainID, &zero, nil, false, false},
		{"explicit_ml_dsa_only", xlayerTestnetChainID, &later, &xlayerTestRecord{flags: xlayerTestFlags(0, 3), effectiveBlock: 1}, true, false},
		{"explicit_slh_dsa_on_mainnet", xlayerMainnetChainID, &zero, &xlayerTestRecord{flags: xlayerTestFlags(0, 4), effectiveBlock: 1}, false, true},
		{"explicit_none", xlayerTestnetChainID, &zero, &xlayerTestRecord{flags: xlayerTestFlags(0), effectiveBlock: 1}, false, false},
		{"switch_off_is_legacy", xlayerTestnetChainID, &zero, &xlayerTestRecord{flags: xlayerTestFlags(1, 2), effectiveBlock: 1}, true, true},
		{"record_not_yet_effective", xlayerTestnetChainID, &zero, &xlayerTestRecord{flags: xlayerTestFlags(0), effectiveBlock: 101}, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newXLayerTestState(t)
			if tt.record != nil {
				xlayerSeedRecord(statedb, &xlayerNewConfigSlots, *tt.record)
			}
			evm := newXLayerTestEVM(statedb, xlayerV2ChainConfig(tt.chainID, tt.pqTime), 100)
			warm := make(map[common.Address]bool)
			for _, address := range evm.ActivePrecompiles(evm.chainRules) {
				warm[address] = true
			}
			for address, want := range map[common.Address]bool{XLayerMLDSAAddress: tt.mlDSA, XLayerSLHDSAAddress: tt.slhDSA, XLayerConfigAddress: true} {
				if _, ok := evm.precompile(address); ok != want {
					t.Errorf("%v: precompile=%v, want %v", address, ok, want)
				}
				if warm[address] != want {
					t.Errorf("%v: warm=%v, want %v", address, warm[address], want)
				}
			}
			// A disabled precompile address is an empty account.
			output, remaining, err := evm.Call(caller, XLayerMLDSAAddress, make([]byte, xlayerMLDSAMinInputLen), 100_000, new(uint256.Int))
			if tt.mlDSA {
				xlayerExpectOutput(t, output, err, xlayerVerifyOutput(false))
			} else if err != nil || output != nil || remaining != 100_000 {
				t.Errorf("disabled ML-DSA: got %x %d %v", output, remaining, err)
			}
		})
	}
}

// The EOA policy vectors follow okx/optimism rust/op-revm/src/xlayer_eoa_policy.rs
// and rust/alloy-op-evm/src/xlayer_eoa_policy_tests.rs.
var (
	// xlayerTestEcrecoverInput is ecrecover input that recovers xlayerTestSigner.
	xlayerTestEcrecoverInput = common.FromHex("0x" +
		"0000000000000000000000000000000000000000000000000000000000000001" +
		"000000000000000000000000000000000000000000000000000000000000001b" +
		"a3eb8a3051b84c92c81278bac5dc78fd5e2ac6a81052422e66857cce4f8db5ed" +
		"1fb707adf6fffd4da49a83cd6b99708ef135fda19abb51a38afc6c8aa7d03216")
	xlayerTestSigner = common.HexToAddress("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")
	// xlayerTestPolicy is the policy contract of the X Layer testnet record.
	xlayerTestPolicy       = common.HexToAddress("0x97cfa1f04861fec1d3093caae908261fbe4e61ae")
	xlayerEcrecoverAddress = common.BytesToAddress([]byte{0x01})
)

// AI-DEV-TEST: written by an agent, not reviewed by a human.
func TestXLayerPolicyKeys(t *testing.T) {
	if got, want := xlayerEOASignDisabledKey(xlayerTestSigner), common.HexToHash("0x02850c7d634388c98f40e35ca895220db19039290481b23c4787c81fff5e70d0"); got != want {
		t.Errorf("EOA sign disabled key: got %v, want %v", got, want)
	}
	if got, want := xlayerEcrecoverTxKey(xlayerTestSigner), common.HexToHash("0xa1fbf6952eac2b862f19b6e84882482dc7f3235425934ac0907de2a2b26ff0cc"); got != want {
		t.Errorf("ecrecover tx key: got %v, want %v", got, want)
	}
}

// AI-DEV-TEST: written by an agent, not reviewed by a human.
func TestXLayerEcrecoverPolicy(t *testing.T) {
	const gas = 10_000
	var (
		zero      = uint64(0)
		config    = xlayerV2ChainConfig(xlayerTestnetChainID, &zero)
		caller    = common.BytesToAddress([]byte("verifier"))
		other     = common.BytesToAddress([]byte("other verifier"))
		signerKey = xlayerEOASignDisabledKey(xlayerTestSigner)
		recovered = common.LeftPadBytes(xlayerTestSigner.Bytes(), 32)
		one       = common.HexToHash("0x01")
		policy    = []common.Hash{common.BytesToHash(xlayerTestPolicy.Bytes())}
	)
	// newEVM seeds an effective record whose bits are the IDs of configs, and
	// the storage of the policy contract.
	newEVM := func(t *testing.T, configs []xlayerFeatureConfig, storage map[common.Hash]common.Hash) (*state.StateDB, *EVM) {
		statedb := newXLayerTestState(t)
		flags := xlayerTestFlags(0)
		for _, c := range configs {
			flags |= xlayerTestFlags(c.id)
		}
		xlayerSeedRecord(statedb, &xlayerNewConfigSlots, xlayerTestRecord{flags: flags, configs: configs, effectiveBlock: 1})
		for slot, value := range storage {
			statedb.SetState(xlayerTestPolicy, slot, value)
		}
		evm := newXLayerTestEVM(statedb, config, 1)
		if err := evm.XLayerConfigErr(); err != nil {
			t.Fatalf("config: %v", err)
		}
		return statedb, evm
	}
	bit7 := []xlayerFeatureConfig{{id: xlayerFeatureEcrecoverPolicy, values: policy}}
	// result is the outcome of one call to ecrecover.
	type result struct {
		output []byte
		used   uint64
		err    error
	}
	call := func(evm *EVM, input []byte, gas uint64) result {
		output, remaining, err := evm.Call(caller, xlayerEcrecoverAddress, input, gas, new(uint256.Int))
		return result{output, gas - remaining, err}
	}
	expectRecovered := func(t *testing.T, r result) {
		t.Helper()
		if r.err != nil || !bytes.Equal(r.output, recovered) || r.used != params.EcrecoverGas {
			t.Fatalf("got output %x, gas %d, err %v; want the signer and %d gas", r.output, r.used, r.err, params.EcrecoverGas)
		}
	}
	expectReverted := func(t *testing.T, r result) {
		t.Helper()
		if !errors.Is(r.err, ErrExecutionReverted) || len(r.output) != 0 || r.used != params.EcrecoverGas {
			t.Fatalf("got output %x, gas %d, err %v; want an empty revert after %d gas", r.output, r.used, r.err, params.EcrecoverGas)
		}
	}
	warm := func(statedb *state.StateDB, slot common.Hash) (bool, bool) {
		return statedb.SlotInAccessList(xlayerTestPolicy, slot)
	}

	t.Run("switch_off_matches_stock_ecrecover_and_warms_the_switch", func(t *testing.T) {
		stockState, stock := newEVM(t, nil, map[common.Hash]common.Hash{signerKey: one})
		stockResult := call(stock, xlayerTestEcrecoverInput, gas)
		expectRecovered(t, stockResult)
		if stockState.AddressInAccessList(xlayerTestPolicy) {
			t.Fatal("stock ecrecover warmed the policy contract")
		}

		statedb, evm := newEVM(t, bit7, map[common.Hash]common.Hash{signerKey: one})
		policyResult := call(evm, xlayerTestEcrecoverInput, gas)
		expectRecovered(t, policyResult)
		if !bytes.Equal(policyResult.output, stockResult.output) || policyResult.used != stockResult.used {
			t.Errorf("policy ecrecover %+v differs from stock %+v", policyResult, stockResult)
		}
		if account, slot := warm(statedb, xlayerPolicyEnabledSlot); !account || !slot {
			t.Errorf("policy switch: account warm %v, slot warm %v", account, slot)
		}
		if _, slot := warm(statedb, signerKey); slot {
			t.Error("signer slot read while the policy switch is off")
		}
	})

	t.Run("enabled_signer_is_unchanged", func(t *testing.T) {
		statedb, evm := newEVM(t, bit7, map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: one})
		expectRecovered(t, call(evm, xlayerTestEcrecoverInput, gas))
		if _, slot := warm(statedb, signerKey); !slot {
			t.Error("signer slot not warm")
		}
	})

	t.Run("disabled_signer_reverts_and_undoes_the_warming", func(t *testing.T) {
		// Any non-zero switch value is on for ecrecover.
		for _, value := range []common.Hash{one, common.HexToHash("0x02")} {
			statedb, evm := newEVM(t, bit7, map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: value, signerKey: value})
			expectReverted(t, call(evm, xlayerTestEcrecoverInput, gas))
			if statedb.AddressInAccessList(xlayerTestPolicy) {
				t.Errorf("switch %v: policy contract still warm after the revert", value)
			}
			output, remaining, err := evm.StaticCall(caller, xlayerEcrecoverAddress, xlayerTestEcrecoverInput, gas)
			expectReverted(t, result{output, gas - remaining, err})
		}
	})

	t.Run("transaction_scope_allowance_of_the_caller", func(t *testing.T) {
		storage := map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: one, signerKey: one}
		statedb, evm := newEVM(t, bit7, storage)
		statedb.SetTransientState(xlayerTestPolicy, xlayerEcrecoverTxKey(caller), one)
		expectRecovered(t, call(evm, xlayerTestEcrecoverInput, gas))

		// The allowance of another caller does not apply.
		statedb, evm = newEVM(t, bit7, storage)
		statedb.SetTransientState(xlayerTestPolicy, xlayerEcrecoverTxKey(other), one)
		expectReverted(t, call(evm, xlayerTestEcrecoverInput, gas))
	})

	t.Run("delegatecall_sees_the_caller_of_the_delegating_frame", func(t *testing.T) {
		storage := map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: one, signerKey: one}
		delegate := func(evm *EVM) result {
			output, remaining, err := evm.DelegateCall(caller, other, xlayerEcrecoverAddress, xlayerTestEcrecoverInput, gas, new(uint256.Int))
			return result{output, gas - remaining, err}
		}
		statedb, evm := newEVM(t, bit7, storage)
		statedb.SetTransientState(xlayerTestPolicy, xlayerEcrecoverTxKey(caller), one)
		expectRecovered(t, delegate(evm))

		statedb, evm = newEVM(t, bit7, storage)
		statedb.SetTransientState(xlayerTestPolicy, xlayerEcrecoverTxKey(other), one)
		expectReverted(t, delegate(evm))
	})

	t.Run("failed_recovery_and_out_of_gas_read_nothing", func(t *testing.T) {
		storage := map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: one, signerKey: one}
		statedb, evm := newEVM(t, bit7, storage)
		if r := call(evm, make([]byte, 128), gas); r.err != nil || len(r.output) != 0 || r.used != params.EcrecoverGas {
			t.Errorf("invalid signature: got %+v", r)
		}
		if r := call(evm, xlayerTestEcrecoverInput, params.EcrecoverGas-1); !errors.Is(r.err, ErrOutOfGas) || r.output != nil || r.used != params.EcrecoverGas-1 {
			t.Errorf("out of gas: got %+v", r)
		}
		if statedb.AddressInAccessList(xlayerTestPolicy) {
			t.Error("policy contract warm")
		}
	})

	t.Run("policy_follows_a_moved_ecrecover", func(t *testing.T) {
		_, evm := newEVM(t, bit7, map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: one, signerKey: one})
		moved := common.BytesToAddress([]byte("moved ecrecover"))
		precompiles := maps.Clone(evm.precompiles)
		precompiles[moved] = precompiles[xlayerEcrecoverAddress]
		delete(precompiles, xlayerEcrecoverAddress)
		evm.SetPrecompiles(precompiles)
		output, remaining, err := evm.Call(caller, moved, xlayerTestEcrecoverInput, gas, new(uint256.Int))
		expectReverted(t, result{output, gas - remaining, err})
	})

	t.Run("feature_without_policy_contract_keeps_stock_ecrecover", func(t *testing.T) {
		var highBytesOnly common.Hash
		highBytesOnly[0] = 0xff
		storage := map[common.Hash]common.Hash{xlayerPolicyEnabledSlot: one, signerKey: one}
		for _, values := range [][]common.Hash{nil, {highBytesOnly}} {
			statedb, evm := newEVM(t, []xlayerFeatureConfig{{id: xlayerFeatureEcrecoverPolicy, values: values}}, storage)
			if p, ok := evm.precompile(xlayerEcrecoverAddress); !ok || fmt.Sprintf("%T", p) != "*vm.ecrecover" {
				t.Errorf("values %v: got precompile %T", values, p)
			}
			expectRecovered(t, call(evm, xlayerTestEcrecoverInput, gas))
			if statedb.AddressInAccessList(xlayerTestPolicy) {
				t.Errorf("values %v: policy contract warm", values)
			}
		}
	})
}
