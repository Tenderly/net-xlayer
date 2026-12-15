package core

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/holiman/uint256"
	"github.com/tenderly/net-xlayer/common"
	"github.com/tenderly/net-xlayer/core/state"
	"github.com/tenderly/net-xlayer/core/tracing"
	"github.com/tenderly/net-xlayer/core/types"
	"github.com/tenderly/net-xlayer/core/vm"
	"github.com/tenderly/net-xlayer/crypto"
	"github.com/tenderly/net-xlayer/params"
)

// xlayerConfigSlot returns a storage slot of the XLayerConfig newConfig record:
// keccak256(label) + offset.
func xlayerConfigSlot(label string, offset uint64) common.Hash {
	slot := new(uint256.Int).SetBytes(crypto.Keccak256([]byte(label)))
	return slot.Add(slot, uint256.NewInt(offset)).Bytes32()
}

// xlayerTestnetV2Config returns an X Layer testnet (1952) config with Jovian,
// XLayerPQTime and XLayerConfigV2Time active from genesis.
func xlayerTestnetV2Config() *params.ChainConfig {
	zero := uint64(0)
	config := *params.OptimismTestConfig
	config.ChainID = big.NewInt(1952)
	config.XLayerPQTime = &zero
	config.XLayerConfigV2Time = &zero
	return &config
}

func xlayerTestBlockContext(number uint64) vm.BlockContext {
	return vm.BlockContext{
		CanTransfer: CanTransfer,
		Transfer:    Transfer,
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		BlockNumber: new(big.Int).SetUint64(number),
		Time:        1_000,
		Difficulty:  new(big.Int),
		GasLimit:    30_000_000,
		BaseFee:     big.NewInt(0),
		Random:      &common.Hash{},
		L1CostFunc:  func(types.RollupCostData, uint64) *big.Int { return nil },
		OperatorCostFunc: func(uint64, uint64) *uint256.Int {
			return new(uint256.Int)
		},
	}
}

// xlayerTestWords encodes each value as one 32-byte ABI word.
func xlayerTestWords(values ...uint64) []byte {
	out := make([]byte, 0, 32*len(values))
	for _, value := range values {
		out = append(out, common.BigToHash(new(big.Int).SetUint64(value)).Bytes()...)
	}
	return out
}

func TestXLayerConfigV2Messages(t *testing.T) {
	config := xlayerTestnetV2Config()

	var (
		from = common.HexToAddress("0x1000000000000000000000000000000000000001")
		to   = common.HexToAddress("0x2000000000000000000000000000000000000002")
	)
	newState := func(t *testing.T, newFlags common.Hash) *state.StateDB {
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("statedb: %v", err)
		}
		statedb.SetBalance(from, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 0), newFlags)
		statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 1), common.HexToHash("0x01"))
		return statedb
	}
	apply := func(statedb *state.StateDB, deposit bool) (*ExecutionResult, error) {
		evm := vm.NewEVM(xlayerTestBlockContext(100), statedb, config, vm.Config{})
		msg := &Message{
			From:      from,
			To:        &to,
			Value:     new(big.Int),
			GasLimit:  100_000,
			GasPrice:  new(big.Int),
			GasFeeCap: new(big.Int),
			GasTipCap: new(big.Int),
		}
		if deposit {
			msg.IsDepositTx = true
			msg.Mint = big.NewInt(1)
			msg.SkipNonceChecks = true
		}
		return ApplyMessage(evm, msg, new(GasPool).AddGas(30_000_000))
	}

	t.Run("unreadable_config_stops_every_message", func(t *testing.T) {
		for _, deposit := range []bool{false, true} {
			statedb := newState(t, common.HexToHash("0x100")) // a flag above the highest feature ID
			if _, err := apply(statedb, deposit); !errors.Is(err, vm.ErrXLayerConfigUnreadable) {
				t.Errorf("deposit=%v: got %v", deposit, err)
			}
			if balance := statedb.GetBalance(from); !balance.Eq(uint256.NewInt(1e18)) {
				t.Errorf("deposit=%v: balance changed to %v", deposit, balance)
			}
		}
	})

	t.Run("unsupported_feature_stops_every_message", func(t *testing.T) {
		for _, deposit := range []bool{false, true} {
			// Config enabled and the ecrecover policy with policy contract 0x55..55.
			statedb := newState(t, common.HexToHash("0x81"))
			statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 2), common.HexToHash("0x07"))
			for i, word := range []string{"0x20", "0x01", "0x20", "0x07", "0x40", "0x01", "0x5555555555555555555555555555555555555555"} {
				statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new.configs", uint64(i)), common.HexToHash(word))
			}
			if _, err := apply(statedb, deposit); !errors.Is(err, vm.ErrXLayerFeatureUnsupported) {
				t.Errorf("deposit=%v: got %v", deposit, err)
			}
		}
	})

	t.Run("warm_precompiles_follow_the_config", func(t *testing.T) {
		for _, tt := range []struct {
			flags         string
			mlDSA, slhDSA bool
		}{
			{"0x01", false, false},
			{"0x09", true, false},
			{"0x19", true, true},
		} {
			statedb := newState(t, common.HexToHash(tt.flags))
			if result, err := apply(statedb, false); err != nil || result.Failed() {
				t.Fatalf("flags %s: got %v %v", tt.flags, result, err)
			}
			if !statedb.AddressInAccessList(vm.XLayerConfigAddress) {
				t.Errorf("flags %s: config precompile not warm", tt.flags)
			}
			if statedb.AddressInAccessList(vm.XLayerMLDSAAddress) != tt.mlDSA || statedb.AddressInAccessList(vm.XLayerSLHDSAAddress) != tt.slhDSA {
				t.Errorf("flags %s: warm ML-DSA=%v SLH-DSA=%v", tt.flags, statedb.AddressInAccessList(vm.XLayerMLDSAAddress), statedb.AddressInAccessList(vm.XLayerSLHDSAAddress))
			}
		}
	})
}

// TestXLayerConfigV2SetConfigDeposit sends setConfig as a deposit from the
// aliased testnet XLayerSystemConfig, the way the L1 contract reaches L2.
func TestXLayerConfigV2SetConfigDeposit(t *testing.T) {
	config := xlayerTestnetV2Config()
	var (
		// L1-to-L2 alias of the testnet XLayerSystemConfig 0x3B84de1AA65538B797008B661e2bA7Fe5329B196.
		alias  = common.HexToAddress("0x4c95de1aa65538b797008b661e2ba7fe5329c2a7")
		target = vm.XLayerConfigAddress
		value  = common.HexToHash("0x55")
	)
	const (
		block        = 100
		setConfigGas = 500_000
	)
	// setConfig(0x09, [{id: 3, configValues: [0x55]}], effectiveBlock): the
	// selector, the flags (config enabled and ML-DSA), the array offset, the
	// effective block, then the FeatureConfig[] array.
	setConfig := func(effectiveBlock uint64) []byte {
		data := append(common.FromHex("0xbc2dc9f3"), xlayerTestWords(0x09, 0x60, effectiveBlock, 1, 0x20, 3, 0x40, 1)...)
		return append(data, value[:]...)
	}
	// Intrinsic gas of a call: 21,000 plus 4 per zero and 16 per non-zero calldata byte.
	intrinsic := func(t *testing.T, data []byte) uint64 {
		gas := params.TxGas
		for _, b := range data {
			if b == 0 {
				gas += params.TxDataZeroGas
			} else {
				gas += params.TxDataNonZeroGasEIP2028
			}
		}
		if want, err := IntrinsicGas(data, nil, nil, false, true, true, true); err != nil || gas != want {
			t.Fatalf("intrinsic gas: counted %d, IntrinsicGas %d %v", gas, want, err)
		}
		return gas
	}
	deposit := func(t *testing.T, statedb *state.StateDB, data []byte) *ExecutionResult {
		tx := types.NewTx(&types.DepositTx{
			SourceHash: common.HexToHash("0x01"),
			From:       alias,
			To:         &target,
			Value:      new(big.Int),
			Gas:        1_000_000,
			Data:       data,
		})
		msg, err := TransactionToMessage(tx, types.LatestSigner(config), common.Big0)
		if err != nil {
			t.Fatalf("message: %v", err)
		}
		evm := vm.NewEVM(xlayerTestBlockContext(block), statedb, config, vm.Config{})
		result, err := ApplyMessage(evm, msg, new(GasPool).AddGas(30_000_000))
		if err != nil {
			t.Fatalf("deposit: %v", err)
		}
		statedb.Finalise(true)
		return result
	}
	newState := func(t *testing.T) *state.StateDB {
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("statedb: %v", err)
		}
		return statedb
	}
	// The record words at their upstream slots: old and new headers (flags,
	// effective block, word count) and the ABI words of the new FeatureConfig[].
	slots := map[string]common.Hash{
		"old flags":           xlayerConfigSlot("xlayer.config.v2.old", 0),
		"old effective block": xlayerConfigSlot("xlayer.config.v2.old", 1),
		"old word count":      xlayerConfigSlot("xlayer.config.v2.old", 2),
		"new flags":           xlayerConfigSlot("xlayer.config.v2.new", 0),
		"new effective block": xlayerConfigSlot("xlayer.config.v2.new", 1),
		"new word count":      xlayerConfigSlot("xlayer.config.v2.new", 2),
	}
	for i := uint64(0); i < 8; i++ {
		slots[fmt.Sprintf("new word %d", i)] = xlayerConfigSlot("xlayer.config.v2.new.configs", i)
	}

	t.Run("accepted", func(t *testing.T) {
		statedb := newState(t)
		data := setConfig(110)
		result := deposit(t, statedb, data)
		if result.Failed() || len(result.ReturnData) != 0 {
			t.Fatalf("got err %v, return data %x", result.Err, result.ReturnData)
		}
		if want := intrinsic(t, data) + setConfigGas; result.UsedGas != want {
			t.Errorf("gas used: got %d, want %d", result.UsedGas, want)
		}
		if nonce := statedb.GetNonce(target); nonce != 1 {
			t.Errorf("precompile nonce: got %d, want 1", nonce)
		}
		want := map[string]common.Hash{
			"old flags":           common.HexToHash("0x1f"), // testnet baseline
			"old effective block": common.HexToHash("0x65"), // block + 1
			"new flags":           common.HexToHash("0x09"),
			"new effective block": common.HexToHash("0x6e"), // 110
			"new word count":      common.HexToHash("0x07"),
			"new word 0":          common.HexToHash("0x20"),
			"new word 1":          common.HexToHash("0x01"),
			"new word 2":          common.HexToHash("0x20"),
			"new word 3":          common.HexToHash("0x03"),
			"new word 4":          common.HexToHash("0x40"),
			"new word 5":          common.HexToHash("0x01"),
			"new word 6":          value,
		}
		for name, slot := range slots {
			if got := statedb.GetState(target, slot); got != want[name] {
				t.Errorf("%s: got %v, want %v", name, got, want[name])
			}
		}

		// Each block's EVM selects the record in force at that block.
		baseline := xlayerTestWords(0x1f, 0x60, 101, 0)
		updated := append(xlayerTestWords(0x09, 0x60, 110, 1, 0x20, 3, 0x40, 1), value[:]...)
		for _, tt := range []struct {
			number        uint64
			config        []byte
			mlDSA, slhDSA bool
		}{
			{block, xlayerTestWords(0x1e, 0x60, 0, 0), true, true}, // legacy testnet flags
			{block + 1, baseline, true, true},
			{109, baseline, true, true},
			{110, updated, true, false},
			{200, updated, true, false},
		} {
			evm := vm.NewEVM(xlayerTestBlockContext(tt.number), statedb, config, vm.Config{})
			if err := evm.XLayerConfigErr(); err != nil {
				t.Fatalf("block %d: %v", tt.number, err)
			}
			output, _, err := evm.StaticCall(common.Address{}, target, common.FromHex("0xc3f909d4"), 100_000)
			if err != nil || string(output) != string(tt.config) {
				t.Errorf("block %d: getConfig %x %v, want %x", tt.number, output, err, tt.config)
			}
			active := make(map[common.Address]bool)
			for _, address := range evm.ActivePrecompiles(config.Rules(new(big.Int).SetUint64(tt.number), true, 1_000)) {
				active[address] = true
			}
			if active[vm.XLayerMLDSAAddress] != tt.mlDSA || active[vm.XLayerSLHDSAAddress] != tt.slhDSA {
				t.Errorf("block %d: ML-DSA %v, SLH-DSA %v", tt.number, active[vm.XLayerMLDSAAddress], active[vm.XLayerSLHDSAAddress])
			}
		}
	})

	t.Run("rejected_effective_block", func(t *testing.T) {
		for _, effectiveBlock := range []uint64{block - 1, block} {
			statedb := newState(t)
			data := setConfig(effectiveBlock)
			result := deposit(t, statedb, data)
			if !errors.Is(result.Err, vm.ErrExecutionReverted) || string(result.ReturnData) != "effective block must be after current block" {
				t.Errorf("effective block %d: got err %v, return data %q", effectiveBlock, result.Err, result.ReturnData)
			}
			if want := intrinsic(t, data) + setConfigGas; result.UsedGas != want {
				t.Errorf("effective block %d: gas used %d, want %d", effectiveBlock, result.UsedGas, want)
			}
			if statedb.Exist(target) || statedb.GetNonce(target) != 0 {
				t.Errorf("effective block %d: precompile account changed", effectiveBlock)
			}
			for name, slot := range slots {
				if got := statedb.GetState(target, slot); got != (common.Hash{}) {
					t.Errorf("effective block %d: %s is %v", effectiveBlock, name, got)
				}
			}
		}
	})
}
