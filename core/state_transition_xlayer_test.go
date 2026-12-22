package core

import (
	"bytes"
	"crypto/ecdsa"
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
			statedb := newState(t, common.Hash{0x80}) // a flag above the highest feature ID
			if _, err := apply(statedb, deposit); !errors.Is(err, vm.ErrXLayerConfigUnreadable) {
				t.Errorf("deposit=%v: got %v", deposit, err)
			}
			if balance := statedb.GetBalance(from); !balance.Eq(uint256.NewInt(1e18)) {
				t.Errorf("deposit=%v: balance changed to %v", deposit, balance)
			}
		}
	})

	t.Run("policy_features_do_not_stop_messages", func(t *testing.T) {
		for _, deposit := range []bool{false, true} {
			// Config enabled and the ecrecover policy with policy contract 0x55..55.
			statedb := newState(t, common.HexToHash("0x81"))
			statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 2), common.HexToHash("0x07"))
			for i, word := range []string{"0x20", "0x01", "0x20", "0x07", "0x40", "0x01", "0x5555555555555555555555555555555555555555"} {
				statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new.configs", uint64(i)), common.HexToHash(word))
			}
			if result, err := apply(statedb, deposit); err != nil || result.Failed() {
				t.Errorf("deposit=%v: got %v %v", deposit, result, err)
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

// The EOA policy tests follow okx/optimism rust/alloy-op-evm/src/xlayer_eoa_policy_tests.rs.
// The policy contract and its storage layout are those of the X Layer testnet record.
var (
	xlayerTestPolicy        = common.HexToAddress("0x97cfa1f04861fec1d3093caae908261fbe4e61ae")
	xlayerTestEnabledSlot   = common.HexToHash("0xbbd2bb1ae25990e553c061dfce2f6dfe75631151a9cc73564ed5dc376e51ab2b")
	xlayerTestDisabledSlot  = common.HexToHash("0x4cddc5d73c4f329acdcdb5e7ffc23a678b9d3cf0acbabfb935156bf9d8dd9b06")
	xlayerTestPolicyOne     = common.HexToHash("0x01")
	xlayerTestPolicyValue   = common.BytesToHash(xlayerTestPolicy.Bytes())
	xlayerTestEcrecoverData = common.FromHex("0x" +
		"0000000000000000000000000000000000000000000000000000000000000001" +
		"000000000000000000000000000000000000000000000000000000000000001b" +
		"a3eb8a3051b84c92c81278bac5dc78fd5e2ac6a81052422e66857cce4f8db5ed" +
		"1fb707adf6fffd4da49a83cd6b99708ef135fda19abb51a38afc6c8aa7d03216")
	// xlayerTestEcrecoverSigner is the signer that xlayerTestEcrecoverData recovers.
	xlayerTestEcrecoverSigner = common.HexToAddress("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")
)

// xlayerTestDisabledKey returns keccak256(abi.encode(account, EOA_SIGN_DISABLED_SLOT)).
func xlayerTestDisabledKey(account common.Address) common.Hash {
	return crypto.Keccak256Hash(common.LeftPadBytes(account.Bytes(), 32), xlayerTestDisabledSlot.Bytes())
}

// xlayerTestFeature is one FeatureConfig of a seeded record.
type xlayerTestFeature struct {
	id     uint64
	values []common.Hash
}

// xlayerSeedRecord stores flags and features as the newConfig record,
// effective from block 1.
func xlayerSeedRecord(statedb *state.StateDB, flags uint64, features ...xlayerTestFeature) {
	var words []uint64
	if len(features) > 0 {
		// abi.encode(FeatureConfig[]): the array offset, the length, the
		// element offsets, then each element (id, values offset, values).
		words = append(words, 0x20, uint64(len(features)))
		offset := uint64(32 * len(features))
		for _, feature := range features {
			words = append(words, offset)
			offset += uint64(32 * (3 + len(feature.values)))
		}
	}
	seed := func(i int, word common.Hash) {
		statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new.configs", uint64(i)), word)
	}
	for i, word := range words {
		seed(i, common.BigToHash(new(big.Int).SetUint64(word)))
	}
	count := len(words)
	for _, feature := range features {
		for _, word := range []uint64{feature.id, 0x40, uint64(len(feature.values))} {
			seed(count, common.BigToHash(new(big.Int).SetUint64(word)))
			count++
		}
		for _, value := range feature.values {
			seed(count, value)
			count++
		}
	}
	statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 0), common.BigToHash(new(big.Int).SetUint64(flags)))
	statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 1), common.HexToHash("0x01"))
	statedb.SetState(vm.XLayerConfigAddress, xlayerConfigSlot("xlayer.config.v2.new", 2), common.BigToHash(big.NewInt(int64(count))))
}

// xlayerPolicyTestState returns a state with a funded sender, the record and
// the policy contract storage.
func xlayerPolicyTestState(t *testing.T, sender common.Address, flags uint64, features []xlayerTestFeature, storage map[common.Hash]common.Hash) *state.StateDB {
	t.Helper()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("statedb: %v", err)
	}
	statedb.SetBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	xlayerSeedRecord(statedb, flags, features...)
	for slot, value := range storage {
		statedb.SetState(xlayerTestPolicy, slot, value)
	}
	return statedb
}

func xlayerApplyMessage(t *testing.T, statedb *state.StateDB, msg *Message) (*ExecutionResult, error) {
	t.Helper()
	evm := vm.NewEVM(xlayerTestBlockContext(100), statedb, xlayerTestnetV2Config(), vm.Config{})
	if err := evm.XLayerConfigErr(); err != nil {
		t.Fatalf("config: %v", err)
	}
	return ApplyMessage(evm, msg, new(GasPool).AddGas(30_000_000))
}

func xlayerTestMessage(from, to common.Address, data []byte) *Message {
	return &Message{
		From:      from,
		To:        &to,
		Value:     new(big.Int),
		GasLimit:  500_000,
		GasPrice:  new(big.Int),
		GasFeeCap: new(big.Int),
		GasTipCap: new(big.Int),
		Data:      data,
	}
}

// AI-DEV-TEST: written by an agent, not reviewed by a human.
func TestXLayerEOASignPolicy(t *testing.T) {
	var (
		sender    = common.HexToAddress("0x1000000000000000000000000000000000000001")
		caller    = common.HexToAddress("0x3000000000000000000000000000000000000003")
		senderKey = xlayerTestDisabledKey(sender)
		bit5      = []xlayerTestFeature{{id: 5, values: []common.Hash{xlayerTestPolicyValue}}}
	)
	// caller CALLs the policy contract, which SLOADs the global switch and the
	// sender's switch.
	callerCode := append(common.FromHex("0x60006000600060006000"+"73"), xlayerTestPolicy.Bytes()...)
	callerCode = append(callerCode, common.FromHex("0x5af15000")...)
	policyCode := append(append([]byte{0x7f}, xlayerTestEnabledSlot.Bytes()...), 0x54, 0x50, 0x7f)
	policyCode = append(append(policyCode, senderKey.Bytes()...), 0x54, 0x50, 0x00)
	newState := func(t *testing.T, flags uint64, storage map[common.Hash]common.Hash) *state.StateDB {
		statedb := xlayerPolicyTestState(t, sender, flags, bit5, storage)
		statedb.SetCode(caller, callerCode, tracing.CodeChangeUnspecified)
		statedb.SetCode(xlayerTestPolicy, policyCode, tracing.CodeChangeUnspecified)
		return statedb
	}

	t.Run("policy_reads_stay_warm_for_the_transaction", func(t *testing.T) {
		const (
			coldCall  = params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
			coldSload = params.ColdSloadCostEIP2929 - params.WarmStorageReadCostEIP2929
		)
		run := func(t *testing.T, flags uint64, enabled common.Hash) uint64 {
			t.Helper()
			statedb := newState(t, flags, map[common.Hash]common.Hash{xlayerTestEnabledSlot: enabled})
			result, err := xlayerApplyMessage(t, statedb, xlayerTestMessage(sender, caller, nil))
			if err != nil || result.Failed() {
				t.Fatalf("flags %#x: got %v %v", flags, result, err)
			}
			return result.UsedGas
		}
		// With bit 5 clear nothing is read, so the CALL and both SLOADs are cold.
		cold := run(t, 0x01, xlayerTestPolicyOne)
		for _, tt := range []struct {
			name    string
			enabled common.Hash
			saved   uint64
		}{
			{"switch_on", xlayerTestPolicyOne, coldCall + 2*coldSload},
			{"switch_off", common.Hash{}, coldCall + coldSload},
			{"switch_two_is_off", common.HexToHash("0x02"), coldCall + coldSload},
		} {
			if got := run(t, 0x21, tt.enabled); cold-got != tt.saved {
				t.Errorf("%s: gas used %d, want %d", tt.name, got, cold-tt.saved)
			}
		}
	})

	t.Run("disabled_sender_is_rejected_before_nonce_and_balance", func(t *testing.T) {
		storage := map[common.Hash]common.Hash{xlayerTestEnabledSlot: xlayerTestPolicyOne, senderKey: xlayerTestPolicyOne}
		for _, tt := range []struct {
			name string
			edit func(*Message)
		}{
			{"valid", func(*Message) {}},
			{"nonce_too_high", func(m *Message) { m.Nonce = 5 }},
			{"no_funds_for_gas", func(m *Message) { m.GasPrice, m.GasFeeCap = big.NewInt(1e18), big.NewInt(1e18) }},
			{"gasless", func(m *Message) { m.IsGaslessTx = true }},
			{"checks_skipped", func(m *Message) { m.SkipNonceChecks, m.SkipTransactionChecks = true, true }},
		} {
			statedb := newState(t, 0x21, storage)
			msg := xlayerTestMessage(sender, caller, nil)
			tt.edit(msg)
			gp := new(GasPool).AddGas(30_000_000)
			evm := vm.NewEVM(xlayerTestBlockContext(100), statedb, xlayerTestnetV2Config(), vm.Config{})
			if _, err := ApplyMessage(evm, msg, gp); !errors.Is(err, vm.ErrXLayerEOASignDisabled) {
				t.Errorf("%s: got %v", tt.name, err)
			}
			if statedb.GetNonce(sender) != 0 || !statedb.GetBalance(sender).Eq(uint256.NewInt(1e18)) || gp.Gas() != 30_000_000 {
				t.Errorf("%s: state or gas pool changed", tt.name)
			}
		}
	})

	t.Run("switch_must_be_one", func(t *testing.T) {
		storage := map[common.Hash]common.Hash{xlayerTestEnabledSlot: common.HexToHash("0x02"), senderKey: xlayerTestPolicyOne}
		if result, err := xlayerApplyMessage(t, newState(t, 0x21, storage), xlayerTestMessage(sender, caller, nil)); err != nil || result.Failed() {
			t.Errorf("global switch 2: got %v %v", result, err)
		}
		storage = map[common.Hash]common.Hash{xlayerTestEnabledSlot: xlayerTestPolicyOne, senderKey: common.HexToHash("0x02")}
		if result, err := xlayerApplyMessage(t, newState(t, 0x21, storage), xlayerTestMessage(sender, caller, nil)); err != nil || result.Failed() {
			t.Errorf("sender switch 2: got %v %v", result, err)
		}
	})

	deposit := func() *Message {
		msg := xlayerTestMessage(sender, common.HexToAddress("0x4000000000000000000000000000000000000004"), nil)
		msg.IsDepositTx, msg.Mint, msg.SkipNonceChecks = true, big.NewInt(7), true
		msg.Value = big.NewInt(3)
		return msg
	}

	t.Run("deposit_from_disabled_sender_is_a_failed_deposit", func(t *testing.T) {
		storage := map[common.Hash]common.Hash{xlayerTestEnabledSlot: xlayerTestPolicyOne, senderKey: xlayerTestPolicyOne}
		statedb, msg := newState(t, 0x21, storage), deposit()
		result, err := xlayerApplyMessage(t, statedb, msg)
		if err != nil || !errors.Is(result.Err, vm.ErrXLayerEOASignDisabled) {
			t.Fatalf("got %+v %v", result, err)
		}
		// A failed deposit uses its gas limit, bumps the nonce and keeps the mint, but moves no value.
		if result.UsedGas != msg.GasLimit || statedb.GetNonce(sender) != 1 {
			t.Errorf("got gas %d nonce %d", result.UsedGas, statedb.GetNonce(sender))
		}
		if want := uint256.NewInt(1e18 + 7); !statedb.GetBalance(sender).Eq(want) || !statedb.GetBalance(*msg.To).IsZero() {
			t.Errorf("got balances %v %v", statedb.GetBalance(sender), statedb.GetBalance(*msg.To))
		}
	})

	t.Run("deposit_passes_when_sender_or_policy_is_off", func(t *testing.T) {
		on := map[common.Hash]common.Hash{xlayerTestEnabledSlot: xlayerTestPolicyOne, senderKey: xlayerTestPolicyOne}
		for _, tt := range []struct {
			name    string
			flags   uint64
			storage map[common.Hash]common.Hash
			warm    bool // the check read the policy contract
		}{
			{"feature_off", 0x01, on, false},
			{"switch_off", 0x21, map[common.Hash]common.Hash{senderKey: xlayerTestPolicyOne}, true},
			{"sender_not_disabled", 0x21, map[common.Hash]common.Hash{xlayerTestEnabledSlot: xlayerTestPolicyOne}, true},
		} {
			statedb, msg := newState(t, tt.flags, tt.storage), deposit()
			result, err := xlayerApplyMessage(t, statedb, msg)
			if err != nil || result.Failed() || !statedb.GetBalance(*msg.To).Eq(uint256.NewInt(3)) {
				t.Errorf("%s: got %+v %v", tt.name, result, err)
			}
			if statedb.AddressInAccessList(xlayerTestPolicy) != tt.warm {
				t.Errorf("%s: policy contract warm %v, want %v", tt.name, !tt.warm, tt.warm)
			}
		}
	})
}

// AI-DEV-TEST: written by an agent, not reviewed by a human.
func TestXLayerEIP7702AuthorityGuard(t *testing.T) {
	var (
		sender   = common.HexToAddress("0x1000000000000000000000000000000000000001")
		target   = common.HexToAddress("0x2000000000000000000000000000000000000002")
		delegate = common.HexToAddress("0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1")
		chainID  = uint256.MustFromBig(xlayerTestnetV2Config().ChainID)
		keys     = make(map[string]*ecdsa.PrivateKey)
		bit6     = []xlayerTestFeature{{id: 6, values: []common.Hash{xlayerTestPolicyValue}}}
	)
	for i, name := range []string{"clean", "clean2", "disabled"} {
		key, err := crypto.ToECDSA(common.LeftPadBytes([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = key
	}
	address := func(name string) common.Address { return crypto.PubkeyToAddress(keys[name].PublicKey) }
	sign := func(t *testing.T, name string, chain *uint256.Int) types.SetCodeAuthorization {
		t.Helper()
		auth, err := types.SignSetCode(keys[name], types.SetCodeAuthorization{ChainID: *chain, Address: delegate})
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	// Both the sender and one authority are disabled. Only bit 6 is set, so
	// the sender is not checked.
	storage := map[common.Hash]common.Hash{
		xlayerTestEnabledSlot:                      xlayerTestPolicyOne,
		xlayerTestDisabledKey(address("disabled")): xlayerTestPolicyOne,
		xlayerTestDisabledKey(sender):              xlayerTestPolicyOne,
	}
	apply := func(t *testing.T, features []xlayerTestFeature, storage map[common.Hash]common.Hash, auths ...types.SetCodeAuthorization) (*state.StateDB, *ExecutionResult, error) {
		t.Helper()
		statedb := xlayerPolicyTestState(t, sender, 0x41, features, storage)
		msg := xlayerTestMessage(sender, target, nil)
		msg.SetCodeAuthorizations = auths
		result, err := xlayerApplyMessage(t, statedb, msg)
		return statedb, result, err
	}
	delegated := func(statedb *state.StateDB, name string) bool {
		got, ok := types.ParseDelegation(statedb.GetCode(address(name)))
		return ok && got == delegate
	}

	t.Run("disabled_authority_rejects_the_message_in_any_position", func(t *testing.T) {
		for _, names := range [][]string{{"disabled"}, {"clean", "disabled"}, {"clean", "clean2", "disabled"}} {
			var auths []types.SetCodeAuthorization
			for _, name := range names {
				auths = append(auths, sign(t, name, chainID))
			}
			statedb, _, err := apply(t, bit6, storage, auths...)
			if !errors.Is(err, vm.ErrXLayerAuthoritySignDisabled) {
				t.Errorf("%v: got %v", names, err)
			}
			for _, name := range names {
				if delegated(statedb, name) {
					t.Errorf("%v: %s delegated", names, name)
				}
			}
		}
	})

	t.Run("authorization_that_would_be_skipped_is_still_checked", func(t *testing.T) {
		wrongChain := sign(t, "disabled", uint256.NewInt(999))
		wrongNonce := wrongChain
		wrongNonce.ChainID, wrongNonce.Nonce = *chainID, 7
		wrongNonce, _ = types.SignSetCode(keys["disabled"], wrongNonce)
		for _, auth := range []types.SetCodeAuthorization{wrongChain, wrongNonce} {
			if _, _, err := apply(t, bit6, storage, sign(t, "clean", chainID), auth); !errors.Is(err, vm.ErrXLayerAuthoritySignDisabled) {
				t.Errorf("chain %v nonce %d: got %v", &auth.ChainID, auth.Nonce, err)
			}
		}
	})

	t.Run("clean_authorities_are_applied_and_reads_stay_warm", func(t *testing.T) {
		statedb, result, err := apply(t, bit6, storage, sign(t, "clean", chainID), sign(t, "clean2", chainID))
		if err != nil || result.Failed() {
			t.Fatalf("got %v %v", result, err)
		}
		for _, name := range []string{"clean", "clean2"} {
			if !delegated(statedb, name) {
				t.Errorf("%s not delegated", name)
			}
			if _, warm := statedb.SlotInAccessList(xlayerTestPolicy, xlayerTestDisabledKey(address(name))); !warm {
				t.Errorf("%s slot not warm", name)
			}
		}
		if _, warm := statedb.SlotInAccessList(xlayerTestPolicy, xlayerTestEnabledSlot); !warm {
			t.Error("global switch not warm")
		}
		// The sender was not checked: bit 5 is clear.
		if _, warm := statedb.SlotInAccessList(xlayerTestPolicy, xlayerTestDisabledKey(sender)); warm {
			t.Error("sender slot read")
		}
	})

	t.Run("guard_off_applies_a_disabled_authority", func(t *testing.T) {
		switchOff := map[common.Hash]common.Hash{xlayerTestDisabledKey(address("disabled")): xlayerTestPolicyOne}
		for _, tt := range []struct {
			name     string
			features []xlayerTestFeature
			storage  map[common.Hash]common.Hash
			warm     bool
		}{
			{"no_policy_value", []xlayerTestFeature{{id: 6}}, storage, false},
			{"zero_policy_address", []xlayerTestFeature{{id: 6, values: []common.Hash{{0xff}}}}, storage, false},
			{"global_switch_off", bit6, switchOff, true},
		} {
			statedb, result, err := apply(t, tt.features, tt.storage, sign(t, "disabled", chainID))
			if err != nil || result.Failed() || !delegated(statedb, "disabled") {
				t.Errorf("%s: got %v %v", tt.name, result, err)
			}
			if statedb.AddressInAccessList(xlayerTestPolicy) != tt.warm {
				t.Errorf("%s: policy contract warm %v, want %v", tt.name, !tt.warm, tt.warm)
			}
		}
	})

	t.Run("unrecoverable_authorization_is_not_checked", func(t *testing.T) {
		invalid := sign(t, "disabled", chainID)
		invalid.S.Clear()
		statedb, result, err := apply(t, bit6, storage, invalid)
		if err != nil || result.Failed() {
			t.Fatalf("got %v %v", result, err)
		}
		if statedb.AddressInAccessList(xlayerTestPolicy) {
			t.Error("policy contract read")
		}
	})
}

// AI-DEV-TEST: written by an agent, not reviewed by a human.
func TestXLayerEcrecoverPolicyMessage(t *testing.T) {
	var (
		sender    = common.HexToAddress("0x1000000000000000000000000000000000000001")
		ecrecover = common.BytesToAddress([]byte{0x01})
		policy    = []common.Hash{xlayerTestPolicyValue}
		// The X Layer testnet record: every feature bit, and the same policy
		// contract for bits 5, 6 and 7.
		testnet = []xlayerTestFeature{{id: 5, values: policy}, {id: 6, values: policy}, {id: 7, values: policy}}
	)
	intrinsic, err := IntrinsicGas(xlayerTestEcrecoverData, nil, nil, false, true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, enabled common.Hash) *ExecutionResult {
		t.Helper()
		statedb := xlayerPolicyTestState(t, sender, 0xff, testnet, map[common.Hash]common.Hash{
			xlayerTestEnabledSlot:                            enabled,
			xlayerTestDisabledKey(xlayerTestEcrecoverSigner): xlayerTestPolicyOne,
		})
		result, err := xlayerApplyMessage(t, statedb, xlayerTestMessage(sender, ecrecover, xlayerTestEcrecoverData))
		if err != nil {
			t.Fatalf("switch %v: %v", enabled, err)
		}
		return result
	}
	// Policy switch off: the stock result.
	stock := run(t, common.Hash{})
	if stock.Failed() || !bytes.Equal(stock.ReturnData, common.LeftPadBytes(xlayerTestEcrecoverSigner.Bytes(), 32)) || stock.UsedGas != intrinsic+params.EcrecoverGas {
		t.Errorf("switch off: got %+v", stock)
	}
	// Policy switch on and signer disabled: the message reverts with empty
	// output and pays the same gas.
	blocked := run(t, xlayerTestPolicyOne)
	if !errors.Is(blocked.Err, vm.ErrExecutionReverted) || len(blocked.ReturnData) != 0 || blocked.UsedGas != stock.UsedGas {
		t.Errorf("switch on: got %+v", blocked)
	}
}
