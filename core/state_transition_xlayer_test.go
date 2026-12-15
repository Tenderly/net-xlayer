package core

import (
	"errors"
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

func TestXLayerConfigV2Messages(t *testing.T) {
	zero := uint64(0)
	config := *params.OptimismTestConfig
	config.ChainID = big.NewInt(1952)
	config.XLayerPQTime = &zero
	config.XLayerConfigV2Time = &zero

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
		evm := vm.NewEVM(vm.BlockContext{
			CanTransfer: CanTransfer,
			Transfer:    Transfer,
			GetHash:     func(uint64) common.Hash { return common.Hash{} },
			BlockNumber: big.NewInt(100),
			Time:        1_000,
			Difficulty:  new(big.Int),
			GasLimit:    30_000_000,
			BaseFee:     big.NewInt(0),
			Random:      &common.Hash{},
			L1CostFunc:  func(types.RollupCostData, uint64) *big.Int { return nil },
			OperatorCostFunc: func(uint64, uint64) *uint256.Int {
				return new(uint256.Int)
			},
		}, statedb, &config, vm.Config{})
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
