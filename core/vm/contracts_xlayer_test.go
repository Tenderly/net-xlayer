package vm

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/holiman/uint256"
	"github.com/tenderly/net-xlayer/common"
	"github.com/tenderly/net-xlayer/core/state"
	"github.com/tenderly/net-xlayer/core/types"
	"github.com/tenderly/net-xlayer/crypto"
	"github.com/tenderly/net-xlayer/params"
)

func xlayerTestHex(t *testing.T, s string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return decoded
}

func xlayerTestFile(t *testing.T, name string) []byte {
	t.Helper()
	content, err := os.ReadFile("testdata/xlayer/" + name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return content
}

func xlayerSelector(signature string) []byte {
	return crypto.Keccak256([]byte(signature))[:4]
}

// The vectors are the Wycheproof ML-DSA-65 verification set that okx/optimism
// checks its precompile against (rust/alloy-op-evm/testdata).
func TestXLayerMLDSAVectors(t *testing.T) {
	var suite struct {
		NumberOfTests int `json:"numberOfTests"`
		TestGroups    []struct {
			PublicKey string `json:"publicKey"`
			Tests     []struct {
				TcID   int    `json:"tcId"`
				Msg    string `json:"msg"`
				Sig    string `json:"sig"`
				Ctx    string `json:"ctx"`
				Result string `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(xlayerTestFile(t, "ml_dsa_65_verify_vectors.json"), &suite); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}

	precompile := &xlayerMLDSA{}
	total, accepted := 0, 0
	for _, group := range suite.TestGroups {
		publicKey := xlayerTestHex(t, group.PublicKey)
		for _, test := range group.Tests {
			total++
			signature := xlayerTestHex(t, test.Sig)
			message := xlayerTestHex(t, test.Msg)
			input := bytes.Join([][]byte{publicKey, signature, message}, nil)

			// The precompile fixes the context to empty, so a vector that is
			// valid only under its own non-empty context must be rejected.
			want := test.Result == "valid" && test.Ctx == ""
			output, _, err := RunPrecompiledContract(precompile, input, precompile.RequiredGas(input), nil)
			if err != nil {
				t.Fatalf("tcId %d: unexpected error %v", test.TcID, err)
			}
			if !bytes.Equal(output, xlayerVerifyOutput(want)) {
				t.Errorf("tcId %d: got %x, want valid=%v", test.TcID, output, want)
			}
			if want {
				accepted++
			}
		}
	}
	if total != suite.NumberOfTests || total != 210 {
		t.Fatalf("ran %d vectors, file declares %d, want 210", total, suite.NumberOfTests)
	}
	if accepted != 77 {
		t.Fatalf("accepted %d vectors, want 77", accepted)
	}
}

func TestXLayerMLDSAGas(t *testing.T) {
	tests := []struct {
		name     string
		inputLen int
		want     uint64
	}{
		{"empty", 0, 9000},
		{"short", xlayerMLDSAMinInputLen - 1, 9000},
		{"empty_message", xlayerMLDSAMinInputLen, 9000},
		{"one_byte_message", xlayerMLDSAMinInputLen + 1, 9006},
		{"one_word_message", xlayerMLDSAMinInputLen + 32, 9006},
		{"two_word_message", xlayerMLDSAMinInputLen + 33, 9012},
	}
	precompile := &xlayerMLDSA{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := make([]byte, tt.inputLen)
			if got := precompile.RequiredGas(input); got != tt.want {
				t.Fatalf("gas: got %d, want %d", got, tt.want)
			}
			output, remaining, err := RunPrecompiledContract(precompile, input, tt.want, nil)
			if err != nil || remaining != 0 || !bytes.Equal(output, xlayerVerifyOutput(false)) {
				t.Fatalf("got output %x remaining %d err %v", output, remaining, err)
			}
			if _, _, err := RunPrecompiledContract(precompile, input, tt.want-1, nil); !errors.Is(err, ErrOutOfGas) {
				t.Fatalf("below required gas: got %v, want out of gas", err)
			}
		})
	}
}

func TestXLayerSLHDSA(t *testing.T) {
	// ACVP sigGen tcId 159: public key, 1143-byte message, signature.
	lines := strings.Split(strings.TrimSpace(string(xlayerTestFile(t, "slh_dsa_sha2_128s_acvp_siggen_tc159.txt"))), "\n")
	if len(lines) != 3 {
		t.Fatalf("ACVP vector has %d lines, want 3", len(lines))
	}
	acvpKey, acvpMessage, acvpSignature := xlayerTestHex(t, lines[0]), xlayerTestHex(t, lines[1]), xlayerTestHex(t, lines[2])
	if !xlayerSLHDSAVerify(acvpKey, acvpMessage, acvpSignature) {
		t.Fatal("ACVP known-answer vector does not verify")
	}
	tampered := bytes.Clone(acvpSignature)
	tampered[0] ^= 1
	if xlayerSLHDSAVerify(acvpKey, acvpMessage, tampered) {
		t.Fatal("ACVP vector with a flipped signature bit verifies")
	}

	valid := xlayerTestHex(t, string(xlayerTestFile(t, "slh_dsa_sha2_128s_e2e_input.hex")))
	flip := func(index int) []byte {
		input := bytes.Clone(valid)
		input[index] ^= 1
		return input
	}
	swapped := bytes.Join([][]byte{valid[32:64], valid[:32], valid[64:]}, nil)

	tests := []struct {
		name  string
		input []byte
		want  bool
	}{
		{"valid", valid, true},
		{"flipped_public_key_bit", flip(0), false},
		{"flipped_message_bit", flip(32), false},
		{"flipped_signature_bit", flip(64), false},
		{"message_before_public_key", swapped, false},
		{"all_zero", make([]byte, xlayerSLHDSAInputLen), false},
		{"one_byte_short", valid[:len(valid)-1], false},
		{"one_byte_long", append(bytes.Clone(valid), 0), false},
		{"empty", nil, false},
	}
	precompile := &xlayerSLHDSA{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, remaining, err := RunPrecompiledContract(precompile, tt.input, 30000, nil)
			if err != nil || remaining != 0 {
				t.Fatalf("remaining %d err %v", remaining, err)
			}
			if !bytes.Equal(output, xlayerVerifyOutput(tt.want)) {
				t.Fatalf("got %x, want valid=%v", output, tt.want)
			}
			if _, _, err := RunPrecompiledContract(precompile, tt.input, 29999, nil); !errors.Is(err, ErrOutOfGas) {
				t.Fatalf("below flat gas: got %v, want out of gas", err)
			}
		})
	}
}

func TestXLayerConfig(t *testing.T) {
	word := func(last byte) []byte { return xlayerConfigWords(last) }
	call := func(signature string, args ...[]byte) []byte {
		return bytes.Join(append([][]byte{xlayerSelector(signature)}, args...), nil)
	}
	emptyArrays := bytes.Join([][]byte{word(0x40), word(0x60), word(0), word(0)}, nil)

	tests := []struct {
		name       string
		precompile *xlayerConfig
		input      []byte
		want       []byte
		wantRevert string
	}{
		{name: "owner", precompile: &xlayerConfig{}, input: call("owner()"), want: make([]byte, 32)},
		{name: "owner_static", precompile: &xlayerConfig{static: true}, input: call("owner()"), want: make([]byte, 32)},
		{
			name:       "get_config",
			precompile: &xlayerConfig{},
			input:      call("getConfig()"),
			want:       bytes.Join([][]byte{word(0x40), word(0x80), word(1), word(0), word(0)}, nil),
		},
		{
			name:       "get_feature_enabled",
			precompile: &xlayerConfig{},
			input:      call("getFeatureEnabled(uint256)", word(3)),
			want:       bytes.Join([][]byte{word(0), word(0x40), word(0)}, nil),
		},
		{
			name:       "get_feature_enabled_out_of_range",
			precompile: &xlayerConfig{},
			input:      call("getFeatureEnabled(uint256)", bytes.Repeat([]byte{0xff}, 32)),
			wantRevert: "value does not fit in usize",
		},
		{
			name:       "get_feature_enabled_truncated",
			precompile: &xlayerConfig{},
			input:      call("getFeatureEnabled(uint256)"),
			wantRevert: "invalid calldata",
		},
		{
			name:       "transfer_ownership",
			precompile: &xlayerConfig{},
			input:      call("transferOwnership(address)", word(1)),
			wantRevert: "initial owner not configured",
		},
		{
			name:       "transfer_ownership_static",
			precompile: &xlayerConfig{static: true},
			input:      call("transferOwnership(address)", word(1)),
			wantRevert: "state-changing call in static context",
		},
		{
			name:       "set_config",
			precompile: &xlayerConfig{},
			input:      call("setConfig(uint256[],(uint256,bytes32[])[])", emptyArrays),
			wantRevert: "initial owner not configured",
		},
		{
			name:       "set_config_static",
			precompile: &xlayerConfig{static: true},
			input:      call("setConfig(uint256[],(uint256,bytes32[])[])", emptyArrays),
			wantRevert: "state-changing call in static context",
		},
		{
			name:       "unknown_selector",
			precompile: &xlayerConfig{},
			input:      []byte{0xde, 0xad, 0xbe, 0xef},
			wantRevert: "invalid calldata",
		},
		{name: "empty_calldata", precompile: &xlayerConfig{}, wantRevert: "invalid calldata"},
		{
			name:       "delegatecall",
			precompile: &xlayerConfig{indirect: true},
			input:      call("owner()"),
			wantRevert: "delegatecall/callcode not allowed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, remaining, err := RunPrecompiledContract(tt.precompile, tt.input, 1000, nil)
			if remaining != 1000 {
				t.Fatalf("remaining gas: got %d, want 1000", remaining)
			}
			if tt.wantRevert != "" {
				if !errors.Is(err, ErrExecutionReverted) || string(output) != tt.wantRevert {
					t.Fatalf("got output %q err %v, want revert %q", output, err, tt.wantRevert)
				}
				return
			}
			if err != nil || !bytes.Equal(output, tt.want) {
				t.Fatalf("got output %x err %v, want %x", output, err, tt.want)
			}
		})
	}
}

func TestActivePrecompiledContractsXLayerPQ(t *testing.T) {
	addresses := []common.Address{XLayerConfigAddress, XLayerMLDSAAddress, XLayerSLHDSAAddress}
	tests := []struct {
		name       string
		rules      params.Rules
		wantActive bool
		wantP256   PrecompiledContract
	}{
		{"jovian", params.Rules{IsOptimismJovian: true}, false, &p256VerifyFjord{}},
		{"karst", params.Rules{IsOptimismJovian: true, IsOsaka: true}, false, &p256Verify{}},
		{"pq_jovian", params.Rules{IsOptimismJovian: true, IsXLayerPQ: true}, true, &p256VerifyFjord{}},
		{"pq_karst", params.Rules{IsOptimismJovian: true, IsOsaka: true, IsXLayerPQ: true}, true, &p256Verify{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			contracts := activePrecompiledContracts(tt.rules)
			listed := make(map[common.Address]bool)
			for _, address := range ActivePrecompiles(tt.rules) {
				listed[address] = true
			}
			if len(listed) != len(contracts) {
				t.Fatalf("address list has %d entries, contract set has %d", len(listed), len(contracts))
			}
			for _, address := range addresses {
				if _, ok := contracts[address]; ok != tt.wantActive {
					t.Errorf("contract at %v: active=%v, want %v", address, ok, tt.wantActive)
				}
				if listed[address] != tt.wantActive {
					t.Errorf("address %v: listed=%v, want %v", address, listed[address], tt.wantActive)
				}
			}
			p256 := contracts[common.BytesToAddress([]byte{0x01, 0x00})]
			if fmt.Sprintf("%T", p256) != fmt.Sprintf("%T", tt.wantP256) {
				t.Errorf("p256Verify: got %T, want %T", p256, tt.wantP256)
			}
		})
	}
}

func TestXLayerConfigCallKinds(t *testing.T) {
	activation := uint64(1000)
	config := *params.MergedTestChainConfig
	config.XLayerPQTime = &activation

	newEVM := func(time uint64) *EVM {
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("new state: %v", err)
		}
		evm := NewEVM(BlockContext{
			BlockNumber: big.NewInt(1),
			Time:        time,
			Random:      &common.Hash{},
			CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
			Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int) {},
		}, statedb, &config, Config{})
		// MergedTestChainConfig is not an OP chain, so install the X Layer set
		// that an OP Jovian chain selects once the activation time has passed.
		evm.SetPrecompiles(activePrecompiledContracts(params.Rules{
			IsOptimismJovian: true,
			IsXLayerPQ:       evm.chainRules.IsXLayerPQ,
		}))
		return evm
	}

	caller := common.BytesToAddress([]byte("caller"))
	mutation := append(xlayerSelector("transferOwnership(address)"), xlayerConfigWords(1)...)
	const gas = uint64(100_000)

	tests := []struct {
		name       string
		time       uint64
		run        func(evm *EVM) ([]byte, uint64, error)
		wantRevert string
	}{
		{
			name: "before_activation_call_hits_empty_account",
			time: activation - 1,
			run: func(evm *EVM) ([]byte, uint64, error) {
				return evm.Call(caller, XLayerConfigAddress, mutation, gas, new(uint256.Int))
			},
		},
		{
			name: "call",
			time: activation,
			run: func(evm *EVM) ([]byte, uint64, error) {
				return evm.Call(caller, XLayerConfigAddress, mutation, gas, new(uint256.Int))
			},
			wantRevert: "initial owner not configured",
		},
		{
			name: "static_call",
			time: activation,
			run: func(evm *EVM) ([]byte, uint64, error) {
				return evm.StaticCall(caller, XLayerConfigAddress, mutation, gas)
			},
			wantRevert: "state-changing call in static context",
		},
		{
			name: "delegate_call",
			time: activation,
			run: func(evm *EVM) ([]byte, uint64, error) {
				return evm.DelegateCall(caller, caller, XLayerConfigAddress, mutation, gas, new(uint256.Int))
			},
			wantRevert: "delegatecall/callcode not allowed",
		},
		{
			name: "call_code",
			time: activation,
			run: func(evm *EVM) ([]byte, uint64, error) {
				return evm.CallCode(caller, XLayerConfigAddress, mutation, gas, new(uint256.Int))
			},
			wantRevert: "delegatecall/callcode not allowed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, remaining, err := tt.run(newEVM(tt.time))
			if remaining != gas {
				t.Fatalf("remaining gas: got %d, want %d", remaining, gas)
			}
			if tt.wantRevert == "" {
				if err != nil || len(output) != 0 {
					t.Fatalf("got output %q err %v, want empty success", output, err)
				}
				return
			}
			if !errors.Is(err, ErrExecutionReverted) || string(output) != tt.wantRevert {
				t.Fatalf("got output %q err %v, want revert %q", output, err, tt.wantRevert)
			}
		})
	}
}
