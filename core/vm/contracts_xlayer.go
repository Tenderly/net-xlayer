package vm

import (
	"maps"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/tenderly/net-xlayer/accounts/abi"
	"github.com/tenderly/net-xlayer/common"
)

// X Layer precompiles introduced by xlayer-reth v0.0.8. The addresses carry
// the ASCII prefix "xlayer" in their high bytes.
var (
	XLayerConfigAddress = common.HexToAddress("0x786c617965720000000000000000000000000000")
	XLayerMLDSAAddress  = common.HexToAddress("0x786c617965720000000000000000000000000100")
	XLayerSLHDSAAddress = common.HexToAddress("0x786c617965720000000000000000000000000101")
)

// PrecompiledContractsXLayerPQJovian and PrecompiledContractsXLayerPQKarst are
// the Jovian and Karst sets extended with the X Layer precompiles.
var (
	PrecompiledContractsXLayerPQJovian = withXLayerPQ(PrecompiledContractsJovian)
	PrecompiledContractsXLayerPQKarst  = withXLayerPQ(PrecompiledContractsKarst)

	PrecompiledAddressesXLayerPQJovian = precompiledAddresses(PrecompiledContractsXLayerPQJovian)
	PrecompiledAddressesXLayerPQKarst  = precompiledAddresses(PrecompiledContractsXLayerPQKarst)
)

// PrecompiledContractsXLayerConfigV2Jovian and PrecompiledContractsXLayerConfigV2Karst
// are the Jovian and Karst sets extended with the XLayerConfig v2 precompile
// and the post-quantum precompiles. The EVM turns the post-quantum precompiles
// on or off per block from the XLayerConfig records (see loadXLayerBlockConfig).
var (
	PrecompiledContractsXLayerConfigV2Jovian = withXLayerConfigV2(PrecompiledContractsJovian)
	PrecompiledContractsXLayerConfigV2Karst  = withXLayerConfigV2(PrecompiledContractsKarst)

	PrecompiledAddressesXLayerConfigV2Jovian = precompiledAddresses(PrecompiledContractsXLayerConfigV2Jovian)
	PrecompiledAddressesXLayerConfigV2Karst  = precompiledAddresses(PrecompiledContractsXLayerConfigV2Karst)
)

func withXLayerPQ(base map[common.Address]PrecompiledContract) PrecompiledContracts {
	contracts := maps.Clone(PrecompiledContracts(base))
	contracts[XLayerConfigAddress] = &xlayerConfig{}
	contracts[XLayerMLDSAAddress] = &xlayerMLDSA{}
	contracts[XLayerSLHDSAAddress] = &xlayerSLHDSA{}
	return contracts
}

func withXLayerConfigV2(base map[common.Address]PrecompiledContract) PrecompiledContracts {
	contracts := withXLayerPQ(base)
	contracts[XLayerConfigAddress] = &xlayerConfigV2{}
	return contracts
}

func precompiledAddresses(contracts PrecompiledContracts) []common.Address {
	addresses := make([]common.Address, 0, len(contracts))
	for address := range contracts {
		addresses = append(addresses, address)
	}
	return addresses
}

const (
	xlayerMLDSAPublicKeyLen = mldsa65.PublicKeySize
	xlayerMLDSASignatureLen = mldsa65.SignatureSize
	xlayerMLDSAMinInputLen  = xlayerMLDSAPublicKeyLen + xlayerMLDSASignatureLen
	xlayerMLDSABaseGas      = 9000
	xlayerMLDSAWordGas      = 6

	xlayerSLHDSAPublicKeyLen = 32
	xlayerSLHDSAMessageLen   = 32
	xlayerSLHDSASignatureLen = 7856
	xlayerSLHDSAInputLen     = xlayerSLHDSAPublicKeyLen + xlayerSLHDSAMessageLen + xlayerSLHDSASignatureLen
	xlayerSLHDSAGas          = 30000
)

func xlayerVerifyOutput(valid bool) []byte {
	output := make([]byte, 32)
	if valid {
		output[31] = 1
	}
	return output
}

// xlayerMLDSA verifies an ML-DSA-65 (FIPS 204) signature with an empty context.
// Input is public_key (1952) || signature (3309) || message. It never reverts:
// a short input or an invalid signature returns 0.
type xlayerMLDSA struct{}

func (c *xlayerMLDSA) RequiredGas(input []byte) uint64 {
	messageLen := max(len(input)-xlayerMLDSAMinInputLen, 0)
	return xlayerMLDSABaseGas + xlayerMLDSAWordGas*uint64((messageLen+31)/32)
}

func (c *xlayerMLDSA) Run(input []byte) ([]byte, error) {
	if len(input) < xlayerMLDSAMinInputLen {
		return xlayerVerifyOutput(false), nil
	}
	var packed [mldsa65.PublicKeySize]byte
	copy(packed[:], input[:xlayerMLDSAPublicKeyLen])
	var publicKey mldsa65.PublicKey
	publicKey.Unpack(&packed)

	signature := input[xlayerMLDSAPublicKeyLen:xlayerMLDSAMinInputLen]
	message := input[xlayerMLDSAMinInputLen:]
	return xlayerVerifyOutput(mldsa65.Verify(&publicKey, message, nil, signature)), nil
}

func (c *xlayerMLDSA) Name() string {
	return "XLAYER_ML_DSA"
}

// xlayerSLHDSA verifies an SLH-DSA-SHA2-128s (FIPS 205) signature with an empty
// context. Input is pk (32) || msg (32) || signature (7856). It never reverts:
// any other input length or an invalid signature returns 0.
type xlayerSLHDSA struct{}

func (c *xlayerSLHDSA) RequiredGas([]byte) uint64 {
	return xlayerSLHDSAGas
}

func (c *xlayerSLHDSA) Run(input []byte) ([]byte, error) {
	if len(input) != xlayerSLHDSAInputLen {
		return xlayerVerifyOutput(false), nil
	}
	publicKey := input[:xlayerSLHDSAPublicKeyLen]
	message := input[xlayerSLHDSAPublicKeyLen : xlayerSLHDSAPublicKeyLen+xlayerSLHDSAMessageLen]
	signature := input[xlayerSLHDSAPublicKeyLen+xlayerSLHDSAMessageLen:]
	return xlayerVerifyOutput(xlayerSLHDSAVerify(publicKey, message, signature)), nil
}

func xlayerSLHDSAVerify(publicKey, message, signature []byte) bool {
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := key.UnmarshalBinary(publicKey); err != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(message), signature, nil)
}

func (c *xlayerSLHDSA) Name() string {
	return "XLAYER_SLH_DSA"
}

const xlayerConfigABIJSON = `[
	{"type":"function","name":"owner","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
	{"type":"function","name":"transferOwnership","stateMutability":"nonpayable","inputs":[{"name":"newOwner","type":"address"}],"outputs":[]},
	{"type":"function","name":"setConfig","stateMutability":"nonpayable","inputs":[
		{"name":"featureWords","type":"uint256[]"},
		{"name":"featureAddresses","type":"tuple[]","components":[{"name":"bitIndex","type":"uint256"},{"name":"values","type":"bytes32[]"}]}
	],"outputs":[]},
	{"type":"function","name":"getConfig","stateMutability":"view","inputs":[],"outputs":[
		{"name":"featureWords","type":"uint256[]"},
		{"name":"featureAddresses","type":"tuple[]","components":[{"name":"bitIndex","type":"uint256"},{"name":"values","type":"bytes32[]"}]}
	]},
	{"type":"function","name":"getFeatureEnabled","stateMutability":"view","inputs":[{"name":"featureBit","type":"uint256"}],"outputs":[
		{"name":"enabled","type":"bool"},
		{"name":"values","type":"bytes32[]"}
	]}
]`

var xlayerConfigABI = mustParseXLayerConfigABI()

func mustParseXLayerConfigABI() abi.ABI {
	parsed, err := abi.JSON(strings.NewReader(xlayerConfigABIJSON))
	if err != nil {
		panic(err)
	}
	return parsed
}

// xlayerConfig is the XLayerConfig precompile for chains whose initial owner
// is not configured. xlayer-reth v0.0.8 leaves the owner unset on testnet and
// mainnet, so every mutation reverts and the config storage stays empty: the
// reads below return that empty state without touching the state database.
// It costs no gas.
type xlayerConfig struct {
	static   bool
	indirect bool
}

// xlayerConfigFor binds the call context to the XLayerConfig precompile, which
// rejects DELEGATECALL/CALLCODE and answers mutations differently in a static
// context. The v2 precompile also gets the EVM and the caller, for its state
// access and its caller check, and so does the policy ecrecover. caller is the
// caller the precompile sees: for a DELEGATECALL, the caller of the delegating
// frame. Other precompiles are returned unchanged.
func xlayerConfigFor(p PrecompiledContract, evm *EVM, caller common.Address, static, indirect bool) PrecompiledContract {
	switch p := p.(type) {
	case *xlayerConfig:
		return &xlayerConfig{static: static, indirect: indirect}
	case *xlayerConfigV2:
		return &xlayerConfigV2{evm: evm, caller: caller, static: static, indirect: indirect}
	case *xlayerPolicyEcrecover:
		return &xlayerPolicyEcrecover{policy: p.policy, evm: evm, caller: caller}
	}
	return p
}

func (c *xlayerConfig) RequiredGas([]byte) uint64 {
	return 0
}

func (c *xlayerConfig) Run(input []byte) ([]byte, error) {
	if c.indirect {
		return xlayerConfigRevert("delegatecall/callcode not allowed")
	}
	if len(input) < 4 {
		return xlayerConfigRevert("invalid calldata")
	}
	method, err := xlayerConfigABI.MethodById(input[:4])
	if err != nil {
		return xlayerConfigRevert("invalid calldata")
	}
	args, err := method.Inputs.Unpack(input[4:])
	if err != nil {
		return xlayerConfigRevert("invalid calldata")
	}

	switch method.Name {
	case "owner":
		return make([]byte, 32), nil
	case "getConfig":
		return xlayerConfigWords(0x40, 0x80, 1, 0, 0), nil
	case "getFeatureEnabled":
		if featureBit := args[0].(*big.Int); !featureBit.IsUint64() {
			return xlayerConfigRevert("value does not fit in usize")
		}
		return xlayerConfigWords(0, 0x40, 0), nil
	default:
		if c.static {
			return xlayerConfigRevert("state-changing call in static context")
		}
		return xlayerConfigRevert("initial owner not configured")
	}
}

func (c *xlayerConfig) Name() string {
	return "XLAYER_CONFIG"
}

func xlayerConfigRevert(reason string) ([]byte, error) {
	return []byte(reason), ErrExecutionReverted
}

// xlayerConfigWords ABI-encodes a sequence of small static words.
func xlayerConfigWords(words ...byte) []byte {
	encoded := make([]byte, 32*len(words))
	for i, word := range words {
		encoded[32*i+31] = word
	}
	return encoded
}
