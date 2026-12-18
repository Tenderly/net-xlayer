package vm

import (
	"errors"
	"fmt"

	"github.com/tenderly/net-xlayer/common"
	"github.com/tenderly/net-xlayer/core/types"
	"github.com/tenderly/net-xlayer/crypto"
)

// The EOA sign policy features of XLayerConfig v2. They match okx/optimism
// rust/op-revm/src/xlayer_eoa_policy.rs, rust/op-revm/src/handler.rs and
// rust/alloy-op-evm/src/xlayer_precompiles.rs.
//
// Each feature takes its policy contract from the low 20 bytes of its first
// config value, and is off when its bit is clear or that address is zero:
//
//   - EOA sign policy (bit 5): a message whose sender the policy contract
//     disables is invalid. A deposit is then included as a failed deposit.
//   - EIP-7702 authority guard (bit 6): a set-code message with a disabled
//     authority is invalid, whatever the outcome of that authorization.
//   - Ecrecover policy (bit 7): ecrecover reverts when it recovers a disabled
//     signer, unless the policy contract opened the transaction-scoped
//     allowance of the calling address in its transient storage.
//
// The checks charge no gas and write nothing. The policy storage they read
// goes through the transaction journal upstream, so the policy account and the
// slots read stay warm for the rest of the transaction.

var (
	// ErrXLayerEOASignDisabled is returned for a message whose sender the EOA
	// sign policy disables.
	ErrXLayerEOASignDisabled = errors.New("eoa sign disabled")

	// ErrXLayerAuthoritySignDisabled is returned for a set-code message with an
	// authority that the EIP-7702 authority guard disables.
	ErrXLayerAuthoritySignDisabled = errors.New("eoa authorization signer disabled")

	errXLayerPolicyUnbound = errors.New("xlayer ecrecover policy called without an EVM")
)

// Storage slots of the policy contract.
var (
	// xlayerPolicyEnabledSlot holds the global switch of the policy contract.
	xlayerPolicyEnabledSlot = common.HexToHash("0xbbd2bb1ae25990e553c061dfce2f6dfe75631151a9cc73564ed5dc376e51ab2b")
	// xlayerEOASignDisabledSlot is the base slot of the per-account switch.
	xlayerEOASignDisabledSlot = common.HexToHash("0x4cddc5d73c4f329acdcdb5e7ffc23a678b9d3cf0acbabfb935156bf9d8dd9b06")
	// xlayerEcrecoverTxScope is the base transient slot of the per-caller
	// ecrecover allowance.
	xlayerEcrecoverTxScope = common.HexToHash("0x3142e8c6be93a73da380ca9dceea492c92eac451c61c19026656f6b111fc925c")

	xlayerPolicyOne = common.BigToHash(common.Big1)
)

// xlayerAddressMappingKey returns keccak256(abi.encode(account, slot)), the
// Solidity slot of mapping(address => ...) entry account at slot.
func xlayerAddressMappingKey(account common.Address, slot common.Hash) common.Hash {
	var encoded [64]byte
	copy(encoded[12:32], account[:])
	copy(encoded[32:], slot[:])
	return crypto.Keccak256Hash(encoded[:])
}

// xlayerEOASignDisabledKey returns the slot of the per-account switch of account.
func xlayerEOASignDisabledKey(account common.Address) common.Hash {
	return xlayerAddressMappingKey(account, xlayerEOASignDisabledSlot)
}

// xlayerEcrecoverTxKey returns the transient slot of the ecrecover allowance of caller.
func xlayerEcrecoverTxKey(caller common.Address) common.Hash {
	return xlayerAddressMappingKey(caller, xlayerEcrecoverTxScope)
}

// XLayerPolicyReads is the policy storage that one policy check read. The
// zero value read nothing.
type XLayerPolicyReads struct {
	policy common.Address
	slots  []common.Hash
}

// Warm adds the policy account and the slots read to the access list.
func (r *XLayerPolicyReads) Warm(statedb StateDB) {
	if r.policy == (common.Address{}) {
		return
	}
	statedb.AddAddressToAccessList(r.policy)
	for _, slot := range r.slots {
		statedb.AddSlotToAccessList(r.policy, slot)
	}
}

// readXLayerEOASignDisabled reports whether policy disables account, as
// eoa_sign_disabled_at upstream: it reads the global switch, and the switch
// of account only when the global switch is 1. Each switch is on only at 1.
func readXLayerEOASignDisabled(statedb StateDB, policy, account common.Address) (bool, XLayerPolicyReads) {
	reads := XLayerPolicyReads{policy: policy, slots: []common.Hash{xlayerPolicyEnabledSlot}}
	if statedb.GetState(policy, xlayerPolicyEnabledSlot) != xlayerPolicyOne {
		return false, reads
	}
	key := xlayerEOASignDisabledKey(account)
	reads.slots = append(reads.slots, key)
	return statedb.GetState(policy, key) == xlayerPolicyOne, reads
}

// XLayerCheckSender applies the EOA sign policy (bit 5) to the sender of a
// message. It returns the policy storage it read. The caller warms it with Warm
// once the access list of the message is prepared.
func (evm *EVM) XLayerCheckSender(sender common.Address) (XLayerPolicyReads, error) {
	if evm.xlayerConfig == nil || evm.xlayerConfig.eoaSignPolicy == (common.Address{}) {
		return XLayerPolicyReads{}, nil
	}
	disabled, reads := readXLayerEOASignDisabled(evm.StateDB, evm.xlayerConfig.eoaSignPolicy, sender)
	if disabled {
		return reads, fmt.Errorf("%w: address %v", ErrXLayerEOASignDisabled, sender.Hex())
	}
	return reads, nil
}

// XLayerCheckAuthorities applies the EIP-7702 authority guard (bit 6) to the
// authorization list of a set-code message. It checks the authority of every
// authorization whose signature recovers, in list order, and warms the policy
// storage it reads. Call it after the access list of the message is prepared
// and before any authorization is applied.
func (evm *EVM) XLayerCheckAuthorities(auths []types.SetCodeAuthorization) error {
	if evm.xlayerConfig == nil || evm.xlayerConfig.authorityGuardPolicy == (common.Address{}) {
		return nil
	}
	policy := evm.xlayerConfig.authorityGuardPolicy
	for i := range auths {
		authority, err := auths[i].Authority()
		if err != nil {
			continue
		}
		disabled, reads := readXLayerEOASignDisabled(evm.StateDB, policy, authority)
		reads.Warm(evm.StateDB)
		if disabled {
			return fmt.Errorf("%w: authority %v", ErrXLayerAuthoritySignDisabled, authority.Hex())
		}
	}
	return nil
}

// xlayerPolicyEcrecover is ecrecover under the ecrecover policy (bit 7), as
// policy_ecrecover upstream. The instance in the block config is unbound; the
// EVM binds a copy to each call through xlayerConfigFor.
type xlayerPolicyEcrecover struct {
	policy common.Address
	evm    *EVM
	// caller is the address the precompile sees as its caller: for a
	// DELEGATECALL, the caller of the delegating frame.
	caller common.Address
}

func (c *xlayerPolicyEcrecover) RequiredGas(input []byte) uint64 {
	return new(ecrecover).RequiredGas(input)
}

// Run returns the stock ecrecover output, or reverts with empty output when
// the recovered signer is disabled and the caller has no allowance. The policy
// reads charge no gas. They warm the policy account and the slots read, which
// a revert of this call undoes.
func (c *xlayerPolicyEcrecover) Run(input []byte) ([]byte, error) {
	if c.evm == nil {
		return nil, errXLayerPolicyUnbound
	}
	output, err := new(ecrecover).Run(input)
	if err != nil || len(output) < 32 {
		return output, err
	}
	statedb := c.evm.StateDB
	statedb.AddSlotToAccessList(c.policy, xlayerPolicyEnabledSlot)
	if statedb.GetState(c.policy, xlayerPolicyEnabledSlot) == (common.Hash{}) {
		return output, nil
	}
	key := xlayerEOASignDisabledKey(common.BytesToAddress(output[12:32]))
	statedb.AddSlotToAccessList(c.policy, key)
	if statedb.GetState(c.policy, key) == (common.Hash{}) ||
		statedb.GetTransientState(c.policy, xlayerEcrecoverTxKey(c.caller)) != (common.Hash{}) {
		return output, nil
	}
	return nil, ErrExecutionReverted
}

func (c *xlayerPolicyEcrecover) Name() string {
	return new(ecrecover).Name()
}
