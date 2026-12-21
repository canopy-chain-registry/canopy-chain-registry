package contract

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"slices"

	"github.com/canopy-chain-registry/canopy-chain-registry/plugin/go/ccr"
)

/*
This file implements the Canopy Chain Registry (CCR) contract handlers: a permissioned mapping from
chain ids (positive integers) to human-readable chain names, with trustless, Merkle-verifiable lookups.

The CCR wire types (messages + records) and the canonical key layout live in the standalone `ccr`
package so an external verifier can import them without pulling in the plugin. This file only holds
the stateful plugin logic (the Check and Deliver handlers) built on top of them.

PERMISSIONS: only the addresses in AdminAddresses may register, update or delete chain ids, and any
admin may modify any chain id. Everyone else can only read via the plugin's GET endpoints.

Every write keeps both CCR stores in sync atomically (a single StateWrite with sets+deletes). The
ChainSet value is kept sorted/de-duplicated so its serialization is reproducible by a client.
*/

// AdminAddresses are the hex-encoded 20-byte addresses allowed to register, update and delete chain
// ids. Changing this list changes consensus rules, so every node on the chain must run the same list.
var AdminAddresses = []string{
	"12ca7f863e452003a5689e37dafd741a7205408c",
	"31c1c98aa2d866d1315698aab935f5129ed97f6c",
}

// admins is the decoded form of AdminAddresses.
var admins = mustDecodeAdmins(AdminAddresses)

// mustDecodeAdmins() decodes the hard-coded admin list, panicking at startup on a malformed entry.
func mustDecodeAdmins(hexAddrs []string) [][]byte {
	out := make([][]byte, 0, len(hexAddrs))
	for _, h := range hexAddrs {
		a, err := hex.DecodeString(h)
		if err != nil || len(a) != 20 {
			panic(fmt.Sprintf("invalid CCR admin address %q", h))
		}
		out = append(out, a)
	}
	return out
}

// isAdmin() reports whether addr is one of the hard-coded registry admins.
func isAdmin(addr []byte) bool {
	return slices.ContainsFunc(admins, func(a []byte) bool { return bytes.Equal(a, addr) })
}

// addChainId() inserts id into a sorted, de-duplicated slice, keeping it canonical.
func addChainId(ids []uint64, id uint64) []uint64 {
	idx, found := slices.BinarySearch(ids, id)
	if found {
		return ids
	}
	return slices.Insert(ids, idx, id)
}

// removeChainId() removes id from a sorted slice (no-op if absent).
func removeChainId(ids []uint64, id uint64) []uint64 {
	if idx, found := slices.BinarySearch(ids, id); found {
		return slices.Delete(ids, idx, idx+1)
	}
	return ids
}

// validateSigner() checks the signer is a well-formed address that belongs to an admin.
func validateSigner(signer []byte) *PluginError {
	if len(signer) != 20 {
		return ErrInvalidAddress()
	}
	if !isAdmin(signer) {
		return ErrNotChainAdmin()
	}
	return nil
}

// ccrRead() reads a batch of keys from state and returns their raw values in the same order
// (nil for an absent key).
func (c *Contract) ccrRead(keys ...[]byte) ([][]byte, *PluginError) {
	reads := make([]*PluginKeyRead, len(keys))
	ids := make([]uint64, len(keys))
	for i, k := range keys {
		ids[i] = rand.Uint64()
		reads[i] = &PluginKeyRead{QueryId: ids[i], Key: k}
	}
	resp, err := c.plugin.StateRead(c, &PluginStateReadRequest{Keys: reads})
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	out := make([][]byte, len(keys))
	for _, r := range resp.Results {
		if len(r.Entries) == 0 {
			continue
		}
		for i, id := range ids {
			if r.QueryId == id {
				out[i] = r.Entries[0].Value
				break
			}
		}
	}
	return out, nil
}

// chargeFee() deducts the fee from the signer account and credits the fee pool. It returns the
// updated, marshaled signer account and fee pool bytes, or an error if the signer can't cover the fee.
func (c *Contract) chargeFee(signerBytes, feePoolBytes []byte, fee uint64) (signerBz, feePoolBz []byte, err *PluginError) {
	signer, feePool := new(Account), new(Pool)
	if err = Unmarshal(signerBytes, signer); err != nil {
		return
	}
	if err = Unmarshal(feePoolBytes, feePool); err != nil {
		return
	}
	// signer must be able to cover the fee
	if signer.Amount < fee {
		return nil, nil, ErrInsufficientFunds()
	}
	// overflow guard for the fee pool
	if feePool.Amount > math.MaxUint64-fee {
		return nil, nil, ErrInvalidAmount()
	}
	signer.Amount -= fee
	feePool.Amount += fee
	if signerBz, err = Marshal(signer); err != nil {
		return
	}
	if feePoolBz, err = Marshal(feePool); err != nil {
		return
	}
	return signerBz, feePoolBz, nil
}

// CheckMessageRegisterChain() statelessly validates a 'register chain' message.
func (c *Contract) CheckMessageRegisterChain(msg *ccr.MessageRegisterChain) *PluginCheckResponse {
	if !ccr.ValidateChainId(msg.ChainId) {
		return &PluginCheckResponse{Error: ErrInvalidChainId()}
	}
	if !ccr.ValidateChainName(msg.Name) {
		return &PluginCheckResponse{Error: ErrInvalidChainName()}
	}
	if err := validateSigner(msg.Signer); err != nil {
		return &PluginCheckResponse{Error: err}
	}
	return &PluginCheckResponse{AuthorizedSigners: [][]byte{msg.Signer}}
}

// CheckMessageUpdateChain() statelessly validates an 'update chain' message.
func (c *Contract) CheckMessageUpdateChain(msg *ccr.MessageUpdateChain) *PluginCheckResponse {
	if !ccr.ValidateChainId(msg.ChainId) {
		return &PluginCheckResponse{Error: ErrInvalidChainId()}
	}
	if !ccr.ValidateChainName(msg.NewName) {
		return &PluginCheckResponse{Error: ErrInvalidChainName()}
	}
	if err := validateSigner(msg.Signer); err != nil {
		return &PluginCheckResponse{Error: err}
	}
	return &PluginCheckResponse{AuthorizedSigners: [][]byte{msg.Signer}}
}

// CheckMessageDeleteChain() statelessly validates a 'delete chain' message.
func (c *Contract) CheckMessageDeleteChain(msg *ccr.MessageDeleteChain) *PluginCheckResponse {
	if !ccr.ValidateChainId(msg.ChainId) {
		return &PluginCheckResponse{Error: ErrInvalidChainId()}
	}
	if err := validateSigner(msg.Signer); err != nil {
		return &PluginCheckResponse{Error: err}
	}
	return &PluginCheckResponse{AuthorizedSigners: [][]byte{msg.Signer}}
}

// DeliverMessageRegisterChain() registers a new chain id, failing if it is already taken. It writes
// the primary record and the updated chain set atomically.
func (c *Contract) DeliverMessageRegisterChain(msg *ccr.MessageRegisterChain, fee uint64) *PluginDeliverResponse {
	// defensive re-validation (Check already ran statelessly)
	if !ccr.ValidateChainId(msg.ChainId) {
		return &PluginDeliverResponse{Error: ErrInvalidChainId()}
	}
	if !ccr.ValidateChainName(msg.Name) {
		return &PluginDeliverResponse{Error: ErrInvalidChainName()}
	}
	if err := validateSigner(msg.Signer); err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	chainKey := ccr.KeyForChain(msg.ChainId)
	setKey := ccr.KeyForChainSet()
	signerKey := KeyForAccount(msg.Signer)
	feePoolKey := KeyForFeePool(c.Config.ChainId)
	// read current state
	vals, err := c.ccrRead(chainKey, setKey, signerKey, feePoolKey)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	chainBytes, setBytes, signerBytes, feePoolBytes := vals[0], vals[1], vals[2], vals[3]
	// the chain id must not already be taken
	if len(chainBytes) != 0 {
		return &PluginDeliverResponse{Error: ErrChainExists()}
	}
	// charge the transaction fee to the signer
	signerBz, feePoolBz, err := c.chargeFee(signerBytes, feePoolBytes, fee)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	recordBytes, err := Marshal(&ccr.ChainRecord{ChainId: msg.ChainId, Name: msg.Name})
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	// add the chain id to the global set commitment
	set := new(ccr.ChainSet)
	if err = Unmarshal(setBytes, set); err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	set.ChainIds = addChainId(set.ChainIds, msg.ChainId)
	setBz, err := Marshal(set)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	// write all records atomically
	resp, err := c.plugin.StateWrite(c, &PluginStateWriteRequest{Sets: []*PluginSetOp{
		{Key: feePoolKey, Value: feePoolBz},
		{Key: signerKey, Value: signerBz},
		{Key: chainKey, Value: recordBytes},
		{Key: setKey, Value: setBz},
	}})
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	return &PluginDeliverResponse{Error: resp.Error}
}

// DeliverMessageUpdateChain() changes the name of an existing chain id. The chain set is untouched
// since the set of registered ids does not change.
func (c *Contract) DeliverMessageUpdateChain(msg *ccr.MessageUpdateChain, fee uint64) *PluginDeliverResponse {
	if !ccr.ValidateChainId(msg.ChainId) {
		return &PluginDeliverResponse{Error: ErrInvalidChainId()}
	}
	if !ccr.ValidateChainName(msg.NewName) {
		return &PluginDeliverResponse{Error: ErrInvalidChainName()}
	}
	if err := validateSigner(msg.Signer); err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	chainKey := ccr.KeyForChain(msg.ChainId)
	signerKey := KeyForAccount(msg.Signer)
	feePoolKey := KeyForFeePool(c.Config.ChainId)
	// read the primary record + fee accounts
	vals, err := c.ccrRead(chainKey, signerKey, feePoolKey)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	chainBytes, signerBytes, feePoolBytes := vals[0], vals[1], vals[2]
	// the chain id must exist
	if len(chainBytes) == 0 {
		return &PluginDeliverResponse{Error: ErrChainNotFound()}
	}
	// charge the transaction fee to the signer
	signerBz, feePoolBz, err := c.chargeFee(signerBytes, feePoolBytes, fee)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	recordBytes, err := Marshal(&ccr.ChainRecord{ChainId: msg.ChainId, Name: msg.NewName})
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	resp, err := c.plugin.StateWrite(c, &PluginStateWriteRequest{Sets: []*PluginSetOp{
		{Key: feePoolKey, Value: feePoolBz},
		{Key: signerKey, Value: signerBz},
		{Key: chainKey, Value: recordBytes},
	}})
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	return &PluginDeliverResponse{Error: resp.Error}
}

// DeliverMessageDeleteChain() removes an existing chain id, freeing it to be registered again. The
// primary record is removed and the id is dropped from the chain set (which is deleted entirely if
// it becomes empty).
func (c *Contract) DeliverMessageDeleteChain(msg *ccr.MessageDeleteChain, fee uint64) *PluginDeliverResponse {
	if !ccr.ValidateChainId(msg.ChainId) {
		return &PluginDeliverResponse{Error: ErrInvalidChainId()}
	}
	if err := validateSigner(msg.Signer); err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	chainKey := ccr.KeyForChain(msg.ChainId)
	setKey := ccr.KeyForChainSet()
	signerKey := KeyForAccount(msg.Signer)
	feePoolKey := KeyForFeePool(c.Config.ChainId)
	// read the primary record, the chain set + fee accounts
	vals, err := c.ccrRead(chainKey, setKey, signerKey, feePoolKey)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	chainBytes, setBytes, signerBytes, feePoolBytes := vals[0], vals[1], vals[2], vals[3]
	// the chain id must exist
	if len(chainBytes) == 0 {
		return &PluginDeliverResponse{Error: ErrChainNotFound()}
	}
	// charge the transaction fee to the signer
	signerBz, feePoolBz, err := c.chargeFee(signerBytes, feePoolBytes, fee)
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	set := new(ccr.ChainSet)
	if err = Unmarshal(setBytes, set); err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	set.ChainIds = removeChainId(set.ChainIds, msg.ChainId)
	// base writes: fee accounts; base deletes: primary record
	sets := []*PluginSetOp{
		{Key: feePoolKey, Value: feePoolBz},
		{Key: signerKey, Value: signerBz},
	}
	deletes := []*PluginDeleteOp{{Key: chainKey}}
	// delete the set entirely if no chain ids remain (no orphan keys)
	if len(set.ChainIds) == 0 {
		deletes = append(deletes, &PluginDeleteOp{Key: setKey})
	} else {
		setBz, e := Marshal(set)
		if e != nil {
			return &PluginDeliverResponse{Error: e}
		}
		sets = append(sets, &PluginSetOp{Key: setKey, Value: setBz})
	}
	resp, err := c.plugin.StateWrite(c, &PluginStateWriteRequest{Sets: sets, Deletes: deletes})
	if err != nil {
		return &PluginDeliverResponse{Error: err}
	}
	return &PluginDeliverResponse{Error: resp.Error}
}
