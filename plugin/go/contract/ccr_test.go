package contract

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/canopy-chain-registry/canopy-chain-registry/plugin/go/ccr"
)

// fakeState is an in-memory stateBackend used to unit-test the CCR Deliver handlers without a node.
type fakeState struct {
	m map[string][]byte
}

func newFakeState() *fakeState { return &fakeState{m: map[string][]byte{}} }

func (f *fakeState) StateRead(_ *Contract, req *PluginStateReadRequest) (*PluginStateReadResponse, *PluginError) {
	resp := &PluginStateReadResponse{}
	for _, k := range req.Keys {
		var entries []*PluginStateEntry
		if v, ok := f.m[string(k.Key)]; ok {
			entries = []*PluginStateEntry{{Key: k.Key, Value: v}}
		}
		resp.Results = append(resp.Results, &PluginReadResult{QueryId: k.QueryId, Entries: entries})
	}
	for _, r := range req.Ranges {
		var entries []*PluginStateEntry
		for key, v := range f.m {
			if strings.HasPrefix(key, string(r.Prefix)) {
				entries = append(entries, &PluginStateEntry{Key: []byte(key), Value: v})
			}
		}
		resp.Results = append(resp.Results, &PluginReadResult{QueryId: r.QueryId, Entries: entries})
	}
	return resp, nil
}

func (f *fakeState) StateWrite(_ *Contract, req *PluginStateWriteRequest) (*PluginStateWriteResponse, *PluginError) {
	for _, s := range req.Sets {
		f.m[string(s.Key)] = s.Value
	}
	for _, d := range req.Deletes {
		delete(f.m, string(d.Key))
	}
	return &PluginStateWriteResponse{}, nil
}

// addr returns a 20-byte address filled with b.
func addr(b byte) []byte { return bytes.Repeat([]byte{b}, 20) }

var (
	admin1   = addr(1)
	admin2   = addr(2)
	outsider = addr(9)
)

// newTestContract returns a Contract wired to a fresh in-memory state, with admin1 and admin2 as the
// registry admins for the duration of the test.
func newTestContract(t *testing.T) (*Contract, *fakeState) {
	t.Helper()
	prev := admins
	admins = [][]byte{admin1, admin2}
	t.Cleanup(func() { admins = prev })
	f := newFakeState()
	return &Contract{Config: Config{ChainId: 1}, plugin: f}, f
}

// seedAccount pre-funds an account so fee charging can be exercised.
func seedAccount(f *fakeState, a []byte, amount uint64) {
	bz, _ := Marshal(&Account{Amount: amount})
	f.m[string(KeyForAccount(a))] = bz
}

func getRecord(t *testing.T, f *fakeState, chainId uint64) *ccr.ChainRecord {
	t.Helper()
	v, ok := f.m[string(ccr.KeyForChain(chainId))]
	if !ok {
		return nil
	}
	r := new(ccr.ChainRecord)
	if err := Unmarshal(v, r); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	return r
}

func getSet(t *testing.T, f *fakeState) *ccr.ChainSet {
	t.Helper()
	v, ok := f.m[string(ccr.KeyForChainSet())]
	if !ok {
		return nil
	}
	s := new(ccr.ChainSet)
	if err := Unmarshal(v, s); err != nil {
		t.Fatalf("decode set: %v", err)
	}
	return s
}

func mustRegister(t *testing.T, c *Contract, chainId uint64, name string, signer []byte) {
	t.Helper()
	resp := c.DeliverMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: chainId, Name: name, Signer: signer}, 0)
	if resp.Error != nil {
		t.Fatalf("register %d failed: %v", chainId, resp.Error)
	}
}

func expectCode(t *testing.T, got *PluginError, want *PluginError) {
	t.Helper()
	if got == nil || got.Code != want.Code {
		t.Fatalf("expected error code %d (%s), got %v", want.Code, want.Msg, got)
	}
}

func TestCCRRegisterHappyPath(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 42, "Canopy Mainnet", admin1)

	rec := getRecord(t, f, 42)
	if rec == nil || rec.ChainId != 42 || rec.Name != "Canopy Mainnet" {
		t.Fatalf("primary record wrong: %+v", rec)
	}
	set := getSet(t, f)
	if set == nil || !slices.Equal(set.ChainIds, []uint64{42}) {
		t.Fatalf("chain set wrong: %+v", set)
	}
}

func TestCCRDuplicateRegistration(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 42, "first", admin1)
	// a different admin cannot take an already registered chain id either
	resp := c.DeliverMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 42, Name: "second", Signer: admin2}, 0)
	expectCode(t, resp.Error, ErrChainExists())
	if rec := getRecord(t, f, 42); rec.Name != "first" {
		t.Fatalf("existing record was overwritten: %+v", rec)
	}
}

func TestCCRNonAdminRejected(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 42, "chain", admin1)

	// Check rejects every write from a non-admin
	expectCode(t, c.CheckMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 7, Name: "x", Signer: outsider}).Error, ErrNotChainAdmin())
	expectCode(t, c.CheckMessageUpdateChain(&ccr.MessageUpdateChain{ChainId: 42, NewName: "x", Signer: outsider}).Error, ErrNotChainAdmin())
	expectCode(t, c.CheckMessageDeleteChain(&ccr.MessageDeleteChain{ChainId: 42, Signer: outsider}).Error, ErrNotChainAdmin())

	// Deliver re-checks the permission too
	expectCode(t, c.DeliverMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 7, Name: "x", Signer: outsider}, 0).Error, ErrNotChainAdmin())
	expectCode(t, c.DeliverMessageUpdateChain(&ccr.MessageUpdateChain{ChainId: 42, NewName: "x", Signer: outsider}, 0).Error, ErrNotChainAdmin())
	expectCode(t, c.DeliverMessageDeleteChain(&ccr.MessageDeleteChain{ChainId: 42, Signer: outsider}, 0).Error, ErrNotChainAdmin())

	if getRecord(t, f, 7) != nil {
		t.Fatal("non-admin registration was persisted")
	}
	if rec := getRecord(t, f, 42); rec == nil || rec.Name != "chain" {
		t.Fatalf("non-admin modified an existing record: %+v", rec)
	}
}

func TestCCRUpdateByAnyAdmin(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 42, "old name", admin1)
	// admin2 did not register the chain id but may still edit it
	resp := c.DeliverMessageUpdateChain(&ccr.MessageUpdateChain{ChainId: 42, NewName: "new name", Signer: admin2}, 0)
	if resp.Error != nil {
		t.Fatalf("update failed: %v", resp.Error)
	}
	if rec := getRecord(t, f, 42); rec.Name != "new name" || rec.ChainId != 42 {
		t.Fatalf("primary not updated: %+v", rec)
	}
	if set := getSet(t, f); !slices.Equal(set.ChainIds, []uint64{42}) {
		t.Fatalf("set changed on update: %+v", set)
	}
}

func TestCCRUpdateMissing(t *testing.T) {
	c, _ := newTestContract(t)
	resp := c.DeliverMessageUpdateChain(&ccr.MessageUpdateChain{ChainId: 404, NewName: "ghost", Signer: admin1}, 0)
	expectCode(t, resp.Error, ErrChainNotFound())
}

func TestCCRDeleteByAnyAdminAndReRegister(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 42, "chain", admin1)
	if resp := c.DeliverMessageDeleteChain(&ccr.MessageDeleteChain{ChainId: 42, Signer: admin2}, 0); resp.Error != nil {
		t.Fatalf("delete failed: %v", resp.Error)
	}
	if getRecord(t, f, 42) != nil {
		t.Fatal("primary record not deleted")
	}
	// the only chain id was removed -> set key removed entirely (no orphans)
	if getSet(t, f) != nil {
		t.Fatal("empty set not removed")
	}
	// the chain id is free to be taken again
	mustRegister(t, c, 42, "reborn", admin1)
	if rec := getRecord(t, f, 42); rec.Name != "reborn" {
		t.Fatalf("re-registration wrong: %+v", rec)
	}
}

func TestCCRDeleteMissing(t *testing.T) {
	c, _ := newTestContract(t)
	resp := c.DeliverMessageDeleteChain(&ccr.MessageDeleteChain{ChainId: 404, Signer: admin1}, 0)
	expectCode(t, resp.Error, ErrChainNotFound())
}

func TestCCRMultipleChainsSortedSet(t *testing.T) {
	c, f := newTestContract(t)
	// register in non-sorted order to confirm the set is canonicalized
	mustRegister(t, c, 300, "c", admin1)
	mustRegister(t, c, 1, "a", admin2)
	mustRegister(t, c, 20, "b", admin1)

	if set := getSet(t, f); set == nil || !slices.Equal(set.ChainIds, []uint64{1, 20, 300}) {
		t.Fatalf("set not sorted canonical: %+v", set)
	}
	// delete the middle one -> remaining two, set still present
	if resp := c.DeliverMessageDeleteChain(&ccr.MessageDeleteChain{ChainId: 20, Signer: admin1}, 0); resp.Error != nil {
		t.Fatalf("delete 20 failed: %v", resp.Error)
	}
	if set := getSet(t, f); set == nil || !slices.Equal(set.ChainIds, []uint64{1, 300}) {
		t.Fatalf("set after delete wrong: %+v", set)
	}
}

func TestCCRValidation(t *testing.T) {
	if ccr.ValidateChainId(0) {
		t.Fatal("expected chain id 0 to be invalid")
	}
	bad := []string{
		"",                      // empty
		" leading",              // leading space
		"trailing ",             // trailing space
		"semi;colon",            // illegal char
		"tab\tname",             // control char
		"ünïcode",               // non-ascii
		strings.Repeat("a", 65), // too long
	}
	for _, name := range bad {
		if ccr.ValidateChainName(name) {
			t.Fatalf("expected %q to be invalid", name)
		}
	}
	good := []string{"a", "Canopy Mainnet", "chain-1_test.v2", strings.Repeat("a", 64)}
	for _, name := range good {
		if !ccr.ValidateChainName(name) {
			t.Fatalf("expected %q to be valid", name)
		}
	}
}

func TestCCRCheckRejectsInvalidInput(t *testing.T) {
	c, _ := newTestContract(t)
	expectCode(t, c.CheckMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 0, Name: "x", Signer: admin1}).Error, ErrInvalidChainId())
	expectCode(t, c.CheckMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 1, Name: "", Signer: admin1}).Error, ErrInvalidChainName())
	expectCode(t, c.CheckMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 1, Name: "x", Signer: []byte{1, 2}}).Error, ErrInvalidAddress())
	// valid: returns the admin as the authorized signer
	resp := c.CheckMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 1, Name: "x", Signer: admin1})
	if resp.Error != nil || len(resp.AuthorizedSigners) != 1 || !bytes.Equal(resp.AuthorizedSigners[0], admin1) {
		t.Fatalf("unexpected check response: %+v", resp)
	}
}

func TestCCRInsufficientFundsForFee(t *testing.T) {
	c, f := newTestContract(t)
	// admin has only 5 but the fee is 10
	seedAccount(f, admin1, 5)
	resp := c.DeliverMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 1, Name: "x", Signer: admin1}, 10)
	expectCode(t, resp.Error, ErrInsufficientFunds())
	// with enough funds, the fee is deducted and credited to the pool
	seedAccount(f, admin1, 100)
	if resp = c.DeliverMessageRegisterChain(&ccr.MessageRegisterChain{ChainId: 1, Name: "x", Signer: admin1}, 10); resp.Error != nil {
		t.Fatalf("register with funds failed: %v", resp.Error)
	}
	acc := new(Account)
	_ = Unmarshal(f.m[string(KeyForAccount(admin1))], acc)
	if acc.Amount != 90 {
		t.Fatalf("expected admin balance 90 after fee, got %d", acc.Amount)
	}
	pool := new(Pool)
	_ = Unmarshal(f.m[string(KeyForFeePool(1))], pool)
	if pool.Amount != 10 {
		t.Fatalf("expected fee pool 10, got %d", pool.Amount)
	}
}

func TestCCRDefaultAdminsDecode(t *testing.T) {
	if len(mustDecodeAdmins(AdminAddresses)) != len(AdminAddresses) {
		t.Fatal("hard-coded admin list did not decode")
	}
}
