package contract

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/canopy-chain-registry/canopy-chain-registry/plugin/go/ccr"
)

// fakeProofQuerier serves proven reads from a fakeState, recording the heights it was asked for.
type fakeProofQuerier struct {
	state    *fakeState
	resolved uint64
	heights  []uint64
	keys     [][]byte
}

func (f *fakeProofQuerier) QueryStateWithProof(height uint64, key []byte) (*StateProof, *PluginError) {
	f.heights = append(f.heights, height)
	v, ok := f.state.m[string(key)]
	return &StateProof{Value: v, Exists: ok, Proof: []*ProofNode{{Key: key}}, StateRoot: []byte("root"), Height: f.resolved}, nil
}

func (f *fakeProofQuerier) QueryStatesWithProof(height uint64, keys [][]byte) (*StatesProof, *PluginError) {
	f.heights = append(f.heights, height)
	f.keys = keys
	out := &StatesProof{StateRoot: []byte("root"), Height: f.resolved}
	for _, k := range keys {
		v, ok := f.state.m[string(k)]
		out.Keys = append(out.Keys, &KeyProof{Value: v, Exists: ok, Proof: []*ProofNode{{Key: k}}})
	}
	return out, nil
}

func TestPageBounds(t *testing.T) {
	cases := []struct {
		total, page, perPage, start, end int
	}{
		{0, 1, 10, 0, 0},
		{5, 1, 10, 0, 5},
		{25, 1, 10, 0, 10},
		{25, 3, 10, 20, 25},
		{25, 4, 10, 25, 25},
		{20, 2, 10, 10, 20},
		{20, 3, 10, 20, 20},
		{7, 1_000_000_000, 100, 7, 7},
	}
	for _, c := range cases {
		start, end := pageBounds(c.total, c.page, c.perPage)
		if start != c.start || end != c.end {
			t.Errorf("pageBounds(%d,%d,%d) = [%d,%d), want [%d,%d)", c.total, c.page, c.perPage, start, end, c.start, c.end)
		}
	}
}

func TestParsePagination(t *testing.T) {
	cases := []struct {
		page, perPage         string
		wantPage, wantPerPage int
		ok                    bool
	}{
		{"", "", 1, 10, true},
		{"3", "", 3, 10, true},
		{"", "100", 1, 100, true},
		{"2", "1", 2, 1, true},
		{"0", "", 0, 0, false},
		{"-1", "", 0, 0, false},
		{"x", "", 0, 0, false},
		{"", "0", 0, 0, false},
		{"", "101", 0, 0, false},
		{"", "ten", 0, 0, false},
	}
	for _, c := range cases {
		page, perPage, ok := parsePagination(c.page, c.perPage)
		if ok != c.ok || page != c.wantPage || perPage != c.wantPerPage {
			t.Errorf("parsePagination(%q,%q) = (%d,%d,%v), want (%d,%d,%v)", c.page, c.perPage, page, perPage, ok, c.wantPage, c.wantPerPage, c.ok)
		}
	}
}

func TestListChainsPage(t *testing.T) {
	c, f := newTestContract(t)
	for _, id := range []uint64{30, 10, 50, 20, 40} {
		mustRegister(t, c, id, "chain", admin1)
	}
	q := &fakeProofQuerier{state: f, resolved: 77}

	resp, err := listChainsPage(q, 0, 2, 2)
	if err != nil {
		t.Fatalf("listChainsPage: %v", err)
	}
	if resp.Height != 77 || resp.TotalCount != 5 || resp.TotalPages != 3 || resp.PageNumber != 2 || resp.PerPage != 2 {
		t.Fatalf("unexpected page metadata: %+v", resp)
	}
	if len(resp.Results) != 2 || resp.Results[0].ChainId != 30 || resp.Results[1].ChainId != 40 {
		t.Fatalf("unexpected rows: %+v", resp.Results)
	}
	// the rows must be read at the height the set read resolved to, not the requested one
	if len(q.heights) != 2 || q.heights[0] != 0 || q.heights[1] != 77 {
		t.Fatalf("unexpected query heights: %v", q.heights)
	}
	for i, row := range resp.Results {
		if !bytes.Equal(row.Key, ccr.KeyForChain(row.ChainId)) || !bytes.Equal(q.keys[i], row.Key) {
			t.Fatalf("row %d key mismatch", i)
		}
		if row.Name != "chain" || len(row.Value) == 0 || len(row.Proof) != 1 {
			t.Fatalf("row %d incomplete: %+v", i, row)
		}
	}
	if !bytes.Equal(resp.ChainSet.Key, ccr.KeyForChainSet()) || len(resp.ChainSet.Value) == 0 {
		t.Fatalf("chain set not populated: %+v", resp.ChainSet)
	}
}

func TestListChainsPagePastEnd(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 1, "only", admin1)
	q := &fakeProofQuerier{state: f, resolved: 5}

	resp, err := listChainsPage(q, 0, 2, 10)
	if err != nil {
		t.Fatalf("listChainsPage: %v", err)
	}
	if resp.TotalCount != 1 || resp.TotalPages != 1 || len(resp.Results) != 0 {
		t.Fatalf("expected empty page past the end: %+v", resp)
	}
	if len(q.heights) != 1 {
		t.Fatalf("rows must not be queried for an empty page, got %d queries", len(q.heights))
	}
}

func TestListChainsPageEmptyRegistry(t *testing.T) {
	q := &fakeProofQuerier{state: newFakeState(), resolved: 3}
	resp, err := listChainsPage(q, 0, 1, 10)
	if err != nil {
		t.Fatalf("listChainsPage: %v", err)
	}
	if resp.TotalCount != 0 || resp.TotalPages != 0 || len(resp.Results) != 0 || len(resp.ChainSet.Value) != 0 {
		t.Fatalf("expected an empty registry page: %+v", resp)
	}
	body, _ := json.Marshal(resp)
	if !bytes.Contains(body, []byte(`"results":[]`)) {
		t.Fatalf("results must serialize as an empty array: %s", body)
	}
}

func TestListChainsPageMissingRecord(t *testing.T) {
	c, f := newTestContract(t)
	mustRegister(t, c, 1, "a", admin1)
	delete(f.m, string(ccr.KeyForChain(1)))
	if _, err := listChainsPage(&fakeProofQuerier{state: f}, 0, 1, 10); err == nil || err.Code != ErrChainNotFound().Code {
		t.Fatalf("expected chain-not-found for a set id without a record, got %v", err)
	}
}

func TestHandleListChainsRejectsBadPagination(t *testing.T) {
	p := &Plugin{}
	for _, query := range []string{"perPage=0", "perPage=101", "page=0", "page=abc", "perPage=-5"} {
		rec := httptest.NewRecorder()
		p.handleListChains(rec, httptest.NewRequest(http.MethodGet, "/v1/query/ccr/chains?"+query, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", query, rec.Code)
		}
	}
}
