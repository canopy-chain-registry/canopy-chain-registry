package contract

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/canopy-chain-registry/canopy-chain-registry/plugin/go/ccr"
)

/*
This file exposes the CCR read-only query endpoints on the plugin's own HTTP server. Reads are open
to everyone and are not transactions. Each response carries a merkle proof so lookups are trustless:
the client recomputes the key itself and verifies the proof against a state root it authenticates
independently.

PROOF TRANSPORT: proofs are fetched directly over the plugin<->FSM socket via the detached, read-only
query path (QueryStateWithProof, i.e. PluginQueryRequest with prove=true). The FSM generates the
membership/non-membership proof for the exact key against a committed snapshot and returns it
alongside the snapshot's state root and resolved height — all consistent at a single height.
*/

// HexBytes marshals/unmarshals JSON as a lowercase hex string (matching canopy's lib.HexBytes).
type HexBytes []byte

// MarshalJSON() serializes the bytes as a lowercase hex string.
func (h HexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }

// UnmarshalJSON() parses a lowercase hex string into bytes.
func (h *HexBytes) UnmarshalJSON(b []byte) error {
	s := new(string)
	if err := json.Unmarshal(b, s); err != nil {
		return err
	}
	d, err := hex.DecodeString(*s)
	if err != nil {
		return err
	}
	*h = d
	return nil
}

// CCRProofNode is a single sparse-merkle-tree proof node (leaf or sibling), hex-encoded for the
// client-facing JSON response. (The socket wire type is the generated ProofNode; this is its JSON view.)
type CCRProofNode struct {
	Key     HexBytes `json:"key"`
	Value   HexBytes `json:"value"`
	Bitmask int32    `json:"bitmask"`
}

// ChainResponse is the client-facing response for /v1/query/ccr/chain.
type ChainResponse struct {
	// Height: the committed height the answer was read at
	Height uint64 `json:"height"`
	// ChainId: the chain id that was looked up
	ChainId uint64 `json:"chainId"`
	// Found: whether the chain id is currently registered
	Found bool `json:"found"`
	// Name: the name associated with the chain id (only when Found)
	Name string `json:"name,omitempty"`
	// Key: the exact state key proven (the client MUST recompute and compare this, never trust it)
	Key HexBytes `json:"key"`
	// Value: the raw committed value (the marshaled ChainRecord), empty for a non-membership proof
	Value HexBytes `json:"value"`
	// StateRoot: the state root the proof commits to at Height
	StateRoot HexBytes `json:"stateRoot"`
	// Proof: the merkle membership (Found) or non-membership (!Found) proof
	Proof []CCRProofNode `json:"proof"`
}

const (
	// defaultChainsPerPage is the page size of /v1/query/ccr/chains when perPage is omitted.
	defaultChainsPerPage = 10
	// maxChainsPerPage caps perPage so a single page (one proof per row) stays bounded.
	maxChainsPerPage = 100
)

// CCRProvenValue is a single proven state entry: the key, its raw committed value and its proof.
type CCRProvenValue struct {
	// Key: the exact state key proven (the client MUST recompute and compare this)
	Key HexBytes `json:"key"`
	// Value: the raw committed value, empty for a non-membership proof
	Value HexBytes `json:"value"`
	// Proof: the merkle membership (value present) or non-membership (value empty) proof
	Proof []CCRProofNode `json:"proof"`
}

// ChainEntry is one row of a /v1/query/ccr/chains page: a registered chain id, its name and the
// proof of its committed ChainRecord.
type ChainEntry struct {
	// ChainId: the registered chain id
	ChainId uint64 `json:"chainId"`
	// Name: the name associated with the chain id
	Name string `json:"name"`
	CCRProvenValue
}

// ChainsResponse is the client-facing response for /v1/query/ccr/chains: one page of the registered
// chain ids (ascending) with their names. Everything is proven against StateRoot at Height:
//   - ChainSet proves the complete sorted id list, so a client can check TotalCount and that Results
//     is exactly the requested slice of it;
//   - each entry in Results proves its own ChainRecord (id and name).
type ChainsResponse struct {
	// Height: the committed height the answer was read at
	Height uint64 `json:"height"`
	// StateRoot: the state root every proof commits to at Height
	StateRoot HexBytes `json:"stateRoot"`
	// PageNumber: the 1-based page returned
	PageNumber int `json:"pageNumber"`
	// PerPage: the page size used (1..100)
	PerPage int `json:"perPage"`
	// TotalCount: the number of registered chain ids
	TotalCount int `json:"totalCount"`
	// TotalPages: the number of pages at PerPage (0 when nothing is registered)
	TotalPages int `json:"totalPages"`
	// ChainSet: the proven ChainSet commitment (non-membership proof when nothing is registered)
	ChainSet CCRProvenValue `json:"chainSet"`
	// Results: the page's chains, in ascending chain id order (empty past the last page)
	Results []ChainEntry `json:"results"`
}

// ccrProofQuerier is the proven, detached state read path the CCR query endpoints depend on.
type ccrProofQuerier interface {
	QueryStateWithProof(height uint64, key []byte) (*StateProof, *PluginError)
	QueryStatesWithProof(height uint64, keys [][]byte) (*StatesProof, *PluginError)
}

// RegisterCCRRoutes() registers the CCR read-only query endpoints on the given mux.
func (p *Plugin) RegisterCCRRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/query/ccr/chain", p.handleGetChain)
	mux.HandleFunc("GET /v1/query/ccr/chains", p.handleListChains)
}

// handleGetChain serves GET /v1/query/ccr/chain?id=<chainId>&height=<height>
// It returns the name registered for the chain id (or a proven not-found) plus the proof data.
func (p *Plugin) handleGetChain(w http.ResponseWriter, r *http.Request) {
	chainId, perr := strconv.ParseUint(r.URL.Query().Get("id"), 10, 64)
	height := parseHeight(r.URL.Query().Get("height"))
	// reject malformed input before any state access
	if perr != nil || !ccr.ValidateChainId(chainId) {
		writeJSONError(w, http.StatusBadRequest, "invalid chain id")
		return
	}
	key := ccr.KeyForChain(chainId)
	proof, err := p.QueryStateWithProof(height, key)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Msg)
		return
	}
	resp := &ChainResponse{
		Height:    proof.Height,
		ChainId:   chainId,
		Found:     proof.Exists,
		Key:       key,
		Value:     proof.Value,
		StateRoot: proof.StateRoot,
		Proof:     toCCRProof(proof.Proof),
	}
	// decode the name from the committed record when present
	if proof.Exists {
		rec := new(ccr.ChainRecord)
		if uerr := Unmarshal(proof.Value, rec); uerr == nil {
			resp.Name = rec.Name
		}
	}
	writeJSON(w, resp)
}

// handleListChains serves GET /v1/query/ccr/chains?page=<n>&perPage=<1..100>&height=<height>
// It returns one page of the registered chain ids with their names, plus the proofs described on
// ChainsResponse.
func (p *Plugin) handleListChains(w http.ResponseWriter, r *http.Request) {
	page, perPage, ok := parsePagination(r.URL.Query().Get("page"), r.URL.Query().Get("perPage"))
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid pagination: page must be >= 1 and perPage between 1 and 100")
		return
	}
	resp, err := listChainsPage(p, parseHeight(r.URL.Query().Get("height")), page, perPage)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Msg)
		return
	}
	writeJSON(w, resp)
}

// listChainsPage() reads the ChainSet at height, then proves the requested page's ChainRecords at
// the height that read resolved to, so the set and the rows come from the same committed state.
func listChainsPage(q ccrProofQuerier, height uint64, page, perPage int) (*ChainsResponse, *PluginError) {
	setKey := ccr.KeyForChainSet()
	setProof, err := q.QueryStateWithProof(height, setKey)
	if err != nil {
		return nil, err
	}
	var chainIds []uint64
	if setProof.Exists {
		set := new(ccr.ChainSet)
		if err = Unmarshal(setProof.Value, set); err != nil {
			return nil, err
		}
		chainIds = set.ChainIds
	}
	resp := &ChainsResponse{
		Height:     setProof.Height,
		StateRoot:  setProof.StateRoot,
		PageNumber: page,
		PerPage:    perPage,
		TotalCount: len(chainIds),
		TotalPages: (len(chainIds) + perPage - 1) / perPage,
		ChainSet:   CCRProvenValue{Key: setKey, Value: setProof.Value, Proof: toCCRProof(setProof.Proof)},
		Results:    []ChainEntry{},
	}
	start, end := pageBounds(len(chainIds), page, perPage)
	if start == end {
		return resp, nil
	}
	pageIds := chainIds[start:end]
	keys := make([][]byte, len(pageIds))
	for i, id := range pageIds {
		keys[i] = ccr.KeyForChain(id)
	}
	rows, err := q.QueryStatesWithProof(setProof.Height, keys)
	if err != nil {
		return nil, err
	}
	for i, id := range pageIds {
		row := rows.Keys[i]
		// every id in the committed ChainSet has a ChainRecord; a gap means inconsistent state
		if !row.Exists {
			return nil, ErrChainNotFound()
		}
		rec := new(ccr.ChainRecord)
		if err = Unmarshal(row.Value, rec); err != nil {
			return nil, err
		}
		resp.Results = append(resp.Results, ChainEntry{
			ChainId:        id,
			Name:           rec.Name,
			CCRProvenValue: CCRProvenValue{Key: keys[i], Value: row.Value, Proof: toCCRProof(row.Proof)},
		})
	}
	return resp, nil
}

// parsePagination() parses the page / perPage query values, applying the defaults (page 1,
// perPage 10) when they are empty. ok is false for malformed or out-of-range values.
func parsePagination(pageStr, perPageStr string) (page, perPage int, ok bool) {
	page, perPage = 1, defaultChainsPerPage
	if pageStr != "" {
		v, err := strconv.Atoi(pageStr)
		if err != nil || v < 1 {
			return 0, 0, false
		}
		page = v
	}
	if perPageStr != "" {
		v, err := strconv.Atoi(perPageStr)
		if err != nil || v < 1 || v > maxChainsPerPage {
			return 0, 0, false
		}
		perPage = v
	}
	return page, perPage, true
}

// pageBounds() returns the [start, end) slice of a total-length list for a 1-based page; start ==
// end when the page is past the end.
func pageBounds(total, page, perPage int) (start, end int) {
	if page < 1 || perPage < 1 || (page-1) > total/perPage {
		return total, total
	}
	start = (page - 1) * perPage
	if start > total {
		return total, total
	}
	return start, min(start+perPage, total)
}

// toCCRProof converts the socket proof nodes into their hex-encoded JSON view.
func toCCRProof(nodes []*ProofNode) []CCRProofNode {
	out := make([]CCRProofNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, CCRProofNode{Key: n.Key, Value: n.Value, Bitmask: n.Bitmask})
	}
	return out
}

// parseHeight parses a decimal height string, returning 0 (latest) when empty or invalid.
func parseHeight(s string) uint64 {
	if s == "" {
		return 0
	}
	h, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return h
}

// writeJSON writes an indented JSON response with a 200 status.
func writeJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	bz, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(bz)
}

// writeJSONError writes a JSON error object with the given status code.
func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	bz, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = w.Write(bz)
}
