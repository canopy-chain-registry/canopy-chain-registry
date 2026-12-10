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

// ChainsResponse is the client-facing response for /v1/query/ccr/chains.
type ChainsResponse struct {
	// Height: the committed height the answer was read at
	Height uint64 `json:"height"`
	// ChainIds: the complete, sorted set of registered chain ids (authoritative, from the committed
	// ChainSet). Completeness is provable via the single membership proof below.
	ChainIds []uint64 `json:"chainIds"`
	// Key: the exact ChainSet state key proven (client recomputes and compares)
	Key HexBytes `json:"key"`
	// Value: the raw committed ChainSet value, empty when no chain ids are registered
	Value HexBytes `json:"value"`
	// StateRoot: the state root the proof commits to at Height
	StateRoot HexBytes `json:"stateRoot"`
	// Proof: the membership proof for the ChainSet commitment (or non-membership if empty)
	Proof []CCRProofNode `json:"proof"`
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

// handleListChains serves GET /v1/query/ccr/chains?height=<height>
// It returns the complete set of registered chain ids plus a completeness proof.
func (p *Plugin) handleListChains(w http.ResponseWriter, r *http.Request) {
	height := parseHeight(r.URL.Query().Get("height"))
	setKey := ccr.KeyForChainSet()
	// the ChainSet is a single committed value; its membership proof guarantees the whole result set
	proof, err := p.QueryStateWithProof(height, setKey)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Msg)
		return
	}
	resp := &ChainsResponse{
		Height:    proof.Height,
		ChainIds:  []uint64{},
		Key:       setKey,
		Value:     proof.Value,
		StateRoot: proof.StateRoot,
		Proof:     toCCRProof(proof.Proof),
	}
	if proof.Exists {
		set := new(ccr.ChainSet)
		if uerr := Unmarshal(proof.Value, set); uerr == nil && set.ChainIds != nil {
			resp.ChainIds = set.ChainIds
		}
	}
	writeJSON(w, resp)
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
