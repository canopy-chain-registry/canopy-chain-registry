package ccr

import "encoding/binary"

/*
Package ccr holds the Canopy Chain Registry wire types (MessageRegisterChain/…, ChainRecord, ChainSet)
and the canonical state-key layout + validation rules. It is deliberately self-contained (no canopy or
plugin imports) so it can be imported both by the plugin (which generates CCR state) and by an external
verifier (which recomputes keys and reconstructs values). The key layout here MUST stay byte-for-byte
identical to what the plugin writes, and to canopy's JoinLenPrefix helper, so a client can recompute
the exact key it expects a proof for.

DATA MODEL (two plugin-owned key prefixes, all outside the core-reserved range 1-15):

  - ccrChainPrefix {120}  primary record:  chainId (8-byte big endian) -> ChainRecord{chainId, name}
  - ccrSetPrefix   {121}  global set:      (single key)                -> ChainSet{chainIds}  (completeness commit)
*/

var (
	ccrChainPrefix = []byte{120} // store key prefix for the primary chain id -> record mapping
	ccrSetPrefix   = []byte{121} // store key prefix for the commitment of all registered chain ids
)

// ccrMaxName bounds the length (in bytes) of a chain name.
const ccrMaxName = 64

// ChainPrefix / SetPrefix expose the raw prefixes so the plugin can declare them in
// ContractConfig.CustomStatePrefixes.
func ChainPrefix() []byte { return ccrChainPrefix }
func SetPrefix() []byte   { return ccrSetPrefix }

// KeyForChain() returns the state key for the primary record of a chain id.
func KeyForChain(chainId uint64) []byte {
	return JoinLenPrefix(ccrChainPrefix, FormatUint64(chainId))
}

// KeyForChainSet() returns the state key for the commitment of all registered chain ids.
func KeyForChainSet() []byte {
	return JoinLenPrefix(ccrSetPrefix)
}

// ValidateChainId() reports whether a chain id may be registered (0 is reserved as 'unset').
func ValidateChainId(chainId uint64) bool {
	return chainId != 0
}

// ValidateChainName() reports whether a chain name obeys the CCR format rules:
//   - 1-64 bytes long
//   - only [A-Za-z0-9], space, '-', '_' and '.' are allowed
//   - does not start or end with a space
func ValidateChainName(name string) bool {
	n := len(name)
	// enforce length bounds
	if n == 0 || n > ccrMaxName {
		return false
	}
	// no leading or trailing whitespace
	if name[0] == ' ' || name[n-1] == ' ' {
		return false
	}
	// only the allowed character set
	for i := 0; i < n; i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// FormatUint64() encodes a uint64 as 8 big-endian bytes, matching canopy's key encoding for integers.
func FormatUint64(u uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, u)
	return b
}

// JoinLenPrefix() appends items separated by a single length byte per segment. It is a self-contained
// copy of the plugin/core helper and MUST produce identical output so recomputed keys match.
func JoinLenPrefix(toAppend ...[]byte) []byte {
	totalLen := 0
	for _, item := range toAppend {
		if item != nil {
			totalLen += 1 + len(item)
		}
	}
	res := make([]byte, 0, totalLen)
	for _, item := range toAppend {
		if item == nil {
			continue
		}
		res = append(res, byte(len(item)))
		res = append(res, item...)
	}
	return res
}
