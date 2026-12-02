package grant

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/forestrie/go-merklelog/mmr"
)

// tsLeafDataVersion is the first byte of a grant leaf's ts-leaf-data (ADR-0072 D1).
const tsLeafDataVersion = 0x01

// CheckSizes validates that variable-length parameters do not exceed their
// fixed maximum lengths. Parameters are in the same order as LeafCommitment:
// logId, grantFlags, ownerLogId. Returns an error if any single parameter
// exceeds its limit (logId and ownerLogId <= InnerLogIDBytes; grantFlags <= GrantFlagsBytes).
// The error wraps ErrGrantFieldSize so callers can match it with errors.Is.
func CheckSizes(logId, grantFlags, ownerLogId []byte) error {
	if len(logId) > InnerLogIDBytes {
		return fmt.Errorf("logId: length %d exceeds limit %d: %w", len(logId), InnerLogIDBytes, ErrGrantFieldSize)
	}
	if len(grantFlags) > GrantFlagsBytes {
		return fmt.Errorf("grantFlags: length %d exceeds limit %d: %w", len(grantFlags), GrantFlagsBytes, ErrGrantFieldSize)
	}
	if len(ownerLogId) > InnerOwnerLogIDBytes {
		return fmt.Errorf("ownerLogId: length %d exceeds limit %d: %w", len(ownerLogId), InnerOwnerLogIDBytes, ErrGrantFieldSize)
	}
	return nil
}

// InnerHash returns the 32-byte SHA-256 of the inner preimage (logId(32)||grant(32)||maxHeight(8)||minGrowth(8)||ownerLogId(32)||grantData).
// This is the grant's entry-digest (ADR-0072 D3) and the ContentHash when enqueueing a grant for
// sequencing; the leaf value is mmr.LeafValue over it (see LeafCommitment).
// Call CheckSizes before InnerHash if you need to reject oversized inputs.
func InnerHash(
	logId []byte,
	grantFlags []byte,
	maxHeight, minGrowth uint64,
	ownerLogId []byte,
	grantData []byte,
) [32]byte {
	return sha256.Sum256(concat(
		padLeft(logId, InnerLogIDBytes),
		padGrant32(grantFlags),
		u64BE(maxHeight),
		u64BE(minGrowth),
		padLeft(ownerLogId, InnerOwnerLogIDBytes),
		grantData,
	))
}

// InnerHashFromGrant returns the inner hash for a Grant (the ContentHash for grant-sequencing).
// Uses only the fields that are part of the univocity leaf inner preimage (idtimestamp is not included).
func InnerHashFromGrant(g *Grant) [32]byte {
	return InnerHash(
		g.LogId,
		g.GrantFlags,
		g.MaxHeight,
		g.MinGrowth,
		g.OwnerLogId,
		g.GrantData,
	)
}

// LeafCommitment returns the grant's leaf value in the authority log, the
// value the log stores at the leaf's node: [mmr.LeafValue] over the grant's
// inner hash (protocol ADR-0072 D1 and D3). mmrIndex is the leaf's MMR node
// index. The leaf formula lives only in package mmr; this package does not
// restate it.
//
//	ts-leaf-data = 0x01 || idtimestamp(8, big-endian)
//	entry-digest = InnerHash(...)
//	leaf         = mmr.LeafValue(mmrIndex, ts-leaf-data, entry-digest)
//
// The inner hash is sha256 over logId(32) || grant(32) || maxHeight(8) ||
// minGrowth(8) || ownerLogId(32) || grantData; see InnerHash for padding.
// It returns an error when mmrIndex is too large for mmr.LeafValue (its
// position, mmrIndex+1, would wrap), and an error wrapping ErrNotLeafIndex
// when mmrIndex is an interior node: pass the node index at which the leaf
// is stored, never its leaf ordinal.
// Call CheckSizes before LeafCommitment if you need to reject oversized inputs.
func LeafCommitment(
	mmrIndex uint64,
	grantIDTimestampBe [IDTimestampBytes]byte,
	logId []byte,
	grantFlags []byte,
	maxHeight, minGrowth uint64,
	ownerLogId []byte,
	grantData []byte,
) ([32]byte, error) {
	inner := InnerHash(logId, grantFlags, maxHeight, minGrowth, ownerLogId, grantData)
	tsLeafData := append([]byte{tsLeafDataVersion}, grantIDTimestampBe[:]...)
	v, err := mmr.LeafValue(mmrIndex, tsLeafData, inner[:])
	if err != nil {
		return [32]byte{}, fmt.Errorf("grant leaf at mmr index %d: %w", mmrIndex, err)
	}
	if h := mmr.IndexHeight(mmrIndex); h != 0 {
		return [32]byte{}, fmt.Errorf("mmr index %d has height %d: %w", mmrIndex, h, ErrNotLeafIndex)
	}
	var out [32]byte
	copy(out[:], v)
	return out, nil
}

// LeafCommitmentFromGrant computes the leaf value from a Grant at the given
// MMR node index, using the fields that are part of the leaf (idtimestamp,
// logId, grant flags, maxHeight, minGrowth, ownerLogId, grantData). See
// LeafCommitment.
func LeafCommitmentFromGrant(mmrIndex uint64, g *Grant) ([32]byte, error) {
	return LeafCommitment(
		mmrIndex,
		g.IDTimestamp,
		g.LogId,
		g.GrantFlags,
		g.MaxHeight,
		g.MinGrowth,
		g.OwnerLogId,
		g.GrantData,
	)
}

// padLeft returns b left-padded to limit bytes (leading zeros). The original bytes
// occupy the least-significant (right) positions, consistent with big-endian
// layout for fixed-size fields. If len(b) >= limit, returns immediately without
// allocating: when len(b) == limit the same slice is returned; when len(b) > limit
// returns b[:limit]. Callers should use CheckSizes to reject oversized inputs
// when strict validation is required.
func padLeft(b []byte, limit int) []byte {
	if len(b) >= limit {
		if len(b) == limit {
			return b
		}
		return b[:limit]
	}
	out := make([]byte, limit)
	copy(out[limit-len(b):], b)
	return out
}

// padGrant32 returns grantFlags (8 bytes) as a 32-byte slice: high 24 bytes zero, low 8 bytes = flags (big-endian).
// If flags is longer than 8 bytes, only the last 8 bytes are used; if shorter, left-padded with zero within the 8-byte low part.
func padGrant32(flags []byte) []byte {
	out := make([]byte, InnerGrantBytes)
	if len(flags) >= 8 {
		copy(out[InnerGrantBytes-8:], flags[len(flags)-8:])
	} else if len(flags) > 0 {
		copy(out[InnerGrantBytes-len(flags):], flags)
	}
	return out
}

func concat(chunks ...[]byte) []byte {
	var n int
	for _, c := range chunks {
		n += len(c)
	}
	out := make([]byte, 0, n)
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

func u64BE(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}
