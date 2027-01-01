package zkvm_runtime

import (
	"encoding/json"
	"os"
	"testing"
)

// deferredVectors is written by the Rust test
// deferred_proof_vectors_of_the_go_runtime in crates/core/executor/tests.
type deferredVectors struct {
	Proofs []struct {
		VkDigest [8]uint32 `json:"vk_digest"`
		PvDigest [32]byte  `json:"pv_digest"`
		// The chain's digest after this proof.
		Digest [8]uint32 `json:"digest"`
	} `json:"proofs"`
	// Every call of the permutation, in order: its input and its output.
	Permutations [][2][16]uint32 `json:"permutations"`
}

func readDeferredVectors(t *testing.T) deferredVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/deferred_proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors deferredVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

// The chain gives the Rust digests after each proof, and every state it permutes
// is the one Rust permutes: the order, the padding and the encoding agree.
func TestHashDeferredProofMatchesRust(t *testing.T) {
	vectors := readDeferredVectors(t)
	if len(vectors.Proofs) < 3 {
		t.Fatalf("only %d proofs", len(vectors.Proofs))
	}
	calls := 0
	permute := func(state *[16]uint32) {
		if calls >= len(vectors.Permutations) {
			t.Fatalf("more than %d permutations", len(vectors.Permutations))
		}
		if *state != vectors.Permutations[calls][0] {
			t.Fatalf("permutation %d: input %v, want %v", calls, *state, vectors.Permutations[calls][0])
		}
		*state = vectors.Permutations[calls][1]
		calls++
	}
	var digest [8]uint32
	for i, proof := range vectors.Proofs {
		digest = hashDeferredProof(permute, &digest, &proof.VkDigest, &proof.PvDigest)
		if digest != proof.Digest {
			t.Fatalf("after proof %d: digest %v, want %v", i, digest, proof.Digest)
		}
	}
	if calls != len(vectors.Permutations) {
		t.Fatalf("%d permutations, want %d", calls, len(vectors.Permutations))
	}
}

func TestStatedDigestCannotDiscardVerifiedProofs(t *testing.T) {
	zero, one, two := [8]uint32{}, [8]uint32{1}, [8]uint32{2}
	for _, accepted := range [][2][8]uint32{{zero, zero}, {zero, one}, {one, one}} {
		if got := stateDeferredProofsDigest(accepted[0], accepted[1]); got != accepted[1] {
			t.Fatalf("%v over %v: %v", accepted[1], accepted[0], got)
		}
	}
	for _, refused := range [][2][8]uint32{{one, zero}, {one, two}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%v discarded %v", refused[1], refused[0])
				}
			}()
			stateDeferredProofsDigest(refused[0], refused[1])
		}()
	}
}
