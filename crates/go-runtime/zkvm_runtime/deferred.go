package zkvm_runtime

// koalaBearModulus is the KoalaBear prime, 2^31 - 2^24 + 1.
const koalaBearModulus uint32 = 0x7f000001

// hashDeferredProof appends the proof (vkDigest, pvDigest) to the hash chain
// prev. It equals zkm_primitives::hash_deferred_proof, which the recursion
// recomputes from the proofs it verifies: the padding-free Poseidon2 sponge
// over KoalaBear of width 16 and rate 8, over the 8 words of prev, the 8 words
// of vkDigest and the 32 bytes of pvDigest, one field element each. permute is
// the Poseidon2 permutation on canonical words.
func hashDeferredProof(
	permute func(state *[16]uint32), prev *[8]uint32, vkDigest *[8]uint32, pvDigest *[32]byte,
) [8]uint32 {
	var input [48]uint32
	for i := 0; i < 8; i++ {
		input[i] = prev[i] % koalaBearModulus
		input[8+i] = vkDigest[i] % koalaBearModulus
	}
	for i, b := range pvDigest {
		input[16+i] = uint32(b)
	}

	var state [16]uint32
	for i := 0; i < len(input); i += 8 {
		copy(state[:8], input[i:i+8])
		permute(&state)
	}
	var digest [8]uint32
	copy(digest[:], state[:8])
	return digest
}

// stateDeferredProofsDigest gives the digest to commit when the guest states
// digest itself and accumulated is that of the proofs it verified with
// VerifyZKMProof. It panics if digest would discard them.
func stateDeferredProofsDigest(accumulated [8]uint32, digest [8]uint32) [8]uint32 {
	if accumulated != ([8]uint32{}) && accumulated != digest {
		panic("the deferred proofs digest is not that of the proofs verified with VerifyZKMProof")
	}
	return digest
}
