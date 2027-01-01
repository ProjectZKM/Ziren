// A guest that verifies the proofs it reads: their number, then the verifying
// key digest and the public values digest of each. The tests in
// crates/prover/src/tests/go_deferred.rs build and run it.
package main

import "github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime"

func main() {
	n := zkvm_runtime.Read[uint32]()
	for i := uint32(0); i < n; i++ {
		vkDigest := zkvm_runtime.Read[[8]uint32]()
		pvDigest := zkvm_runtime.Read[[8]uint32]()
		var pvBytes [32]byte
		for j, word := range pvDigest {
			for k := 0; k < 4; k++ {
				pvBytes[4*j+k] = byte(word >> (8 * k))
			}
		}
		zkvm_runtime.VerifyZKMProof(&vkDigest, &pvBytes)
	}
	zkvm_runtime.Commit[uint32](n)
}
