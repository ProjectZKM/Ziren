package main

/*
#include "./koalabear.h"
#include <stdlib.h>

typedef struct {
	char *PublicInputs[3];
	char *EncodedProof;
	char *RawProof;
} C_PlonkBn254Proof;

typedef struct {
	char *PublicInputs[3];
	char *EncodedProof;
	char *RawProof;
} C_Groth16Bn254Proof;

typedef struct {
	char *PublicInputs[3];
	char *EncodedProof;
	char *RawProof;
} C_DvSnarkBn254Proof;
*/
import "C"
import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"unsafe"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test"
	"github.com/consensys/gnark/test/unsafekzg"
	zkm "github.com/ProjectZKM/zkm-recursion-gnark/zkm"
	"github.com/ProjectZKM/zkm-recursion-gnark/zkm/koalabear"
	"github.com/ProjectZKM/zkm-recursion-gnark/zkm/poseidon2"
)

func main() {}

//export ProvePlonkBn254
func ProvePlonkBn254(dataDir *C.char, witnessPath *C.char) *C.C_PlonkBn254Proof {
	dataDirString := C.GoString(dataDir)
	witnessPathString := C.GoString(witnessPath)

	zkmPlonkBn254Proof := zkm.ProvePlonk(dataDirString, witnessPathString)

	ms := C.malloc(C.sizeof_C_PlonkBn254Proof)
	if ms == nil {
		return nil
	}

	structPtr := (*C.C_PlonkBn254Proof)(ms)
	structPtr.PublicInputs[0] = C.CString(zkmPlonkBn254Proof.PublicInputs[0])
	structPtr.PublicInputs[1] = C.CString(zkmPlonkBn254Proof.PublicInputs[1])
	structPtr.PublicInputs[2] = C.CString(zkmPlonkBn254Proof.PublicInputs[2])
	structPtr.EncodedProof = C.CString(zkmPlonkBn254Proof.EncodedProof)
	structPtr.RawProof = C.CString(zkmPlonkBn254Proof.RawProof)
	return structPtr
}

//export FreePlonkBn254Proof
func FreePlonkBn254Proof(proof *C.C_PlonkBn254Proof) {
	C.free(unsafe.Pointer(proof.EncodedProof))
	C.free(unsafe.Pointer(proof.RawProof))
	C.free(unsafe.Pointer(proof.PublicInputs[0]))
	C.free(unsafe.Pointer(proof.PublicInputs[1]))
	C.free(unsafe.Pointer(proof.PublicInputs[2]))
	C.free(unsafe.Pointer(proof))
}

//export BuildPlonkBn254
func BuildPlonkBn254(dataDir *C.char) {
	// Sanity check the required arguments have been provided.
	dataDirString := C.GoString(dataDir)

	zkm.BuildPlonk(dataDirString)
}

//export BuildPlonkBn254UnsafeDev
func BuildPlonkBn254UnsafeDev(dataDir *C.char) {
	zkm.BuildPlonkUnsafeDev(C.GoString(dataDir))
}

//export VerifyPlonkBn254
func VerifyPlonkBn254(dataDir *C.char, proof *C.char, vkeyHash *C.char, committedValuesDigest *C.char, vkRoot *C.char) *C.char {
	dataDirString := C.GoString(dataDir)
	proofString := C.GoString(proof)
	vkeyHashString := C.GoString(vkeyHash)
	committedValuesDigestString := C.GoString(committedValuesDigest)
	vkRootString := C.GoString(vkRoot)

	err := zkm.VerifyPlonk(dataDirString, proofString, vkeyHashString, committedValuesDigestString, vkRootString)
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}

var testMutex = &sync.Mutex{}

//export TestPlonkBn254
func TestPlonkBn254(witnessPath *C.char, constraintsJson *C.char) *C.char {
	// Because of the global env variables used here, we need to lock this function
	testMutex.Lock()
	witnessPathString := C.GoString(witnessPath)
	constraintsJsonString := C.GoString(constraintsJson)
	os.Setenv("WITNESS_JSON", witnessPathString)
	os.Setenv("CONSTRAINTS_JSON", constraintsJsonString)
	err := TestMain()
	testMutex.Unlock()
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export ProveGroth16Bn254
func ProveGroth16Bn254(dataDir *C.char, witnessPath *C.char) *C.C_Groth16Bn254Proof {
	dataDirString := C.GoString(dataDir)
	witnessPathString := C.GoString(witnessPath)

	zkmGroth16Bn254Proof := zkm.ProveGroth16(dataDirString, witnessPathString)

	ms := C.malloc(C.sizeof_C_Groth16Bn254Proof)
	if ms == nil {
		return nil
	}

	structPtr := (*C.C_Groth16Bn254Proof)(ms)
	structPtr.PublicInputs[0] = C.CString(zkmGroth16Bn254Proof.PublicInputs[0])
	structPtr.PublicInputs[1] = C.CString(zkmGroth16Bn254Proof.PublicInputs[1])
	structPtr.PublicInputs[2] = C.CString(zkmGroth16Bn254Proof.PublicInputs[2])
	structPtr.EncodedProof = C.CString(zkmGroth16Bn254Proof.EncodedProof)
	structPtr.RawProof = C.CString(zkmGroth16Bn254Proof.RawProof)
	return structPtr
}

//export FreeGroth16Bn254Proof
func FreeGroth16Bn254Proof(proof *C.C_Groth16Bn254Proof) {
	C.free(unsafe.Pointer(proof.EncodedProof))
	C.free(unsafe.Pointer(proof.RawProof))
	C.free(unsafe.Pointer(proof.PublicInputs[0]))
	C.free(unsafe.Pointer(proof.PublicInputs[1]))
	C.free(unsafe.Pointer(proof.PublicInputs[2]))
	C.free(unsafe.Pointer(proof))
}

//export BuildGroth16Bn254
func BuildGroth16Bn254(dataDir *C.char) {
	// Sanity check the required arguments have been provided.
	dataDirString := C.GoString(dataDir)

	zkm.BuildGroth16(dataDirString)
}

//export VerifyGroth16Bn254
func VerifyGroth16Bn254(dataDir *C.char, proof *C.char, vkeyHash *C.char, committedValuesDigest *C.char, vkRoot *C.char) *C.char {
	dataDirString := C.GoString(dataDir)
	proofString := C.GoString(proof)
	vkeyHashString := C.GoString(vkeyHash)
	committedValuesDigestString := C.GoString(committedValuesDigest)
	vkRootString := C.GoString(vkRoot)

	err := zkm.VerifyGroth16(dataDirString, proofString, vkeyHashString, committedValuesDigestString, vkRootString)
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export TestGroth16Bn254
func TestGroth16Bn254(witnessJson *C.char, constraintsJson *C.char) *C.char {
	// Because of the global env variables used here, we need to lock this function
	testMutex.Lock()
	witnessPathString := C.GoString(witnessJson)
	constraintsJsonString := C.GoString(constraintsJson)
	os.Setenv("WITNESS_JSON", witnessPathString)
	os.Setenv("CONSTRAINTS_JSON", constraintsJsonString)
	os.Setenv("GROTH16", "1")
	err := TestMainGroth16()
	testMutex.Unlock()
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}
func TestMainGroth16() error {
    // Get the file name from an environment variable.
	fileName := os.Getenv("WITNESS_JSON")
	if fileName == "" {
		fileName = "groth16_witness.json"
	}

    // Read the file.
    data, err := os.ReadFile(fileName)
    if err != nil {
        return err
    }

    // Deserialize the JSON data into a slice of Instruction structs
    var inputs zkm.WitnessInput
    err = json.Unmarshal(data, &inputs)
    if err != nil {
        return err
    }

    // Compile the circuit.
	circuit := zkm.NewCircuit(inputs)
	builder := r1cs.NewBuilder
	r1cs, err := frontend.Compile(ecc.BN254.ScalarField(), builder, &circuit)
	if err != nil {
		return err
	}
	fmt.Println("[zkm] gnark verifier constraints:", r1cs.GetNbConstraints())

	// Run the dummy setup.
    var pk groth16.ProvingKey
    pk, err = groth16.DummySetup(r1cs)
    if err != nil {
        return err
    }
    fmt.Println("[zkm] run the dummy setup done")

    // Generate witness.
    assignment := zkm.NewCircuit(inputs)
    witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
   	if err != nil {
   		return err
   	}
    fmt.Println("[zkm] generate witness done")

    // Generate the proof.
    _, err = groth16.Prove(r1cs, pk, witness)
    if err != nil {
        return err
    }
    fmt.Println("[zkm] generate the proof done")

    return nil
}

//export ProveDvSnarkBn254
func ProveDvSnarkBn254(dataDir *C.char, witnessPath *C.char, storeDir *C.char) *C.C_DvSnarkBn254Proof {
	dataDirString := C.GoString(dataDir)
	witnessPathString := C.GoString(witnessPath)
    storeDirString := C.GoString(storeDir)

	zkmDvSnarkBn254Proof := zkm.ProveDvSnark(dataDirString, witnessPathString, storeDirString)

	ms := C.malloc(C.sizeof_C_DvSnarkBn254Proof)
	if ms == nil {
		return nil
	}

	structPtr := (*C.C_DvSnarkBn254Proof)(ms)
	structPtr.PublicInputs[0] = C.CString(zkmDvSnarkBn254Proof.PublicInputs[0])
	structPtr.PublicInputs[1] = C.CString(zkmDvSnarkBn254Proof.PublicInputs[1])
	structPtr.PublicInputs[2] = C.CString(zkmDvSnarkBn254Proof.PublicInputs[2])
	structPtr.EncodedProof = C.CString(zkmDvSnarkBn254Proof.EncodedProof)
	structPtr.RawProof = C.CString(zkmDvSnarkBn254Proof.RawProof)
	return structPtr
}

//export BuildDvSnarkBn254
func BuildDvSnarkBn254(dataDir *C.char, storeDir *C.char) {
	// Sanity check the required arguments have been provided.
	dataDirString := C.GoString(dataDir)
	storeDirString := C.GoString(storeDir)

	zkm.BuildDvSnark(dataDirString, storeDirString)
}

func TestMain() error {
	// Get the file name from an environment variable.
	fileName := os.Getenv("WITNESS_JSON")
	if fileName == "" {
		fileName = "plonk_witness.json"
	}

	// Read the file.
	data, err := os.ReadFile(fileName)
	if err != nil {
		return err
	}

	// Deserialize the JSON data into a slice of Instruction structs
	var inputs zkm.WitnessInput
	err = json.Unmarshal(data, &inputs)
	if err != nil {
		return err
	}

	if os.Getenv("ZIREN_LOCALIZE") == "1" {
		sc := zkm.NewCircuit(inputs)
		vc := zkm.NewCircuit(inputs)
		zkm.LocLastConstraintIdx = -1
		zkm.LocLastOpcode = ""
		serr := test.IsSolved(&sc, &vc, ecc.BN254.ScalarField())
		fmt.Printf("[localize] first-failing-assert constraintIdx=%d opcode=%s\n", zkm.LocLastConstraintIdx, zkm.LocLastOpcode)
		if serr != nil {
			fmt.Printf("[localize] engine error: %v\n", serr)
		} else {
			fmt.Printf("[localize] engine: circuit SOLVED\n")
		}
		return serr
	}

	// Compile the circuit.
	circuit := zkm.NewCircuit(inputs)
	builder := scs.NewBuilder
	scs, err := frontend.Compile(ecc.BN254.ScalarField(), builder, &circuit)
	if err != nil {
		return err
	}
	fmt.Println("[zkm] gnark verifier constraints:", scs.GetNbConstraints())

	// Run the dummy setup.
	srs, srsLagrange, err := unsafekzg.NewSRS(scs)
	if err != nil {
		return err
	}
	var pk plonk.ProvingKey
	pk, _, err = plonk.Setup(scs, srs, srsLagrange)
	if err != nil {
		return err
	}
	fmt.Println("[zkm] run the dummy setup done")

	// Generate witness.
	assignment := zkm.NewCircuit(inputs)
	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	fmt.Println("[zkm] generate witness done")

	// Generate the proof.
	_, err = plonk.Prove(scs, pk, witness)
	if err != nil {
		return err
	}
	fmt.Println("[zkm] generate the proof done")

	return nil
}

//export TestPoseidonKoalaBear2
func TestPoseidonKoalaBear2() *C.char {
	input := [poseidon2.KOALABEAR_WIDTH]koalabear.Variable{
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
		koalabear.NewF("0"),
	}

	expectedOutput := [poseidon2.KOALABEAR_WIDTH]koalabear.Variable{
		koalabear.NewF("1330215056"),
		koalabear.NewF("1388930081"),
		koalabear.NewF("1337212159"),
		koalabear.NewF("2038180411"),
		koalabear.NewF("1881671374"),
		koalabear.NewF("164509734"),
		koalabear.NewF("498654582"),
		koalabear.NewF("1841854018"),
		koalabear.NewF("82116708"),
		koalabear.NewF("1571428065"),
		koalabear.NewF("117003252"),
		koalabear.NewF("1678395592"),
		koalabear.NewF("2088326992"),
		koalabear.NewF("1852522451"),
		koalabear.NewF("1063576961"),
		koalabear.NewF("1871812444"),
	}

	circuit := zkm.TestPoseidon2KoalaBearCircuit{Input: input, ExpectedOutput: expectedOutput}
	assignment := zkm.TestPoseidon2KoalaBearCircuit{Input: input, ExpectedOutput: expectedOutput}

	builder := r1cs.NewBuilder
	r1cs, err := frontend.Compile(ecc.BN254.ScalarField(), builder, &circuit)
	if err != nil {
		return C.CString(err.Error())
	}

	var pk groth16.ProvingKey
	pk, err = groth16.DummySetup(r1cs)
	if err != nil {
		return C.CString(err.Error())
	}

	// Generate witness.
	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		return C.CString(err.Error())
	}

	// Generate the proof.
	_, err = groth16.Prove(r1cs, pk, witness)
	if err != nil {
		return C.CString(err.Error())
	}

	return nil
}

//export FreeString
func FreeString(s *C.char) {
	C.free(unsafe.Pointer(s))
}
