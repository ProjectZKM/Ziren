package trusted_setup

import (
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
)

// A ceremony of a known secret stands for Aztec's in these tests.
var testTau = big.NewInt(1234567)

func testSRS(t *testing.T, tau *big.Int, size uint64) (*kzg_bn254.SRS, bn254.G2Affine) {
	t.Helper()
	srs, err := kzg_bn254.NewSRS(size, tau)
	if err != nil {
		t.Fatal(err)
	}
	return srs, srs.Vk.G2[1]
}

// The pinned point is the one the released PLONK key verifies with.
func TestIgnitionPointIsThatOfTheVerifyingKey(t *testing.T) {
	vk, err := os.ReadFile("../../../../../verifier/bn254-vk/plonk_vk.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, g2 := bn254.Generators()
	for i, want := range []bn254.G2Affine{g2, ignitionTauG2} {
		var got bn254.G2Affine
		if _, err := got.SetBytes(vk[436+64*i : 500+64*i]); err != nil {
			t.Fatal(err)
		}
		if !got.Equal(&want) {
			t.Fatalf("G2 point %d of the key is %v, want %v", i, got, want)
		}
	}
}

func TestCheckSRS(t *testing.T) {
	const n = 35
	srs, tauG2 := testSRS(t, testTau, n+4)
	if err := checkSRS(srs, n, tauG2); err != nil {
		t.Fatal(err)
	}
	if err := checkSRS(srs, n, ignitionTauG2); err == nil {
		t.Fatal("the SRS of another secret is accepted")
	}
	if err := checkSRS(srs, n+5, tauG2); err == nil {
		t.Fatal("an SRS with too few powers is accepted")
	}

	// The G2 point of the ceremony with powers of another secret.
	other, _ := testSRS(t, big.NewInt(7654321), n+4)
	other.Vk.G2 = srs.Vk.G2
	if err := checkSRS(other, n, tauG2); err == nil {
		t.Fatal("the powers of another secret are accepted")
	}

	// One wrong point, at each end and in the middle.
	for _, i := range []int{0, 1, n / 2, n - 1} {
		altered, _ := testSRS(t, testTau, n+4)
		altered.Pk.G1[i].Double(&altered.Pk.G1[i])
		if err := checkSRS(altered, n, tauG2); err == nil {
			t.Fatalf("an SRS with a wrong power %d is accepted", i)
		}
	}
	zero, _ := testSRS(t, testTau, n+4)
	for i := range zero.Pk.G1 {
		zero.Pk.G1[i] = bn254.G1Affine{}
	}
	zero.Vk.G1 = bn254.G1Affine{}
	if err := checkSRS(zero, n, tauG2); err == nil {
		t.Fatal("powers that are all zero are accepted")
	}
}

type squareCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *squareCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	return nil
}

func testCircuit(t *testing.T) constraint.ConstraintSystem {
	t.Helper()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &squareCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	return ccs
}

// The ceremony is used in any directory, /dev/shm and a path with "dev" included:
// only the development build draws its parameters.
func TestPathDoesNotSelectTheSRS(t *testing.T) {
	ceremony, tauG2 := testSRS(t, testTau, 64)
	ccs := testCircuit(t)
	for _, name := range []string{"dev/shm/build", "circuits/dev", "build/plonk"} {
		dir := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		downloads := 0
		download := func(path string) {
			downloads++
			if err := WriteSRS(path, ceremony); err != nil {
				t.Fatal(err)
			}
		}

		// Downloaded, then read from the directory.
		for i := 0; i < 2; i++ {
			srs, srsLagrange, err := plonkSRS(filepath.Join(dir, "srs.bin"), false, ccs, download, tauG2)
			if err != nil {
				t.Fatal(err)
			}
			if got := srs.(*kzg_bn254.SRS).Vk.G2[1]; !got.Equal(&tauG2) {
				t.Fatalf("%s: the SRS is not the ceremony's", name)
			}
			if got := srsLagrange.(*kzg_bn254.SRS).Vk.G2[1]; !got.Equal(&tauG2) {
				t.Fatalf("%s: the Lagrange SRS is not the ceremony's", name)
			}
		}
		if downloads != 1 {
			t.Fatalf("%s: %d downloads", name, downloads)
		}
	}
}

// A development build asks for its parameters, downloads nothing, and leaves a
// file the other build refuses.
func TestDevelopmentParametersAreRefusedByTheOtherBuild(t *testing.T) {
	_, tauG2 := testSRS(t, testTau, 64)
	ccs := testCircuit(t)
	dir := t.TempDir()
	download := func(string) { t.Fatal("downloaded") }
	srs, _, err := plonkSRS(filepath.Join(dir, "srs.bin"), true, ccs, download, tauG2)
	if err != nil {
		t.Fatal(err)
	}
	if got := srs.(*kzg_bn254.SRS).Vk.G2[1]; got.Equal(&tauG2) {
		t.Fatal("the development parameters are the ceremony's")
	}
	before, err := os.ReadFile(filepath.Join(dir, "srs.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := plonkSRS(filepath.Join(dir, "srs.bin"), false, ccs, download, tauG2); err == nil {
		t.Fatal("the other build uses the development parameters")
	}
	after, err := os.ReadFile(filepath.Join(dir, "srs.bin"))
	if err != nil || string(before) != string(after) {
		t.Fatalf("the refused file has changed: %v", err)
	}
}

// A download that is refused, truncated or missing leaves no file to use later.
func TestRefusedDownloadLeavesNoFile(t *testing.T) {
	ceremony, tauG2 := testSRS(t, testTau, 64)
	other, _ := testSRS(t, big.NewInt(7654321), 64)
	check := func(srs *kzg_bn254.SRS) error { return checkSRS(srs, 32, tauG2) }
	write := func(srs *kzg_bn254.SRS) func(string) {
		return func(path string) {
			if err := WriteSRS(path, srs); err != nil {
				t.Fatal(err)
			}
		}
	}
	truncated := func(path string) {
		write(ceremony)(path)
		if err := os.Truncate(path, 500); err != nil {
			t.Fatal(err)
		}
	}
	for name, download := range map[string]func(string){
		"refused": write(other), "truncated": truncated, "missing": func(string) {},
	} {
		dir := t.TempDir()
		if _, err := loadIgnitionSRS(filepath.Join(dir, "srs.bin"), download, check); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 0 {
			t.Fatalf("%s: left %v (%v)", name, files, err)
		}
	}
	path := filepath.Join(t.TempDir(), "srs.bin")
	if _, err := loadIgnitionSRS(path, write(ceremony), check); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		t.Fatal("the accepted download is not kept")
	}
}
