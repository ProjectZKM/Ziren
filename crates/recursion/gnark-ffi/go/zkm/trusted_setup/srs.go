package trusted_setup

import (
	"errors"
	"fmt"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"github.com/consensys/gnark-crypto/kzg"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/test/unsafekzg"
)

// ignitionTauG2 is τ·G2 of the Aztec Ignition ceremony after its last
// participant, position 197 of MAIN IGNITION: the first G2 point of
// 197_0xa57ec000b7fb9ea9b0119efdee0b8f15f895c2f3/transcript00.dat in Aztec's
// bucket, and the point of crates/verifier/bn254-vk/plonk_vk.bin. The g2.dat
// Aztec publishes and the t2 of its manifest are of the later, sealed string
// and differ.
//
// The pairing with this point determines every power of τ, so an SRS is checked
// against it and not against a file digest: nobody publishes one for srs.bin,
// which is gnark's encoding of the last contribution.
var ignitionTauG2 = mustG2(
	"19089565590083334368588890253123139704298730990782503769911324779715431555531",
	"15805639136721018565402881920352193254830339253282065586954346329754995870280",
	"6779728121489434657638426458390319301070371227460768374343986326751507916979",
	"9779648407879205346559610309258181044130619080926897934572699915909528404984",
)

func mustG2(x0, x1, y0, y1 string) bn254.G2Affine {
	var p bn254.G2Affine
	p.X.SetString(x0, x1)
	p.Y.SetString(y0, y1)
	if !p.IsOnCurve() || !p.IsInSubGroup() {
		panic("the pinned G2 point is not in the group")
	}
	return p
}

// checkSRS checks that srs holds n powers of the τ of tauG2: G1[i+1] = τ·G1[i],
// with the pairing of a random combination of them. The keys use no other point
// of it.
func checkSRS(srs *kzg_bn254.SRS, n int, tauG2 bn254.G2Affine) error {
	_, _, _, g2 := bn254.Generators()
	if !srs.Vk.G2[0].Equal(&g2) || !srs.Vk.G2[1].Equal(&tauG2) {
		return errors.New("its G2 points are not those of the Aztec Ignition ceremony")
	}
	g1 := srs.Pk.G1
	if n < 2 || len(g1) < n {
		return fmt.Errorf("it has %d powers, the circuit needs %d", len(g1), n)
	}
	if g1[0].IsInfinity() || !srs.Vk.G1.Equal(&g1[0]) {
		return errors.New("its verifying key does not match its first power")
	}

	var r fr.Element
	if _, err := r.SetRandom(); err != nil {
		return err
	}
	coefficients := make([]fr.Element, n-1)
	coefficients[0].SetOne()
	for i := 1; i < len(coefficients); i++ {
		coefficients[i].Mul(&coefficients[i-1], &r)
	}
	var low, high bn254.G1Affine
	if _, err := low.MultiExp(g1[:n-1], coefficients, ecc.MultiExpConfig{}); err != nil {
		return err
	}
	if _, err := high.MultiExp(g1[1:n], coefficients, ecc.MultiExpConfig{}); err != nil {
		return err
	}
	high.Neg(&high)
	ok, err := bn254.PairingCheck([]bn254.G1Affine{low, high}, []bn254.G2Affine{tauG2, g2})
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("its G1 points are not the powers of the ceremony")
	}
	return nil
}

// loadIgnitionSRS reads the SRS at path, or downloads it there first, and checks
// it with check before anything uses it. A download that fails or is refused
// leaves no file at path, and an existing file is never replaced.
func loadIgnitionSRS(
	path string, download func(path string), check func(*kzg_bn254.SRS) error,
) (*kzg_bn254.SRS, error) {
	source := path
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		source = path + ".download"
		defer os.Remove(source)
		download(source)
	} else if err != nil {
		return nil, err
	}

	file, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	srs := new(kzg_bn254.SRS)
	if _, err := srs.ReadFrom(file); err != nil {
		return nil, fmt.Errorf("the SRS in %s is unreadable: %w", source, err)
	}
	if err := check(srs); err != nil {
		return nil, fmt.Errorf("the SRS in %s is refused: %w", source, err)
	}
	if source != path {
		if err := os.Rename(source, path); err != nil {
			return nil, err
		}
	}
	return srs, nil
}

// PlonkSRS gives the SRS a PLONK build of scs uses, in the monomial and in the
// Lagrange basis: that of the Aztec Ignition ceremony, kept in the file at path,
// unless unsafeDev asks for parameters whose secret this process draws, which it
// writes there. The path plays no part in the choice.
func PlonkSRS(path string, unsafeDev bool, scs constraint.ConstraintSystem) (kzg.SRS, kzg.SRS, error) {
	download := func(path string) { DownloadAndSaveAztecIgnitionSrs(174, path) }
	return plonkSRS(path, unsafeDev, scs, download, ignitionTauG2)
}

func plonkSRS(
	path string, unsafeDev bool, scs constraint.ConstraintSystem, download func(path string),
	tauG2 bn254.G2Affine,
) (kzg.SRS, kzg.SRS, error) {
	if unsafeDev {
		fmt.Println("[zkm] WARNING: PLONK build with UNSAFE development parameters, not the Aztec Ignition SRS: keys for tests only")
		srs, srsLagrange, err := unsafekzg.NewSRS(scs)
		if err != nil {
			return nil, nil, err
		}
		return srs, srsLagrange, WriteSRS(path, srs)
	}

	fmt.Println("[zkm] PLONK build with the Aztec Ignition SRS in", path)
	srs, err := loadIgnitionSRS(path, download, func(srs *kzg_bn254.SRS) error {
		return checkSRS(srs, LagrangeSize(scs)+3, tauG2)
	})
	if err != nil {
		return nil, nil, err
	}
	fmt.Println("[zkm] the SRS is that of the Aztec Ignition ceremony")
	return srs, ToLagrange(scs, srs), nil
}

// WriteSRS writes srs to the file at path.
func WriteSRS(path string, srs kzg.SRS) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := srs.WriteTo(file); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
