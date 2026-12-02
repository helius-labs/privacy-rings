package common

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/consensys/gnark/constraint"
)

// R1CSMatrixHash hashes the R1CS rows with resolved coefficients and wire ids,
// in constraint order, plus the wire counts. A Groth16 key set up from one
// constraint system proves another with the same hash: hints and solver
// instructions are not part of it.
func R1CSMatrixHash(cs constraint.ConstraintSystem) (string, error) {
	r1cs, ok := cs.(constraint.R1CS[constraint.U64])
	if !ok {
		return "", fmt.Errorf("constraint system is not a 64-bit R1CS")
	}
	resolver, ok := cs.(constraint.Resolver)
	if !ok {
		return "", fmt.Errorf("constraint system does not resolve coefficients")
	}
	matrix := sha256.New()
	internal, secret, public := cs.GetNbVariables()
	fmt.Fprintf(matrix, "%d %d %d\n", internal, secret, public)
	var vid [4]byte
	for _, c := range r1cs.GetR1Cs() {
		for _, le := range [3]constraint.LinearExpression{c.L, c.R, c.O} {
			for _, term := range le {
				binary.LittleEndian.PutUint32(vid[:], term.VID)
				matrix.Write(vid[:])
				matrix.Write([]byte(resolver.CoeffToString(int(term.CID))))
			}
			matrix.Write([]byte{'|'})
		}
		matrix.Write([]byte{'\n'})
	}
	return hex.EncodeToString(matrix.Sum(nil)), nil
}

// ReplaceConstraintSystem swaps fresh in for the constraint system a proving
// system file carries, keeping its proving and verifying keys. It refuses
// unless both systems have the same R1CS matrix, so the keys still prove. It
// repacks a key file after a solver-only circuit change, such as a new hint.
func ReplaceConstraintSystem(system interface{}, fresh constraint.ConstraintSystem) error {
	var current *constraint.ConstraintSystem
	switch s := system.(type) {
	case *BatchProofSystem:
		current = &s.ConstraintSystem
	case *TransferProofSystem:
		current = &s.ConstraintSystem
	case *ExtensionProofSystem:
		current = &s.ConstraintSystem
	default:
		return fmt.Errorf("unknown proving system type %T", system)
	}
	have, err := R1CSMatrixHash(*current)
	if err != nil {
		return err
	}
	want, err := R1CSMatrixHash(fresh)
	if err != nil {
		return err
	}
	if have != want {
		return fmt.Errorf("R1CS matrix changed (%s -> %s): the circuit needs new keys, not a repack", have, want)
	}
	*current = fresh
	return nil
}
