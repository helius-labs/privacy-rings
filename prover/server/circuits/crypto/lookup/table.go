// Copyright 2020-2025 Consensys Software Inc.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package lookup binds whole rows under the shared gnark BSB22 commitment.
// Every table entry, query, result and multiplicity is committed before the
// challenge. Spaced challenge powers prevent cancellation between columns.
// All tables of a circuit are proved in one commitment callback.
package lookup

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/multicommit"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/internal/r1c"
)

// Registers untrusted witness hints. Their callers enforce the required relations.
func init() {
	solver.RegisterHint(RowLookupHint, RowCountHint)
}

const lookupSecurityBits = 100

type Table struct {
	api     frontend.API
	nbCols  int
	batch   *tableBatch
	rows    [][]frontend.Variable
	indices []frontend.Variable
	results [][]frontend.Variable
}

type kvStore interface {
	SetKeyValue(key, value any)
	GetKeyValue(key any) any
}

type tableBatchKey struct{}

// All tables of a circuit share one deferred build, one commitment callback
// and one challenge. Each table still proves its own membership equation.
// Rows and queries recorded after the build would never enter the argument,
// so every mutation panics once the batch is built.
type tableBatch struct {
	tables []*Table
	built  bool
}

func (b *tableBatch) mustBeOpen(what string) {
	if b.built {
		panic("lookup: " + what + " after the lookup argument was built")
	}
}

// Create a fixed-width row table and defer its commitment/membership checks.
// The proof system must verify gnark commitment metadata as well as Groth16.
func New(api frontend.API, nbCols int) *Table {
	t := &Table{api: api, nbCols: nbCols}
	kv, ok := api.Compiler().(kvStore)
	if !ok {
		panic("lookup: builder does not implement a key-value store")
	}
	b, _ := kv.GetKeyValue(tableBatchKey{}).(*tableBatch)
	if b == nil {
		b = &tableBatch{}
		kv.SetKeyValue(tableBatchKey{}, b)
		api.Compiler().Defer(b.build)
	}
	b.mustBeOpen("table created")
	b.tables = append(b.tables, t)
	t.batch = b
	return t
}

// Append a full row. Witness entries remain statements to bind, not trusted constants.
func (t *Table) Insert(row []frontend.Variable) {
	t.batch.mustBeOpen("row inserted")
	if len(row) != t.nbCols {
		panic("row width mismatch")
	}
	t.rows = append(t.rows, row)
}

// Bind index and every returned column to one inserted row through build.
// No separate numeric-width assumption is needed for arbitrary field columns.
func (t *Table) Lookup(index frontend.Variable) []frontend.Variable {
	t.batch.mustBeOpen("lookup recorded")
	inputs := []frontend.Variable{index, len(t.rows), t.nbCols}
	for _, row := range t.rows {
		inputs = append(inputs, row...)
	}
	out, err := t.api.Compiler().NewHint(RowLookupHint, t.nbCols, inputs...)
	if err != nil {
		panic(err)
	}
	t.CheckLookup(index, out)
	return out
}

// CheckLookup binds an index and an already computed result row exactly as
// Lookup binds its own hint outputs. The result may come from any witness
// source; build constrains it to equal the indexed row.
func (t *Table) CheckLookup(index frontend.Variable, result []frontend.Variable) {
	t.batch.mustBeOpen("lookup recorded")
	if len(result) != t.nbCols {
		panic("row width mismatch")
	}
	t.indices = append(t.indices, index)
	t.results = append(t.results, result)
}

// Commit every table, query, output and multiplicity before the one shared
// challenge. Reject sizes whose rational-membership degree loses the
// configured security bound.
func (b *tableBatch) build(api frontend.API) error {
	// Seal the argument before snapshotting its queries into the commitment.
	b.built = true
	type activeTable struct {
		t                *Table
		rowSeparationLog int
		counts           []frontend.Variable
	}
	var active []activeTable
	var toCommit []frontend.Variable
	for _, t := range b.tables {
		if len(t.indices) == 0 {
			continue
		}
		rowSeparationLog := bits.Len(uint(len(t.indices) + len(t.rows)))
		// The rational membership polynomial has degree below
		// 2^((nbCols+1)*rowSeparationLog). Keep at least 100 bits of
		// statistical soundness under the committed native-field challenge.
		if (t.nbCols+1)*rowSeparationLog > api.Compiler().FieldBitLen()-1-lookupSecurityBits {
			panic("lookup: table exceeds the challenge separation security bound")
		}
		counts, err := api.Compiler().NewHint(RowCountHint, len(t.rows), append([]frontend.Variable{len(t.rows)}, t.indices...)...)
		if err != nil {
			return err
		}
		for _, row := range t.rows {
			toCommit = append(toCommit, row...)
		}
		toCommit = append(toCommit, t.indices...)
		for _, res := range t.results {
			toCommit = append(toCommit, res...)
		}
		toCommit = append(toCommit, counts...)
		active = append(active, activeTable{t: t, rowSeparationLog: rowSeparationLog, counts: counts})
	}
	if len(active) == 0 {
		return nil
	}
	multicommit.WithCommitment(api, func(api frontend.API, ch frontend.Variable) error {
		maxK := 0
		for _, at := range active {
			maxK = max(maxK, at.t.nbCols*at.rowSeparationLog)
		}
		// Column j is weighted by ch^(2^((j+1)*rowSeparationLog)).
		pows := r1c.Pow2k(api, ch, maxK)
		for _, at := range active {
			t := at.t
			coeffs := make([]frontend.Variable, t.nbCols)
			for j := range coeffs {
				coeffs[j] = pows[(j+1)*at.rowSeparationLog]
			}
			// The challenge power goes to R, where it is one wire per column;
			// the per-row value goes to L.
			encode := func(index frontend.Variable, vals []frontend.Variable) frontend.Variable {
				v := index
				for j, val := range vals {
					v = api.Add(v, api.Mul(val, coeffs[j]))
				}
				return api.Sub(ch, v)
			}
			tableDens := make([]frontend.Variable, len(t.rows))
			for r, row := range t.rows {
				tableDens[r] = encode(r, row)
			}
			left := r1c.BatchDivLeft(api, at.counts, tableDens)
			dens := make([]frontend.Variable, len(t.indices))
			for i := range t.indices {
				dens[i] = encode(t.indices[i], t.results[i])
			}
			var right []frontend.Variable
			if bi, ok := api.(frontend.BatchInverter); ok {
				right = make([]frontend.Variable, 0, len(dens))
				for start := 0; start < len(dens); start += batchInverseChunk {
					right = append(right, bi.BatchInvert(dens[start:min(start+batchInverseChunk, len(dens))])...)
				}
			} else {
				right = make([]frontend.Variable, len(dens))
				for i, d := range dens {
					right[i] = api.Inverse(d)
				}
			}
			r1c.AssertProductParts(api, left, []frontend.Variable{1}, right)
		}
		return nil
	}, toCommit...)
	return nil
}

// batchInverseChunk bounds the outputs of one batch inversion instruction.
const batchInverseChunk = 4096

// Suggest one row. The build method constrains the index and every result column.
func RowLookupHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) < 3 {
		return errors.New("missing lookup header")
	}
	nbRows, nbCols := int(inputs[1].Int64()), int(inputs[2].Int64())
	if len(outputs) != nbCols || len(inputs) != 3+nbRows*nbCols {
		return errors.New("lookup shape mismatch")
	}
	for _, out := range outputs {
		out.SetUint64(0)
	}
	if !inputs[0].IsInt64() || inputs[0].Int64() < 0 || inputs[0].Int64() >= int64(nbRows) {
		return nil
	}
	row := inputs[3+int(inputs[0].Int64())*nbCols:]
	for j := range outputs {
		outputs[j].Set(row[j])
	}
	return nil
}

// Suggest lookup multiplicities. The build method commits them before the challenge.
func RowCountHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) < 1 || int(inputs[0].Int64()) != len(outputs) {
		return errors.New("row count mismatch")
	}
	for _, out := range outputs {
		out.SetUint64(0)
	}
	for _, idx := range inputs[1:] {
		if idx.IsInt64() && idx.Int64() >= 0 && idx.Int64() < int64(len(outputs)) {
			outputs[idx.Int64()].Add(outputs[idx.Int64()], big.NewInt(1))
		}
	}
	return nil
}
