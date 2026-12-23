package gnarkffiprover

import (
	"fmt"
	"math/big"
	"reflect"

	"github.com/consensys/gnark/frontend"
)

// assign fills the circuit's exported variables from witness values keyed by
// field path: a field's name, prefixed by its enclosing struct fields joined
// with "_". Arrays of structs or arrays add a zero-based index to the path,
// e.g. Inputs_0_Amount. Scalars take one decimal value and scalar arrays one
// per element. Every variable must be assigned and every key must name
// exactly one.
func assign(circuit frontend.Circuit, values map[string][]string) error {
	circuitValue := reflect.ValueOf(circuit)
	if circuitValue.Kind() != reflect.Ptr || circuitValue.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("witness: circuit must be a pointer to struct, got %T", circuit)
	}
	known := make(map[string]bool, len(values))
	if err := assignStruct(circuitValue.Elem(), "", values, known); err != nil {
		return err
	}
	for key := range values {
		if !known[key] {
			return fmt.Errorf("witness: unexpected key %q", key)
		}
	}
	return nil
}

func assignStruct(v reflect.Value, prefix string, values map[string][]string, known map[string]bool) error {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.PkgPath != "" {
			continue
		}
		key := sf.Name
		if prefix != "" {
			key = prefix + "_" + sf.Name
		}
		if err := assignValue(v.Field(i), key, values, known); err != nil {
			return err
		}
	}
	return nil
}

func assignValue(destination reflect.Value, key string, values map[string][]string, known map[string]bool) error {
	switch destination.Kind() {
	case reflect.Struct:
		return assignStruct(destination, key, values, known)
	case reflect.Interface:
		if err := claim(known, key); err != nil {
			return err
		}
		return assignScalar(values, key, destination)
	case reflect.Array:
		switch destination.Type().Elem().Kind() {
		case reflect.Interface:
			if err := claim(known, key); err != nil {
				return err
			}
			return assignArray(values, key, destination)
		case reflect.Struct, reflect.Array:
			for i := 0; i < destination.Len(); i++ {
				if err := assignValue(destination.Index(i), fmt.Sprintf("%s_%d", key, i), values, known); err != nil {
					return err
				}
			}
			return nil
		default:
			return fmt.Errorf("witness: field %q has unsupported array element kind %s", key, destination.Type().Elem().Kind())
		}
	default:
		return fmt.Errorf("witness: field %q has unsupported kind %s", key, destination.Kind())
	}
}

// claim records key as the path of one circuit variable. Field names may hold
// "_" and digits, so two variables can spell the same path (Inputs[0].Amount
// and a field named Inputs_0_Amount); one key must not feed both.
func claim(known map[string]bool, key string) error {
	if known[key] {
		return fmt.Errorf("witness: key %q names more than one circuit field", key)
	}
	known[key] = true
	return nil
}

func assignScalar(values map[string][]string, key string, destination reflect.Value) error {
	raw, ok := values[key]
	if !ok {
		return fmt.Errorf("witness: missing key %q", key)
	}
	if len(raw) != 1 {
		return fmt.Errorf("witness: key %q expected 1 value, got %d", key, len(raw))
	}
	n, err := parseDecimal(key, 0, raw[0])
	if err != nil {
		return err
	}
	destination.Set(reflect.ValueOf(frontend.Variable(n)))
	return nil
}

func assignArray(values map[string][]string, key string, destination reflect.Value) error {
	raw, ok := values[key]
	if !ok {
		return fmt.Errorf("witness: missing key %q", key)
	}
	if len(raw) != destination.Len() {
		return fmt.Errorf("witness: key %q expected %d values, got %d", key, destination.Len(), len(raw))
	}
	for i, value := range raw {
		n, err := parseDecimal(key, i, value)
		if err != nil {
			return err
		}
		destination.Index(i).Set(reflect.ValueOf(frontend.Variable(n)))
	}
	return nil
}

func parseDecimal(key string, index int, value string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		return nil, fmt.Errorf("witness: key %q[%d] invalid decimal %q", key, index, value)
	}
	return n, nil
}
