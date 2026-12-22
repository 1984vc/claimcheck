package webauthn

import (
	"encoding/binary"
	"errors"
	"math"
)

type CborError struct{ Message string }

func (e *CborError) Error() string { return e.Message }

func cborErr(msg string) error { return &CborError{Message: msg} }

const maxCborDepth = 16

func DecodeCbor(bytes []byte, start int, depth int) (any, int, error) {
	if depth > maxCborDepth {
		return nil, 0, cborErr("CBOR nesting is too deep")
	}
	if start >= len(bytes) {
		return nil, 0, cborErr("unexpected end of CBOR")
	}
	initial := bytes[start]
	major := initial >> 5
	additional := initial & 0x1f
	offset := start + 1
	var argument uint64
	switch {
	case additional < 24:
		argument = uint64(additional)
	case additional == 24:
		if offset+1 > len(bytes) {
			return nil, 0, cborErr("truncated CBOR length")
		}
		argument = uint64(bytes[offset])
		offset++
	case additional == 25:
		if offset+2 > len(bytes) {
			return nil, 0, cborErr("truncated CBOR length")
		}
		argument = uint64(binary.BigEndian.Uint16(bytes[offset : offset+2]))
		offset += 2
	case additional == 26:
		if offset+4 > len(bytes) {
			return nil, 0, cborErr("truncated CBOR length")
		}
		argument = uint64(binary.BigEndian.Uint32(bytes[offset : offset+4]))
		offset += 4
	case additional == 27:
		if offset+8 > len(bytes) {
			return nil, 0, cborErr("truncated CBOR length")
		}
		argument = binary.BigEndian.Uint64(bytes[offset : offset+8])
		offset += 8
		if argument > math.MaxInt64 {
			return nil, 0, cborErr("CBOR integer is too large")
		}
	default:
		return nil, 0, cborErr("indefinite or reserved CBOR length")
	}
	switch major {
	case 0:
		if argument > math.MaxInt64 {
			return nil, 0, cborErr("CBOR integer is too large")
		}
		return int64(argument), offset, nil
	case 1:
		return -1 - int64(argument), offset, nil
	case 2:
		if argument > uint64(len(bytes)-offset) {
			return nil, 0, cborErr("truncated CBOR byte string")
		}
		value := append([]byte(nil), bytes[offset:offset+int(argument)]...)
		return value, offset + int(argument), nil
	case 3:
		if argument > uint64(len(bytes)-offset) {
			return nil, 0, cborErr("truncated CBOR text string")
		}
		value := string(bytes[offset : offset+int(argument)])
		return value, offset + int(argument), nil
	case 4:
		if argument > 4096 {
			return nil, 0, cborErr("CBOR array is too large")
		}
		out := make([]any, 0, int(argument))
		for i := uint64(0); i < argument; i++ {
			item, next, err := DecodeCbor(bytes, offset, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, item)
			offset = next
		}
		return out, offset, nil
	case 5:
		if argument > 4096 {
			return nil, 0, cborErr("CBOR map is too large")
		}
		out := make(map[any]any, int(argument))
		for i := uint64(0); i < argument; i++ {
			key, next, err := DecodeCbor(bytes, offset, depth+1)
			if err != nil {
				return nil, 0, err
			}
			offset = next
			item, next2, err := DecodeCbor(bytes, offset, depth+1)
			if err != nil {
				return nil, 0, err
			}
			offset = next2
			if key == nil {
				return nil, 0, cborErr("unsupported CBOR map key")
			}
			switch key.(type) {
			case int64, string, bool, []byte:
			default:
				return nil, 0, cborErr("unsupported CBOR map key")
			}
			// []byte is not comparable, but WebAuthn doesn't use byte keys.
			if _, ok := key.([]byte); ok {
				return nil, 0, cborErr("unsupported CBOR map key")
			}
			out[key] = item
		}
		return out, offset, nil
	case 6:
		return DecodeCbor(bytes, offset, depth+1)
	case 7:
		switch additional {
		case 20:
			return false, offset, nil
		case 21:
			return true, offset, nil
		case 22:
			return nil, offset, nil
		default:
			return nil, 0, cborErr("unsupported CBOR simple value")
		}
	default:
		return nil, 0, cborErr("unsupported CBOR type")
	}
}

func DecodeCborExact(bytes []byte) (any, error) {
	value, offset, err := DecodeCbor(bytes, 0, 0)
	if err != nil {
		return nil, err
	}
	if offset != len(bytes) {
		return nil, cborErr("trailing bytes after CBOR value")
	}
	return value, nil
}

func cborBytes(value any, label string) ([]byte, error) {
	b, ok := value.([]byte)
	if !ok {
		return nil, cborErr(label + " must be a byte string")
	}
	return b, nil
}

func cborText(value any, label string) (string, error) {
	s, ok := value.(string)
	if !ok {
		return "", cborErr(label + " must be a text string")
	}
	return s, nil
}

func cborMap(value any, label string) (map[any]any, error) {
	m, ok := value.(map[any]any)
	if !ok {
		return nil, cborErr(label + " must be a map")
	}
	return m, nil
}

func mapInt(m map[any]any, key int64) (any, bool) {
	v, ok := m[any(key)]
	return v, ok
}

func mapText(m map[any]any, key string) (any, bool) {
	v, ok := m[any(key)]
	return v, ok
}

var _ = errors.New
