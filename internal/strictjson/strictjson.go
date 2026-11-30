// Package strictjson decodes bounded model responses with an exact, unambiguous schema.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

func Decode(data []byte, limit int, allowed map[string]bool, destination any) error {
	if len(data) == 0 || len(data) > limit || !utf8.Valid(data) {
		return errors.New("invalid JSON length or encoding")
	}
	if err := uniqueKeys(json.NewDecoder(bytes.NewReader(data)), 0, allowed); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// encoding/json otherwise silently accepts duplicate object keys. An ambiguous schema is not a claim.
func uniqueKeys(decoder *json.Decoder, depth int, allowed map[string]bool) error {
	if depth > 12 {
		return errors.New("too deeply nested")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			// Struct decoding is case-insensitive; the wire schema is deliberately exact.
			if !ok || !allowed[key] || seen[key] {
				return errors.New("duplicate key")
			}
			seen[key] = true
			if err := uniqueKeys(decoder, depth+1, allowed); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := uniqueKeys(decoder, depth+1, allowed); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected delimiter")
	}
	_, err = decoder.Token()
	return err
}
