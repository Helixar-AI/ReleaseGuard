package cbomtest

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
)

// LeakNeedles returns common textual encodings of generated private material.
func LeakNeedles(material ...[]byte) [][]byte {
	seen := make(map[string]struct{})
	var needles [][]byte
	for _, value := range material {
		if len(value) < 4 {
			continue
		}
		representations := [][]byte{
			append([]byte(nil), value...),
			[]byte(base64.StdEncoding.EncodeToString(value)),
			[]byte(hex.EncodeToString(value)),
			[]byte(fmt.Sprintf("%#v", value)),
			[]byte(fmt.Sprint(value)),
			[]byte(strconv.Quote(string(value))),
		}
		for _, representation := range representations {
			if len(representation) < 4 {
				continue
			}
			key := string(representation)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			needles = append(needles, representation)
		}
	}
	return needles
}

// ScanForNeedles reports whether rendered output contains any generated secret representation.
func ScanForNeedles(rendered string, needles [][]byte) bool {
	for _, needle := range needles {
		if len(needle) > 0 && bytes.Contains([]byte(rendered), needle) {
			return true
		}
	}
	return false
}
