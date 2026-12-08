package kmipkit

import (
	"strconv"
	"strings"
)

// Tag is a tag of KMIP: which field, attribute or structure an item is.
// The constants (TagUniqueIdentifier...) are generated from the tables of
// the specification.
type Tag uint32

// hexadecimal is a number as KMIP writes one it has no name for.
func hexadecimal(value uint32) string {
	return "0x" + strings.ToUpper(strconv.FormatUint(uint64(value), 16))
}

// describeMask names each bit with name, joined with " | ": a bit without
// a name is written as its number, and no bit at all as "0".
func describeMask(bits uint32, name func(bit uint32) string) string {
	if bits == 0 {
		return "0"
	}
	var parts []string
	for n := range 32 {
		bit := uint32(1) << n
		if bits&bit == 0 {
			continue
		}
		if text := name(bit); text != "" {
			parts = append(parts, text)
		} else {
			parts = append(parts, hexadecimal(bit))
		}
	}
	return strings.Join(parts, " | ")
}
