package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

// mrs fixtures, base64-embedded so the repository stays text-only
// (the snapshot push path only carries UTF-8). Contents are byte
// identical to the files generated with the official mihomo
// v1.19.36 binary:
//   mihomo convert-ruleset domain text domain.txt domain.mrs
//   mihomo convert-ruleset ipcidr text ipcidr.txt ipcidr.mrs
// domain.txt:
//   exact.example.com / +.suffix.example.org /
//   .subonly.example.net / *.wild.example.io / plain.example.dev
// ipcidr.txt:
//   10.0.0.0/8 / 192.168.1.0/24 / 2001:db8::/32 / 203.0.113.7/32
// Reverse conversion (convert-ruleset domain mrs ...) by the same
// binary reproduced the source entries exactly.

const domainMrsBase64 = `
KLUv/QQA3QMAMscYHpA5BDsVZ7jLtMkmJv1fvxDx3VvG9MMmBzBwgO0mU4oVx5CjCsIhXN7mlOOa
hGlJ6oHP2oz9+9/97t3eZV6maqoiKuKPv32bUV7Wnxaj8axcJCxCRJIIEgVwYGYGEFhyMBQCCQBg
BAgEZIwbOGbRgGBNEizkkjktw9yh7A==
`

const ipcidrMrsBase64 = `
KLUv/QQAPQIAcgIJEtABAAu91hSEMuZ4UNDUMM7gPF/VeFUThsEH+J+eniQD20JGDgA4K6wuAAMB
CAG+mR1gAa0eAbCAAEERmuZEFcwYHBxhWbTu
`

func mrsFixture(t *testing.T, name string) []byte {
	t.Helper()
	var encoded string
	switch name {
	case "domain.mrs":
		encoded = domainMrsBase64
	case "ipcidr.mrs":
		encoded = ipcidrMrsBase64
	default:
		t.Fatalf("unknown mrs fixture %q", name)
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
	if err != nil {
		t.Fatalf("decode mrs fixture %s: %v", name, err)
	}
	return data
}
