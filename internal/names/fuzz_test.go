package names

import (
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// FuzzNames checks what the rest of the program relies on: a cleaned name
// stays as it is when cleaned again, has a stable key, and its numbered
// variants are valid names that differ from it and from each other.
func FuzzNames(f *testing.F) {
	for _, s := range []string{"a.txt", " Ä.TXT ", ".bashrc", "a (1).txt", "x.", "..", "e\u0301", "İ", "ŉ.ﬁ", "a . b", strings.Repeat("é", 127) + ".x",
		"a." + strings.Repeat("b", 253), "\u0345\u0399", "ẛ̣"} {
		f.Add(s, 1, false)
		f.Add(s, 12, true)
	}
	f.Fuzz(func(t *testing.T, s string, n int, dir bool) {
		nfc, key, err := Clean(s)
		if err != nil {
			return
		}
		if again, k2, err := Clean(nfc); err != nil || again != nfc || k2 != key {
			t.Fatalf("%q → %q → %q %v (keys %q, %q)", s, nfc, again, err, key, k2)
		}
		if k := Key(key); k != key {
			t.Fatalf("the key of %q is not stable: %q → %q", nfc, key, k)
		}
		if k := Key(norm.NFD.String(nfc)); k != key {
			t.Fatalf("%q written with combining characters has the key %q, not %q", nfc, k, key)
		}
		for _, up := range []string{strings.ToUpper(nfc), strings.ToLower(nfc)} {
			if !norm.NFC.IsNormalString(Key(up)) {
				t.Fatalf("key of %q is not normalized", up)
			}
		}
		if n = n & 0xffff; n == 0 {
			return
		}
		one, two := Numbered(nfc, n, dir), Numbered(nfc, n+1, dir)
		for _, v := range []string{one, two} {
			got, _, err := Clean(v)
			if err != nil || !utf8.ValidString(v) {
				t.Fatalf("variant %q of %q is not a name: %v", v, nfc, err)
			}
			if got != v {
				t.Fatalf("variant %q of %q is not clean: %q", v, nfc, got)
			}
			if Key(v) == key {
				t.Fatalf("variant %q of %q has the same key", v, nfc)
			}
		}
		if Key(one) == Key(two) {
			t.Fatalf("variants %d and %d of %q are one name", n, n+1, nfc)
		}
		segs, err := SplitRelPath(nfc)
		if err != nil || len(segs) != 1 || segs[0] != nfc {
			t.Fatalf("SplitRelPath(%q) = %q, %v", nfc, segs, err)
		}
	})
}

// FuzzSplitRelPath: whatever comes out is a list of clean names, and the
// joined path splits into the same list.
func FuzzSplitRelPath(f *testing.F) {
	for _, s := range []string{"a/b", "a/ b /c.txt", "a//b", "/a", "a/", "a/../b", "é/e\u0301"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		segs, err := SplitRelPath(s)
		if err != nil {
			return
		}
		for _, g := range segs {
			if c, _, err := Clean(g); err != nil || c != g {
				t.Fatalf("%q: segment %q: %q %v", s, g, c, err)
			}
		}
		j := strings.Join(segs, "/")
		again, err := SplitRelPath(j)
		if len(j) > MaxPathBytes {
			return
		}
		if err != nil || strings.Join(again, "/") != j {
			t.Fatalf("%q → %q → %q %v", s, segs, again, err)
		}
	})
}

// FuzzFindNumbered: with a set of taken variants the result is a free one,
// the variant before it is taken, and among the first ones it is the smallest.
func FuzzFindNumbered(f *testing.F) {
	f.Add([]byte{0xff, 0x0f}, 1)
	f.Fuzz(func(t *testing.T, taken []byte, from int) {
		from &= 1
		limit := len(taken)*8 + 3
		free := func(n int) (bool, error) { return n/8 >= len(taken) || taken[n/8]&(1<<(n%8)) == 0, nil }
		n, err := FindNumbered(from, limit, free)
		if err != nil || n < from {
			t.Fatalf("no number: %d %v", n, err)
		}
		if ok, _ := free(n); !ok {
			t.Fatalf("%d is taken", n)
		}
		if n > from {
			if ok, _ := free(n - 1); ok {
				t.Fatalf("%d is not the first of a run", n)
			}
		}
		for i := from; i < min(from+numberedLinear, n); i++ {
			if ok, _ := free(i); ok {
				t.Fatalf("%d is free, got %d", i, n)
			}
		}
	})
}
