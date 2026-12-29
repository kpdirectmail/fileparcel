package ziputil

import (
	"fmt"
	"io"
	"testing"
	"time"
)

// Whoever fills an upload decides how many files of one name it has, in any
// mix of upper and lower case: numbering them must not look at all the
// earlier ones again for each.
func TestManyFilesOfOneName(t *testing.T) {
	const n = 50_000
	start := time.Now()
	a, err := New(io.Discard, Options{Format: FormatZip})
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		name := []byte("d/aaaaaaaaaaaaaaaa.txt")
		for bit := range 16 {
			if i>>bit&1 == 1 {
				name[2+bit] = 'A'
			}
		}
		got, err := a.fileName(string(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("%s (%d).txt", name[:18], i); i > 0 && got != want {
			t.Fatalf("file %d is called %q, want %q", i, got, want)
		}
	}
	// a name in between that is taken already is not used twice
	for _, want := range []string{"b (2).txt", "b.txt", "b (1).txt", "b (3).txt"} {
		in := "b.txt"
		if want == "b (2).txt" {
			in = want
		}
		if got, err := a.fileName(in, 0); err != nil || got != want {
			t.Errorf("got %q, %v; want %q", got, err, want)
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("%d files of one name took %v", n, d)
	}
}
