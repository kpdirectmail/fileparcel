package ziputil

import (
	"fmt"
	"io"
	"strconv"
	"strings"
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

// Long names are shortened to make room for the number, so different ones can
// want the same variants: here each folder has the name of a file.
func TestManyShortenedNames(t *testing.T) {
	const n = 25_000
	for _, dirFirst := range []bool{false, true} {
		start := time.Now()
		a, err := New(io.Discard, Options{Format: FormatZip})
		if err != nil {
			t.Fatal(err)
		}
		long := strings.Repeat("d", 251)
		for i := range n {
			name := fmt.Sprintf("%s%04s", long, strconv.FormatInt(int64(i), 36))
			pair := []string{name, name + "/x"}
			if dirFirst {
				pair[0], pair[1] = pair[1], pair[0]
			}
			for _, p := range pair {
				got, err := a.fileName(p, 0)
				if err != nil {
					t.Fatal(err)
				}
				if num := fmt.Sprintf(" (%d)", i+1); p == pair[1] && !strings.HasSuffix(strings.TrimSuffix(got, "/x"), num) {
					t.Fatalf("%s is called %q, want number %d", p, got, i+1)
				}
			}
			if i%1000 == 0 && time.Since(start) > 10*time.Second {
				t.Fatalf("%d of %d pairs took %v", i, n, time.Since(start))
			}
		}
	}
}
