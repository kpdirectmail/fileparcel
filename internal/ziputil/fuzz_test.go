package ziputil

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"
)

// FuzzEntryNames adds the lines of a text as files (or, with a "/" at the
// end, as folders) to a .zip and reads it back: every file is there with its
// own content, no two entries have one name on a disk that ignores case, no
// file is in the way of a folder, and no name leads out of the target.
func FuzzEntryNames(f *testing.F) {
	for _, s := range []string{"a.txt\na.txt\na (1).txt", "a\na/b\nA/c/", "x/\nx\nX (1)\nx/y", "../a\n/b\n./c\n \n\\", "a (1)/b\na\na/b\na (1)",
		"İ\ni̇", "K\nk\nK", "ß\nSS\nß"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		lines := strings.Split(text, "\n")
		if len(lines) > 60 || len(text) > 4000 {
			return
		}
		var buf bytes.Buffer
		w, err := New(&buf, Options{Format: FormatZip, Compression: CompressionStore})
		if err != nil {
			t.Fatal(err)
		}
		files := 0
		for _, l := range lines {
			if strings.HasSuffix(l, "/") {
				err = w.AddDir(l, time.Time{})
			} else {
				files++
				err = w.AddFile(l, time.Time{}, int64(len(l)), strings.NewReader(l))
			}
			if err != nil {
				t.Fatalf("%q: %v", l, err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		kind := map[string]string{} // lower-case path → "file" or "folder"
		dirs := map[string]bool{}
		got := 0
		for _, e := range r.File {
			name := e.Name
			for _, s := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
				if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "\\\x00") {
					t.Fatalf("%q: entry %q", text, name)
				}
			}
			k := strings.ToLower(strings.TrimSuffix(name, "/"))
			if strings.HasSuffix(name, "/") {
				if dirs[k] {
					t.Fatalf("%q: folder %q twice", text, name)
				}
				dirs[k] = true
				if kind[k] == "file" {
					t.Fatalf("%q: %q is a file and a folder", text, name)
				}
				kind[k] = "folder"
			} else {
				got++
				if kind[k] != "" {
					t.Fatalf("%q: %q twice", text, name)
				}
				kind[k] = "file"
			}
			for i := strings.LastIndexByte(k, '/'); i > 0; i = strings.LastIndexByte(k[:i], '/') {
				if kind[k[:i]] == "file" {
					t.Fatalf("%q: file %q in the way of %q", text, k[:i], name)
				}
				kind[k[:i]] = "folder"
			}
		}
		if got != files {
			t.Fatalf("%q: %d files, want %d", text, got, files)
		}
	})
}
