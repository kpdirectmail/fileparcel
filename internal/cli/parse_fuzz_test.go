package cli

import (
	"testing"
	"time"
)

func FuzzParseSize(f *testing.F) {
	for _, s := range []string{"1.5G", "10 MiB", "1e3k", "0x10", "9223372036854775807", "8388608T", "1_000", "+5", "infinity", "1e400"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := ParseSize(s)
		if err == nil && n < 0 {
			t.Fatalf("%q = %d", s, n)
		}
		if err == nil && n < 1<<59 { // EiB is shown, not read
			if m, err := ParseSize(HumanBytes(n)); err != nil || float64(m) < 0.9*float64(n) || float64(m) > 1.1*float64(n)+1 {
				t.Fatalf("%q = %d is shown as %q = %d %v", s, n, HumanBytes(n), m, err)
			}
		}
	})
}

func FuzzParseDuration(f *testing.F) {
	for _, s := range []string{"7d", "2w", "1d12h", "30m", "1.5d", "300000d", "1e9w1e9d", "nand", "1d-1h", "infd", "1d2w"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDuration(s)
		if err != nil {
			return
		}
		if d < 0 {
			t.Fatalf("%q = %v", s, d)
		}
		if HumanDuration(d) == "" {
			t.Fatalf("%q is shown as nothing", s)
		}
		// Longer is longer.
		if more, err := ParseDuration("1w" + s); err == nil && s[0] >= '0' && s[0] <= '9' && more < d && d < 200*365*24*time.Hour {
			t.Fatalf("%q = %v but one week more = %v", s, d, more)
		}
	})
}

func FuzzContentRange(f *testing.F) {
	f.Add("bytes 5-9/10")
	f.Fuzz(func(t *testing.T, s string) {
		if n, err := contentRangeStart(s); err == nil && n < 0 {
			t.Fatalf("%q = %d", s, n)
		}
	})
}
