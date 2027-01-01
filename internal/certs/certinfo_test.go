package certs

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
)

// Certificates of Let's Encrypt have no subject any more (seen with its test
// server "pebble"); the pages and "cert status" showed "-" for them.
func TestCertInfoWithoutSubject(t *testing.T) {
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"files.example.org", "www.example.org"}}
	if got := certInfo(c, "acme").Subject; got != "CN=files.example.org" {
		t.Errorf("subject %q", got)
	}
	c.Subject = pkix.Name{CommonName: "www.example.org"}
	if got := certInfo(c, "acme").Subject; got != "CN=www.example.org" {
		t.Errorf("subject %q", got)
	}
}
