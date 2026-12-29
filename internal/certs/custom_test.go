package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
)

// sealHook is fakeKeys with a callback before every SealField.
type sealHook struct {
	*fakeKeys
	before func(aad string)
}

func (k sealHook) SealField(aad string, pt []byte) (string, error) {
	k.before(aad)
	return k.fakeKeys.SealField(aad, pt)
}

// The custom key and certificate used to be replaced one after the other. A
// certificate that could not be written, or a crash between the two, left the
// new key next to the old certificate: after the next start the custom
// certificate was not served and its key was gone for good. The new key is
// now staged as key.pem.next.enc and the certificate rename is the commit
// point.
func TestCustomSwapSurvivesACrash(t *testing.T) {
	const name = "files.example.com"
	ctx := context.Background()
	read := func(t *testing.T, svc *Service, rel string) []byte {
		t.Helper()
		b, err := os.ReadFile(svc.path(rel))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(t *testing.T, svc *Service, rel string, b []byte) {
		t.Helper()
		if err := os.WriteFile(svc.path(rel), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// stage writes key as SetCustom stages it.
	stage := func(t *testing.T, svc *Service, keyPEMData []byte) {
		t.Helper()
		key, err := parseKeyPEM(keyPEMData)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.sealKeyFile(fileCustomKeyNext, aadCustomKeyNext, key); err != nil {
			t.Fatal(err)
		}
	}
	serves := func(t *testing.T, svc *Service, root *testCA, want *x509.Certificate) {
		t.Helper()
		st := svc.snapshot()
		if st.custom == nil || !st.custom.Leaf.Equal(want) {
			t.Fatal("the expected custom certificate was not loaded")
		}
		if _, err := handshake(t, svc, &tls.Config{ServerName: name, RootCAs: caPool(root.cert)}); err != nil {
			t.Fatalf("handshake: %v", err)
		}
	}
	noStaged := func(t *testing.T, svc *Service) {
		t.Helper()
		if _, err := os.Stat(svc.path(fileCustomKeyNext)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind: %v", fileCustomKeyNext, err)
		}
	}
	// failWrite runs SetCustom with a certificate that cannot be replaced once
	// the key is staged: renaming a file over a directory fails, as writing to
	// a full disk does.
	failWrite := func(t *testing.T, te *testEnv, svc *Service, cp, kp []byte) {
		t.Helper()
		crt := svc.path(fileCustomCert)
		saved := read(t, svc, fileCustomCert)
		te.env.Keys = sealHook{te.keys, func(aad string) {
			if aad == aadCustomKeyNext {
				if err := errors.Join(os.Remove(crt), os.MkdirAll(filepath.Join(crt, "x"), 0o700)); err != nil {
					t.Error(err)
				}
			}
		}}
		err := svc.SetCustom(ctx, nil, cp, kp)
		te.env.Keys = te.keys
		if err == nil {
			t.Fatal("SetCustom succeeded without writing the certificate")
		}
		if err := os.RemoveAll(crt); err != nil {
			t.Fatal(err)
		}
		write(t, svc, fileCustomCert, saved)
	}
	setup := func(t *testing.T) (te *testEnv, svc *Service, root *testCA, oldLeaf *x509.Certificate) {
		te = newTestEnv(t)
		svc = te.initService(t)
		root = newTestCA(t, "root")
		cp, kp, leaf := root.leaf(t, leafOpts{names: []string{name}})
		if err := svc.SetCustom(ctx, nil, cp, kp); err != nil {
			t.Fatal(err)
		}
		noStaged(t, svc) // a completed swap leaves no staged key
		return te, svc, root, leaf
	}

	t.Run("the certificate cannot be written", func(t *testing.T) {
		te, svc, root, oldLeaf := setup(t)
		cp, kp, _ := root.leaf(t, leafOpts{names: []string{name}})
		failWrite(t, te, svc, cp, kp)
		noStaged(t, svc)
		serves(t, svc, root, oldLeaf)
		serves(t, te.service(t), root, oldLeaf)
	})
	t.Run("before the commit", func(t *testing.T) {
		te, svc, root, oldLeaf := setup(t)
		cp, kp, newLeaf := root.leaf(t, leafOpts{names: []string{name}})
		stage(t, svc, kp)
		svc2 := te.service(t)
		serves(t, svc2, root, oldLeaf)
		if err := svc2.SetCustom(ctx, nil, cp, kp); err != nil {
			t.Fatal(err)
		}
		noStaged(t, svc2)
		serves(t, te.service(t), root, newLeaf)
	})
	t.Run("after the commit", func(t *testing.T) {
		te, svc, root, _ := setup(t)
		cp, kp, newLeaf := root.leaf(t, leafOpts{names: []string{name}})
		stage(t, svc, kp)
		write(t, svc, fileCustomCert, cp)
		// Sealed at the start: the staged key is found after the unlock.
		te.keys.setState(core.KeyStateLocked)
		svc2 := te.service(t)
		te.keys.setState(core.KeyStateUnlocked)
		svc2.ensureCustomLoaded()
		serves(t, svc2, root, newLeaf)
		// The next change completes this one before it stages its own key.
		cp3, kp3, _ := root.leaf(t, leafOpts{names: []string{name}})
		failWrite(t, te, svc2, cp3, kp3)
		noStaged(t, svc2)
		serves(t, te.service(t), root, newLeaf)
	})
	t.Run("removal", func(t *testing.T) {
		_, svc, root, _ := setup(t)
		_, kp, _ := root.leaf(t, leafOpts{names: []string{name}})
		stage(t, svc, kp)
		if err := svc.ClearCustom(ctx, nil); err != nil {
			t.Fatal(err)
		}
		noStaged(t, svc)
	})
}

// A field KEK rotation (package keys) re-seals every certs/**/*.enc file with
// the AAD "file|<path in the home directory without .enc>": a key sealed
// under any other AAD would be lost with its retired KEK.
func TestSealedKeyFilesFollowTheRotationRule(t *testing.T) {
	for rel, aad := range map[string]string{fileCAKey: aadCAKey, fileClientCAKey: aadClientCAKey,
		fileCustomKey: aadCustomKey, fileCustomKeyNext: aadCustomKeyNext} {
		if base, ok := strings.CutSuffix(rel, ".enc"); !ok || aad != "file|certs/"+base {
			t.Errorf("%s is sealed with %q", rel, aad)
		}
	}
}

// An ECDSA P-224 certificate used to be accepted, and every connection to a
// name it covers then failed in the handshake.
func TestCustomRefusesKeysTLSCannotUse(t *testing.T) {
	const name = "files.example.com"
	root := newTestCA(t, "root")
	for _, tc := range []struct {
		curve elliptic.Curve
		ok    bool
	}{{elliptic.P224(), false}, {elliptic.P256(), true}, {elliptic.P384(), true}, {elliptic.P521(), true}} {
		te := newTestEnv(t)
		svc := te.initService(t)
		key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serial, _ := newSerial()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, DNSNames: []string{name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}, root.cert, key.Public(), root.key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		err = svc.SetCustom(context.Background(), nil, certPEM(der), pemBlock("PRIVATE KEY", keyDER))
		if ce := core.AsError(err); (err == nil) != tc.ok || err != nil && (ce == nil || ce.Field != "cert_pem") {
			t.Fatalf("%s: SetCustom: %v", tc.curve.Params().Name, err)
		}
		// Whatever was decided, the name can be reached.
		pool := caPool(svc.snapshot().ca)
		pool.AddCert(root.cert)
		if _, err := handshake(t, svc, &tls.Config{ServerName: name, RootCAs: pool}); err != nil && !errors.As(err, new(x509.HostnameError)) &&
			!errors.As(err, new(*tls.CertificateVerificationError)) {
			t.Fatalf("%s: handshake: %v", tc.curve.Params().Name, err)
		}
	}
}
