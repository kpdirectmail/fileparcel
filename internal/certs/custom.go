package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"fileparcel/internal/core"
)

// Size limits of uploaded PEM material.
const (
	MaxCustomCertPEM = 64 << 10
	MaxCustomKeyPEM  = 16 << 10
)

// validateCustom checks an uploaded chain and key (DESIGN §10.4): PEM
// parses, the key matches the leaf, the leaf is currently valid, usable for
// TLS servers and carries SANs, and the chain is in order (each certificate
// signed by the next one).
func validateCustom(certPEMData, keyPEMData []byte, now time.Time) ([]*x509.Certificate, error) {
	if len(certPEMData) == 0 {
		return nil, core.Invalid("cert_pem", "the certificate chain is required")
	}
	if len(keyPEMData) == 0 {
		return nil, core.Invalid("key_pem", "the private key is required")
	}
	if len(certPEMData) > MaxCustomCertPEM {
		return nil, core.Invalid("cert_pem", "the certificate chain is too large")
	}
	if len(keyPEMData) > MaxCustomKeyPEM {
		return nil, core.Invalid("key_pem", "the private key is too large")
	}
	chain, err := parseCertsPEM(certPEMData)
	if err != nil {
		return nil, core.Invalid("cert_pem", "cannot parse the certificate chain: "+err.Error())
	}
	key, err := parseKeyPEM(keyPEMData)
	if err != nil {
		return nil, core.Invalid("key_pem", "cannot parse the private key: "+err.Error())
	}
	leaf := chain[0]
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return nil, core.Invalid("key_pem", "the private key does not match the certificate")
	}
	if err := checkValidity(leaf, now); err != nil {
		return nil, core.Invalid("cert_pem", err.Error())
	}
	if leaf.IsCA {
		return nil, core.Invalid("cert_pem", "the first certificate must be the server certificate, not a CA")
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, core.Invalid("cert_pem", "the certificate has no DNS or IP subject alternative names")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, core.Invalid("cert_pem", "the certificate is not valid for TLS servers (extended key usage)")
	}
	// A key that TLS has no signature for (ECDSA P-224) would make every
	// connection to the names of the certificate fail.
	hello := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: []tls.SignatureScheme{
		tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512, tls.PSSWithSHA256, tls.Ed25519}}
	if err := hello.SupportsCertificate(tlsCert(chain, key)); err != nil {
		return nil, core.Invalid("cert_pem", "TLS cannot use a key of this type or size; use RSA with 2048 bits or more, or ECDSA P-256 or P-384")
	}
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return nil, core.Invalid("cert_pem", fmt.Sprintf("the chain is not in order: certificate %d is not signed by certificate %d", i+1, i+2))
		}
	}
	return chain, nil
}

// SetCustom implements core.Certs: installs an uploaded certificate chain
// and key (key sealed at rest). It is served for the names it covers.
func (svc *Service) SetCustom(ctx context.Context, by *core.Principal, certPEMData, keyPEMData []byte) error {
	entry := core.AuditEntry{Action: core.ActCertCustomSet, TargetType: "certificate", TargetName: "custom"}
	chain, err := validateCustom(certPEMData, keyPEMData, svc.env.Now())
	if err != nil {
		entry.Outcome = core.OutcomeFailure
		entry.Details = map[string]any{"error": err.Error()}
		svc.audit(ctx, entry)
		return err
	}
	key, _ := parseKeyPEM(keyPEMData) // validated above
	if !svc.keysUnlocked() {
		return core.ErrKeysLocked
	}
	svc.opMu.Lock()
	defer svc.opMu.Unlock()
	// Staged like the leaf (issueLeaf): the new key goes to key.pem.next.enc,
	// the certificate rename is the commit point, and only then is the key
	// written to key.pem.enc. A failure or crash before the commit leaves the
	// old pair; after it, loadCustomInto falls back to the staged key and
	// settleCustomKey completes the change before the next one.
	if err := svc.settleCustomKey(); err != nil {
		return err
	}
	if err := svc.sealKeyFile(fileCustomKeyNext, aadCustomKeyNext, key); err != nil {
		return err
	}
	var pemChain []byte
	for _, c := range chain {
		pemChain = append(pemChain, certPEM(c.Raw)...)
	}
	if err := writeFileAtomic(svc.path(fileCustomCert), pemChain, 0o644); err != nil {
		_ = svc.removeKeyFiles(fileCustomKeyNext)
		return err
	}
	if err := svc.sealKeyFile(fileCustomKey, aadCustomKey, key); err != nil {
		// Committed: the pair on disk is cert.pem + key.pem.next.enc.
		svc.log.Warn("cannot move the new custom key into place; it is kept as "+fileCustomKeyNext, "err", err)
	} else if err := svc.removeKeyFiles(fileCustomKeyNext); err != nil {
		svc.log.Warn("cannot remove the staged custom key", "file", fileCustomKeyNext, "err", err)
	}
	next := svc.snapshot().clone()
	next.customCert = chain[0]
	next.custom = tlsCert(chain, key)
	svc.state.Store(next)
	svc.publishChanged()
	info := certInfo(chain[0], core.CertSourceCustom)
	entry.Details = map[string]any{"names": append(info.DNSNames, info.IPs...), "issuer": info.Issuer,
		"not_after": info.NotAfter.Format(time.RFC3339), "fingerprint": info.Fingerprint}
	svc.audit(ctx, entry)
	return nil
}

// settleCustomKey finishes a custom certificate change interrupted by a
// crash (SetCustom), so that key.pem.enc matches cert.pem again and the
// staged key can be replaced. A staged key of another certificate was never
// committed; the caller overwrites it.
func (svc *Service) settleCustomKey() error {
	cb, err := readOptional(svc.path(fileCustomCert))
	if err != nil || cb == nil {
		return err
	}
	chain, err := parseCertsPEM(cb)
	if err != nil {
		return nil // no certificate the staged key could belong to
	}
	if staged := svc.stagedCustomKey(chain[0]); staged != nil {
		return svc.sealKeyFile(fileCustomKey, aadCustomKey, staged)
	}
	return nil
}

// removeKeyFiles removes sealed key files under the key-file lock: a
// rotation must not re-create them.
func (svc *Service) removeKeyFiles(rels ...string) error {
	release := svc.lockKeyFiles()
	defer release()
	var errs []error
	for _, rel := range rels {
		errs = append(errs, removeOptional(svc.path(rel)))
	}
	return errors.Join(errs...)
}

// ClearCustom implements core.Certs: removes the uploaded certificate.
func (svc *Service) ClearCustom(ctx context.Context, by *core.Principal) error {
	svc.opMu.Lock()
	defer svc.opMu.Unlock()
	st := svc.snapshot()
	if st.customCert == nil {
		if b, _ := readOptional(svc.path(fileCustomKey)); b == nil {
			return core.NotFoundf("no custom certificate is installed")
		}
	}
	err := errors.Join(removeOptional(svc.path(fileCustomCert)), svc.removeKeyFiles(fileCustomKeyNext, fileCustomKey))
	if err != nil {
		return err
	}
	next := st.clone()
	next.customCert, next.custom = nil, nil
	svc.state.Store(next)
	svc.publishChanged()
	svc.audit(ctx, core.AuditEntry{Action: core.ActCertCustomClear, TargetType: "certificate", TargetName: "custom"})
	return nil
}
