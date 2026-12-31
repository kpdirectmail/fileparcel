package settingsapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"fileparcel/internal/core"
	"fileparcel/internal/netinfo"
	"fileparcel/internal/web/mw"
)

// Extension hooks of the settings routes (v4). Every feature adds its per-key
// rules in its own file: caps.go (the permission a key needs; roles),
// managed.go (keys owned by another route; Tailscale Funnel/Serve).

// checkKeys runs the per-key checks of PATCH/DELETE /admin/settings for every
// known key (unknown keys: the store answers 422), before checkElevation:
// capGuard (caps.go, 403) for every key first, then managedGuard (managed.go,
// 409) for every key. A request that touches a key the caller may not change
// is therefore refused with 403 even when another of its keys is managed.
func (a *api) checkKeys(r *http.Request, views map[string]core.SettingView, keys []string) error {
	p := mw.Principal(r)
	return runKeyChecks(views, keys,
		func(v core.SettingView) error { return capGuard(p, v) },
		managedGuard)
}

// runKeyChecks applies each check, in order, to every key of keys that is in
// views; the first error wins.
func runKeyChecks(views map[string]core.SettingView, keys []string, checks ...func(core.SettingView) error) error {
	for _, check := range checks {
		for _, k := range keys {
			v, ok := views[k]
			if !ok {
				continue
			}
			if err := check(v); err != nil {
				return err
			}
		}
	}
	return nil
}

// listable reports whether GET /admin/settings shows v to the caller (capVisible, caps.go).
func listable(p *core.Principal, v core.SettingView) bool { return capVisible(p, v) }

// extraWarnings are appended to the PATCH /admin/settings warnings
// (ingressWarnings, managed.go; proxyWarnings, backupWarnings).
func (a *api) extraWarnings(ctx context.Context, changes map[string]json.RawMessage) []string {
	return slices.Concat(a.ingressWarnings(changes), a.proxyWarnings(ctx, changes), a.backupWarnings(changes))
}

// backupWarnings says at once that every backup fails from now on when a
// PATCH left passphrase encryption without a passphrase. The two are set one
// after the other here, so it is no error (PUT /admin/backups/config, which
// takes both, refuses it).
func (a *api) backupWarnings(changes map[string]json.RawMessage) []string {
	_, mode := changes[keyBackupEncryption]
	_, pass := changes[keyBackupPassphrase]
	if !mode && !pass || a.d == nil || a.d.Env == nil || a.d.Settings == nil ||
		a.d.Settings.String(keyBackupEncryption) != core.BackupPassphrase {
		return nil
	}
	// Raw masks a secret; an empty one stays empty.
	if raw, err := a.d.Settings.Raw(keyBackupPassphrase); err != nil || string(raw) != `""` {
		return nil
	}
	return []string{"backups are to be encrypted with a passphrase, but none is set: every backup fails until " +
		keyBackupPassphrase + " is set"}
}

// proxyWarnings says at once what the doctor reports from now on when a
// PATCH made every visitor a trusted proxy.
func (a *api) proxyWarnings(ctx context.Context, changes map[string]json.RawMessage) []string {
	if _, ok := changes["server.trusted_proxies"]; !ok || a.d == nil {
		return nil
	}
	n, ok := a.d.Network.(exposureLister)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range n.Exposures(ctx) {
		if e.ID == netinfo.ExposureTrustedProxies {
			out = append(out, e.Message+" "+e.Hint)
		}
	}
	return out
}
