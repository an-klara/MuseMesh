package musemesh

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Pinned trust roots.
//
// PinnedMBSignPubKeys are the MuseBridge bundle-signing public
// keys (active + pre-generated backup) this build trusts for
// pairing v2 bundles. A bundle whose signature does not verify
// under one of these keys is refused before decryption — the
// knock relay cannot fabricate onboarding config. The backup key
// is pinned from day one so MB can rotate signing keys without a
// flag day; after a rotation MB mints a new backup whose public
// key ships in the next node release.
//
// PinnedUpdatePubKey is the separate release-manifest signing
// key (separate from the bundle keys on purpose: the online MB
// bundle key must not be able to sign code). It is the default
// when config update_pubkey is empty.
//
// Both are public keys, safe to publish. A different MuseBridge
// (self-hosted / another owner) overrides them via config
// mb_sign_pubkeys / update_pubkey — config wins over the pin so
// the tool stays reusable; an empty pin + empty config refuses
// onboarding/updates rather than trusting blindly.
var PinnedMBSignPubKeys = []string{
	// Self-hosted MuseBridge deployment bundle-signing public keys
	// from /local/v1/signing-keys. Active first, backup second.
	"yYSomhHtlf+HXDcIIrHdGc/2S/hO3ndRFTKtS5lM5OI=", // c205790d7bfaa3fe active
	"T315sjmEVpn+dgISW1TZD/PA3AUzQEC1iaRZdpN/PBc=", // c7907975db72f274 backup
}

// PinnedUpdatePubKey fingerprint 2c824cfe79dd4534.
var PinnedUpdatePubKey = "Xz4eqZ97k+3HmmNegU1mutsO9ah1okVBoKeU6Yp0ETk="

// KeyFingerprint is the short public-key identifier shown to the
// user for comparison (sha256[:8] hex, same as MB key_id).
func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// parsePubKeys decodes base64 ed25519 public keys keyed by
// fingerprint. Invalid entries are an error, never silently
// skipped (a typo'd pin must not quietly shrink the trust set).
func parsePubKeys(b64s []string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	for _, s := range b64s {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("pinned public key %q is not a base64 ed25519 key", s)
		}
		pub := ed25519.PublicKey(raw)
		out[KeyFingerprint(pub)] = pub
	}
	return out, nil
}

// mbSignKeys resolves the trusted bundle-signing keys: config
// override wins, else the built-in pin.
func (c Config) mbSignKeys() (map[string]ed25519.PublicKey, error) {
	if len(c.MBSignPubKeys) > 0 {
		return parsePubKeys(c.MBSignPubKeys)
	}
	return parsePubKeys(PinnedMBSignPubKeys)
}

// updateKeys resolves trusted manifest-signing keys: config
// update_pubkey (single) plus the built-in pin, so a rotation
// overlap verifies under either.
func (c Config) updateKeys() []string {
	var out []string
	if strings.TrimSpace(c.UpdatePubKey) != "" {
		out = append(out, c.UpdatePubKey)
	}
	if PinnedUpdatePubKey != "" && PinnedUpdatePubKey != strings.TrimSpace(c.UpdatePubKey) {
		out = append(out, PinnedUpdatePubKey)
	}
	return out
}
