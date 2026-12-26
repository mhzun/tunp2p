// Package vault stores the node's long-lived X25519 identity.
//
// On Windows the private key is sealed with DPAPI at current-user scope, so a
// second administrator account or a different machine cannot read it even with
// full access to %APPDATA%. A per-installation entropy value is mixed in so the
// blob cannot be replayed by another application running as the same user
// without going through this package.
package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tunp2p/core/internal/config"
	"tunp2p/core/internal/cryptox"
)

const (
	keyFileName = "identity.bin"
	markerFile  = "identity.format"
	// blobHeader lets a future format change be detected instead of feeding
	// the wrong bytes to the unwrapper.
	blobHeader = "TUNP2P-ID1\n"
	entropyLen = 32
)

// Entropy is bound to this installation and stored beside the sealed blob.
// It is not a secret in the confidentiality sense; its job is to stop a
// same-user process from unsealing a blob it copied from elsewhere without also
// copying this file, and to make accidental cross-application reuse fail.
func entropy(dir string) ([]byte, error) {
	path := filepath.Join(dir, ".entropy")
	b, err := os.ReadFile(path)
	switch {
	case err == nil && len(b) == entropyLen:
		return b, nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("vault: read entropy: %w", err)
	}
	b = make([]byte, entropyLen)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("vault: generate entropy: %w", err)
	}
	// The file must exist before the blob is written, or a crash between the
	// two leaves an identity that can never be unsealed.
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, fmt.Errorf("vault: write entropy: %w", err)
	}
	return b, nil
}

// Identity is the loaded node identity.
type Identity struct {
	Keypair   *cryptox.Keypair
	Path      string
	Protected bool
}

// LoadOrCreate reads the sealed identity, generating and saving one if absent.
func LoadOrCreate() (*Identity, error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, keyFileName)
	ent, err := entropy(dir)
	if err != nil {
		return nil, err
	}

	blob, err := os.ReadFile(path)
	switch {
	case err == nil:
		kp, protected, err := unseal(blob, ent)
		if err != nil {
			return nil, fmt.Errorf("vault: unseal identity: %w", err)
		}
		return &Identity{Keypair: kp, Path: path, Protected: protected}, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("vault: read identity: %w", err)
	}

	kp, err := cryptox.NewKeypair()
	if err != nil {
		return nil, err
	}
	if err := save(dir, path, kp, ent); err != nil {
		return nil, err
	}
	return &Identity{Keypair: kp, Path: path, Protected: true}, nil
}

func save(dir, path string, kp *cryptox.Keypair, ent []byte) error {
	sealed, protected, err := seal(kp.PrivateSeed(), "TunP2P identity "+hex.EncodeToString(kp.ID[:4]), ent)
	if err != nil {
		return err
	}
	blob := append([]byte(blobHeader), sealed...)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return fmt.Errorf("vault: write identity: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("vault: replace identity: %w", err)
	}
	format := "dpapi-user"
	if !protected {
		format = "file-only"
	}
	if err := os.WriteFile(filepath.Join(dir, markerFile), []byte(format), 0o600); err != nil {
		// The marker is diagnostic only; the identity is already durable.
		return nil
	}
	return nil
}

func unseal(blob, ent []byte) (*cryptox.Keypair, bool, error) {
	if len(blob) < len(blobHeader) || string(blob[:len(blobHeader)]) != blobHeader {
		return nil, false, errors.New("vault: identity file has an unrecognised header")
	}
	seed, protected, err := unprotect(blob[len(blobHeader):], ent)
	if err != nil {
		return nil, false, err
	}
	defer clear(seed)
	kp, err := cryptox.KeypairFromPrivate(seed)
	if err != nil {
		return nil, false, err
	}
	return kp, protected, nil
}

// clear overwrites a byte slice. crypto/rand's Reader cannot be relied on to
// scrub, and the default Go GC does not zero reuse promptly, so a private key
// left in a reachable slice can survive well past the call that needed it.
func clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Format reports how the stored identity is protected, for diagnostics.
func Format(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, markerFile))
	if err != nil {
		return "none"
	}
	return strings.TrimSpace(string(b))
}
