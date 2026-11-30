package watchconfig

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"unicode/utf8"
)

type serviceKey struct {
	Provider string `json:"provider"`
	Revision string `json:"revision"`
	Value    []byte `json:"key"`
}

func nonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrPrivate
	}
	return hex.EncodeToString(b[:]), nil
}
func keyName(provider string) (string, error) {
	if provider == "ollama" || !Supported(provider) {
		return "", errors.New("choose a cloud provider for the service key")
	}
	return provider + ".key", nil
}
func validKey(key []byte) bool {
	if len(key) == 0 || len(key) > 4096 || !utf8.Valid(key) {
		return false
	}
	for _, b := range key {
		if b <= 32 || b >= 127 {
			return false
		}
	}
	return true
}
func readKey(r *os.Root, provider string) (serviceKey, error) {
	name, err := keyName(provider)
	if err != nil {
		return serviceKey{}, err
	}
	data, err := readPrivate(r, name, 8192)
	if err != nil {
		return serviceKey{}, err
	}
	defer clear(data)
	var k serviceKey
	if decode(data, &k) != nil || k.Provider != provider || len(k.Revision) != 32 || !validKey(k.Value) {
		clear(k.Value)
		return serviceKey{}, ErrPrivate
	}
	return k, nil
}

// KeyRevision is a generated rotation identifier, never a digest of the key.
func KeyRevision(path, provider string) (string, error) {
	db, err := dbFile(path)
	if err != nil {
		return "", err
	}
	r, err := openPrivate(db, false)
	if err != nil {
		return "", ErrKey
	}
	defer r.Close()
	k, err := readKey(r, provider)
	clear(k.Value)
	if err != nil {
		return "", ErrKey
	}
	return k.Revision, nil
}
func HasKey(path, provider string) bool { _, err := KeyRevision(path, provider); return err == nil }
func SetKey(path, provider string, secret []byte) error {
	name, err := keyName(provider)
	if err != nil {
		return err
	}
	if !validKey(secret) {
		return errors.New("enter a service key with 1 to 4096 bytes and no spaces or control characters")
	}
	db, err := dbFile(path)
	if err != nil {
		return err
	}
	r, err := openPrivate(db, true)
	if err != nil {
		return err
	}
	defer r.Close()
	unlock, err := lock(r)
	if err != nil {
		return err
	}
	defer unlock()
	rev, err := nonce()
	if err != nil {
		return err
	}
	b, err := json.Marshal(serviceKey{Provider: provider, Revision: rev, Value: secret})
	if err != nil {
		return ErrPrivate
	}
	defer clear(b)
	return atomicWrite(r, name, b)
}
func ForgetKey(path, provider string) error {
	name, err := keyName(provider)
	if err != nil {
		return err
	}
	db, err := dbFile(path)
	if err != nil {
		return err
	}
	r, err := openPrivate(db, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer r.Close()
	unlock, err := lock(r)
	if err != nil {
		return err
	}
	defer unlock()
	if err := r.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrPrivate
	}
	return syncDirectory(r)
}
