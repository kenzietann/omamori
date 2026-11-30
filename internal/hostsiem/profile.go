package hostsiem

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/kenzietann/omamori/internal/rules"
)

const RuleFileLimit = 64 << 10
const maxProfileBytes = 3 << 20

type profileDocument struct {
	Version int `json:"version"`
	// Each entry is the reviewed YAML itself, not a path to mutable source.
	Rules map[string]string `json:"rules"`
}
type Profile struct {
	Set      rules.Set
	Local    []*rules.Rule
	Revision string
}

func boundedFile(path string, limit int, profile bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, errors.New("choose a regular file within the rule size limit")
	}
	if profile && !trustedProfileFile(info) {
		return nil, errors.New("native rule profile must be owned by the collector account or root and protected against other writers")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("rule content could not be read within the limit")
	}
	return data, nil
}
func ReadRuleFile(path string) ([]byte, error) { return boundedFile(path, RuleFileLimit, false) }

func readPolicy(db string) (profileDocument, error) {
	doc := profileDocument{Version: 1, Rules: map[string]string{}}
	data, err := boundedFile(db+".host-rules.json", maxProfileBytes, true)
	if errors.Is(err, os.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	if err = json.Unmarshal(data, &doc); err != nil || doc.Version != 1 || doc.Rules == nil || len(doc.Rules) > 32 {
		return doc, errors.New("invalid native rule profile; review the profile file beside the database")
	}
	return doc, nil
}

func compileProfile(source string, doc profileDocument) (Profile, error) {
	var local []*rules.Rule
	for _, name := range slices.Sorted(maps.Keys(doc.Rules)) {
		data := []byte(doc.Rules[name])
		if len(data) > RuleFileLimit {
			return Profile{}, errors.New("one native rule exceeds 64 KiB")
		}
		r, err := rules.ReviewedNativeRule(data)
		if err != nil {
			return Profile{}, err
		}
		if r.Name != name {
			return Profile{}, errors.New("the native rule name differs from its registered name")
		}
		local = append(local, r)
	}
	set, err := rules.NativeHost(source, local...)
	if err != nil {
		return Profile{}, err
	}
	h := sha256.New()
	for _, rule := range set.Rules() {
		fmt.Fprintln(h, rule.Name, rule.SourceDigest)
	}
	return Profile{Set: set, Local: local, Revision: fmt.Sprintf("%x", h.Sum(nil))}, nil
}

func LoadProfile(db, source string) (Profile, error) {
	doc, err := readPolicy(db)
	if err != nil {
		return Profile{}, err
	}
	return compileProfile(source, doc)
}

// ApplyRule rechecks all enabled rules against the current registry under the
// same lock as publication. Disable requires the digest shown in the preview.
func ApplyRule(ctx context.Context, db, source, name, digest string, data []byte) (Profile, error) {
	if err := ctx.Err(); err != nil {
		return Profile{}, err
	}
	dir := filepath.Dir(db)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return Profile{}, err
	}
	f, err := os.OpenFile(db+".host-rules.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return Profile{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !trustedProfileFile(info) {
		return Profile{}, errors.New("native rule lock must be a protected regular file")
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return Profile{}, errors.New("another rule change is in progress")
	}
	doc, err := readPolicy(db)
	if err != nil {
		return Profile{}, err
	}
	old, exists := doc.Rules[name]
	if data == nil {
		if !exists || fmt.Sprintf("%x", sha256.Sum256([]byte(old))) != digest {
			return Profile{}, errors.New("rule changed since preview; open the profile again")
		}
		delete(doc.Rules, name)
	} else {
		if fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
			return Profile{}, errors.New("rule digest changed")
		}
		if exists && old != string(data) {
			return Profile{}, errors.New("a different native rule already uses that name; review and disable it first")
		}
		doc.Rules[name] = string(data)
	}
	if len(doc.Rules) > 32 {
		return Profile{}, errors.New("the native profile supports up to 32 custom rules")
	}
	profile, err := compileProfile(source, doc)
	if err != nil {
		return Profile{}, err
	}
	encoded, err := json.Marshal(doc)
	if err != nil || len(encoded) > maxProfileBytes {
		return Profile{}, errors.New("the native rule profile exceeds its size limit")
	}
	temp, err := os.CreateTemp(dir, ".omamori-rules-")
	if err != nil {
		return Profile{}, err
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(encoded)
	if err == nil {
		err = temp.Sync()
	}
	closeErr := temp.Close()
	if err != nil {
		return Profile{}, err
	}
	if closeErr != nil {
		return Profile{}, closeErr
	}
	if err := ctx.Err(); err != nil {
		return Profile{}, err
	}
	if err = os.Rename(temp.Name(), db+".host-rules.json"); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

// Failures leave the previous verified profile in memory. On a cold start that
// is the built-in profile. A corrected file is picked up on the next check.
func refreshProfile(current Profile, previous, db, source string) (Profile, string, string) {
	doc, err := readPolicy(db)
	if err != nil {
		return current, previous, "could not read the configured rules; the last verified profile is active"
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return current, previous, "invalid rule profile"
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if digest == previous {
		return current, previous, ""
	}
	next, err := compileProfile(source, doc)
	if err != nil {
		return current, previous, "rule validation failed; the last verified profile is active"
	}
	return next, digest, ""
}

func trustedProfileFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || uint32(os.Geteuid()) == stat.Uid) && info.Mode().Perm()&0022 == 0
}
