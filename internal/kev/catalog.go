// Package kev reads the CISA Known Exploited Vulnerabilities catalog.
package kev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/pathguard"
)

// URL is the public mirror maintained by CISA. The request never includes the search or evidence.
const URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

const maxSize = 16 << 20

type Entry struct {
	CVE     string `json:"cveID"`
	Vendor  string `json:"vendorProject"`
	Product string `json:"product"`
	Name    string `json:"vulnerabilityName"`
	Added   string `json:"dateAdded"`
	Action  string `json:"requiredAction"`
}

type Catalog struct {
	Version  string  `json:"catalogVersion"`
	Released string  `json:"dateReleased"`
	Count    int     `json:"count"`
	Entries  []Entry `json:"vulnerabilities"`
}

func CachePath(outputBase string) string {
	return filepath.Join(outputBase, "threat-intel", "cisa-kev.json")
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

func parse(data []byte) (Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		return Catalog{}, fmt.Errorf("invalid KEV JSON: %w", err)
	}
	if _, err := time.Parse(time.RFC3339, c.Released); err != nil || c.Version == "" || c.Count == 0 || c.Count != len(c.Entries) {
		return Catalog{}, errors.New("the KEV catalog has invalid release metadata or an inconsistent entry count")
	}
	seen := make(map[string]bool, c.Count)
	for _, e := range c.Entries {
		_, err := time.Parse(time.DateOnly, e.Added)
		if err != nil || !cveID.MatchString(e.CVE) || seen[e.CVE] || e.Vendor == "" || e.Product == "" || e.Name == "" || e.Action == "" {
			return Catalog{}, errors.New("the KEV catalog contains an invalid or duplicate entry")
		}
		seen[e.CVE] = true
	}
	slices.SortStableFunc(c.Entries, func(a, b Entry) int { return strings.Compare(b.Added, a.Added) })
	return c, nil
}

func Load(path string) (Catalog, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Catalog{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Catalog{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return Catalog{}, errors.New("the KEV cache must be a regular file of at most 16 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return Catalog{}, err
	}
	if len(data) > maxSize {
		return Catalog{}, errors.New("the KEV cache exceeds 16 MiB")
	}
	return parse(data)
}

// Refresh downloads, validates, and atomically publishes the catalog. Progress reports
// response bytes and Content-Length (-1 when the server streams an unknown length).
func Refresh(ctx context.Context, path, target string, progress func(int64, int64)) (Catalog, error) {
	client := &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return refresh(ctx, client, path, target, progress)
}

func refresh(ctx context.Context, client *http.Client, path, target string, progress func(int64, int64)) (Catalog, error) {
	dir := filepath.Dir(path)
	if err := pathguard.CheckOutputFolder(target, dir); err != nil {
		return Catalog{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, URL, nil)
	if err != nil {
		return Catalog{}, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return Catalog{}, fmt.Errorf("download CISA catalog: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Catalog{}, fmt.Errorf("CISA catalog download returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxSize {
		return Catalog{}, errors.New("the KEV download exceeds 16 MiB")
	}
	if progress != nil {
		progress(0, resp.ContentLength)
	}
	reader := &countingReader{reader: io.LimitReader(resp.Body, maxSize+1), total: resp.ContentLength, progress: progress}
	data, err := io.ReadAll(reader)
	if err != nil {
		return Catalog{}, fmt.Errorf("read KEV download: %w", err)
	}
	if len(data) > maxSize {
		return Catalog{}, errors.New("the KEV download exceeds 16 MiB")
	}
	if resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength {
		return Catalog{}, errors.New("incomplete KEV download")
	}
	if progress != nil {
		progress(int64(len(data)), resp.ContentLength)
	}
	catalog, err := parse(data)
	if err != nil {
		return Catalog{}, err
	}
	if err := ctx.Err(); err != nil {
		return Catalog{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Catalog{}, err
	}
	if err := pathguard.CheckOutputFolder(target, dir); err != nil {
		return Catalog{}, err
	}
	file, err := os.CreateTemp(dir, ".cisa-kev-*")
	if err != nil {
		return Catalog{}, err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return Catalog{}, err
	}
	if closeErr != nil {
		return Catalog{}, closeErr
	}
	if err := ctx.Err(); err != nil {
		return Catalog{}, err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

type countingReader struct {
	reader      io.Reader
	read, total int64
	progress    func(int64, int64)
	last        time.Time
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += int64(n)
	if n > 0 && r.progress != nil && time.Since(r.last) >= 100*time.Millisecond {
		r.progress(r.read, r.total)
		r.last = time.Now()
	}
	return n, err
}
