package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type collector struct {
	Tenant string `json:"tenant"`
	Source string `json:"source"`
	Digest string `json:"sha256"`
}

type membership struct {
	Subject string `json:"subject"`
	Tenant  string `json:"tenant"`
	Role    string `json:"role"`
}

type configuration struct {
	Tenants     []string     `json:"tenants"`
	Collectors  []collector  `json:"collectors"`
	Memberships []membership `json:"memberships"`
	byDigest    map[[sha256.Size]byte]collector
	bySubject   map[string]map[string]string
}

func decodeStrict(r io.Reader, dst any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected exactly one JSON value")
	}
	return nil
}

func loadConfig(path string) (configuration, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return configuration{}, err
	}
	return parseConfig(data)
}

func parseConfig(data []byte) (configuration, error) {
	var cfg configuration
	if err := decodeStrict(bytes.NewReader(data), &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.Tenants) == 0 {
		return cfg, errors.New("at least one tenant is required")
	}
	tenants := map[string]bool{}
	for _, tenant := range cfg.Tenants {
		if !identifier.MatchString(tenant) || tenants[tenant] {
			return cfg, errors.New("invalid or duplicate tenant")
		}
		tenants[tenant] = true
	}
	cfg.byDigest = make(map[[sha256.Size]byte]collector)
	for _, entry := range cfg.Collectors {
		digest, err := hex.DecodeString(entry.Digest)
		if err != nil || len(digest) != sha256.Size || !tenants[entry.Tenant] || !identifier.MatchString(entry.Source) {
			return cfg, errors.New("invalid collector configuration")
		}
		key := [sha256.Size]byte(digest)
		if _, exists := cfg.byDigest[key]; exists {
			return cfg, errors.New("duplicate collector credential")
		}
		cfg.byDigest[key] = entry
	}
	cfg.bySubject = make(map[string]map[string]string)
	for _, entry := range cfg.Memberships {
		if entry.Subject == "" || len(entry.Subject) > 255 || strings.ContainsFunc(entry.Subject, unicode.IsControl) || !tenants[entry.Tenant] || (entry.Role != "analyst" && entry.Role != "viewer") {
			return cfg, errors.New("invalid membership")
		}
		if cfg.bySubject[entry.Subject] == nil {
			cfg.bySubject[entry.Subject] = map[string]string{}
		}
		if _, exists := cfg.bySubject[entry.Subject][entry.Tenant]; exists {
			return cfg, fmt.Errorf("duplicate membership for tenant %q", entry.Tenant)
		}
		cfg.bySubject[entry.Subject][entry.Tenant] = entry.Role
	}
	sort.Strings(cfg.Tenants)
	return cfg, nil
}
