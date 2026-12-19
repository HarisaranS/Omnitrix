package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"
)

type auditEntry struct {
	ID        int64           `json:"id"`
	Tenant    string          `json:"tenant"`
	CreatedAt time.Time       `json:"created_at"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Resource  *string         `json:"resource,omitempty"`
	Details   json.RawMessage `json:"details"`
}

type receipt struct {
	Key         string
	VersionID   string    `json:"VersionId"`
	Mode        string    `json:"ObjectLockMode"`
	RetainUntil time.Time `json:"ObjectLockRetainUntilDate"`
	Checksum    string    `json:"ChecksumSHA256"`
}

type archive struct {
	bucket, prefix, region string
	owner                  string
	days                   int
	command                func(context.Context, ...string) ([]byte, error)
}

func (archive archive) store(ctx context.Context, entry auditEntry) (receipt, error) {
	entry.CreatedAt = entry.CreatedAt.UTC()
	body, err := json.Marshal(entry)
	if err != nil {
		return receipt{}, err
	}
	digest := sha256.Sum256(body)
	key := fmt.Sprintf("%s/%s/%d-%s.json", archive.prefix, entry.Tenant, entry.ID, hex.EncodeToString(digest[:]))
	checksum := base64.StdEncoding.EncodeToString(digest[:])
	file, err := os.CreateTemp("", "omnitrix-audit-")
	if err != nil {
		return receipt{}, err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(body); err != nil {
		file.Close()
		return receipt{}, err
	}
	if err := file.Close(); err != nil {
		return receipt{}, err
	}

	common := []string{"--bucket", archive.bucket, "--key", key,
		"--expected-bucket-owner", archive.owner, "--region", archive.region, "--output", "json"}
	retainUntil := time.Now().UTC().AddDate(0, 0, archive.days).Truncate(time.Second)
	putArgs := append([]string{"s3api", "put-object"}, common...)
	putArgs = append(putArgs, "--if-none-match", "*", "--body", file.Name(), "--content-type", "application/json",
		"--checksum-algorithm", "SHA256", "--checksum-sha256", checksum, "--object-lock-mode", "COMPLIANCE",
		"--object-lock-retain-until-date", retainUntil.Format(time.RFC3339))
	output, putErr := archive.command(ctx, putArgs...)
	headArgs := append([]string{"s3api", "head-object"}, common...)
	headArgs = append(headArgs, "--checksum-mode", "ENABLED")
	if putErr == nil {
		var info receipt
		if err := json.Unmarshal(output, &info); err != nil || info.VersionID == "" {
			return receipt{}, errors.New("archive put did not return an object version")
		}
		headArgs = append(headArgs, "--version-id", info.VersionID)
	}
	// A timeout or conditional failure can follow a successful write. A verified
	// receipt is sufficient to resume without overwriting any existing version.
	output, err = archive.command(ctx, headArgs...)
	if err != nil {
		return receipt{}, errors.New("could not verify the audit object in external storage")
	}
	info := receipt{Key: key}
	if err := json.Unmarshal(output, &info); err != nil || info.VersionID == "" || info.VersionID == "null" ||
		info.Mode != "COMPLIANCE" || info.Checksum != checksum ||
		info.RetainUntil.Before(entry.CreatedAt.AddDate(0, 0, archive.days).Truncate(time.Second)) ||
		!info.RetainUntil.After(time.Now()) {
		return receipt{}, errors.New("audit object did not meet checksum, version or retention requirements")
	}
	return info, nil
}

func export(ctx context.Context, pool *pgxpool.Pool, archive archive) (int, error) {
	rows, err := pool.Query(ctx, `SELECT a.id, a.tenant, a.created_at, a.actor, a.action, a.resource, a.details
		FROM omnitrix.audit a WHERE NOT EXISTS (SELECT FROM omnitrix.audit_archived x WHERE x.audit_id = a.id)
		ORDER BY a.id LIMIT 100`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var batch []auditEntry
	for rows.Next() {
		var entry auditEntry
		if err := rows.Scan(&entry.ID, &entry.Tenant, &entry.CreatedAt, &entry.Actor, &entry.Action, &entry.Resource, &entry.Details); err != nil {
			return 0, err
		}
		batch = append(batch, entry)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	group, requestContext := errgroup.WithContext(ctx)
	group.SetLimit(8)
	var exported atomic.Int32
	for _, entry := range batch {
		if requestContext.Err() != nil {
			break
		}
		group.Go(func() error {
			info, err := archive.store(requestContext, entry)
			if err != nil {
				return fmt.Errorf("audit row %d: %w", entry.ID, err)
			}
			if _, err := pool.Exec(requestContext, `INSERT INTO omnitrix.audit_archived (audit_id, object_key, version_id, retain_until)
                VALUES ($1,$2,$3,$4) ON CONFLICT (audit_id) DO NOTHING`,
				entry.ID, info.Key, info.VersionID, info.RetainUntil); err != nil {
				return err
			}
			exported.Add(1)
			return nil
		})
	}
	err = group.Wait()
	if err == nil {
		err = ctx.Err()
	}
	return int(exported.Load()), err
}

func run() error {
	days, err := strconv.Atoi(os.Getenv("AUDIT_RETENTION_DAYS"))
	safeName := regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{2,62}$`)
	safePrefix := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_/-]{0,120}$`)
	ownerPattern := regexp.MustCompile(`^[0-9]{12}$`)
	target := archive{
		bucket: os.Getenv("AUDIT_BUCKET"), prefix: strings.TrimSuffix(os.Getenv("AUDIT_PREFIX"), "/"),
		region: os.Getenv("AWS_REGION"), owner: os.Getenv("AUDIT_BUCKET_OWNER"), days: days,
	}
	dbURL := os.Getenv("AUDIT_DATABASE_URL")
	if err != nil || days < 1 || days > 3650 || !safeName.MatchString(target.bucket) || !safePrefix.MatchString(target.prefix) ||
		!ownerPattern.MatchString(target.owner) || target.region == "" || dbURL == "" {
		return errors.New("set audit bucket, owner, region, unique deployment prefix, approved retention and archive database credentials")
	}
	aws, err := exec.LookPath("aws")
	if err != nil {
		return errors.New("AWS CLI is required")
	}
	target.command = func(ctx context.Context, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, aws, args...)
		cmd.Env = append(os.Environ(), "AWS_PAGER=", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true")
		return cmd.Output()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return errors.New("invalid archive database settings")
	}
	defer pool.Close()
	var restricted bool
	err = pool.QueryRow(ctx, `SELECT current_user = 'omnitrix_archive' AND NOT (rolsuper OR rolbypassrls OR rolinherit)
		AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member = pg_roles.oid)
		FROM pg_roles WHERE rolname = current_user`).Scan(&restricted)
	if err != nil || !restricted {
		return errors.New("use the dedicated restricted omnitrix_archive database role")
	}
	total := 0
	for range 10 {
		count, err := export(ctx, pool, target)
		total += count
		if err != nil {
			return err
		}
		if count < 100 {
			break
		}
	}
	log.Printf("verified %d external audit objects", total)
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
