package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestArchiveDatabaseFlow(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_ARCHIVE_DATABASE")
	appDSN := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" || appDSN == "" {
		t.Skip("configure isolated application and archive database roles for the retention test")
	}
	aws, err := exec.LookPath("aws")
	if err != nil {
		t.Fatal("AWS CLI is required for the archive integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	app, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	const owner = "123456789012"
	tenant := fmt.Sprintf("archive-test-%d", time.Now().UnixNano())
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT set_config('omnitrix.tenant', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.audit (tenant, actor, action, details)
		VALUES ($1, 'test:pilot', 'archive.fixture', '{}')`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	type externalObject struct {
		version, checksum, retainUntil string
	}
	objects := make(map[string]externalObject)
	var mu sync.Mutex
	withholdChecksum := false

	var id int64
	if err := pool.QueryRow(ctx, "SELECT id FROM omnitrix.audit WHERE tenant=$1", tenant).Scan(&id); err != nil {
		t.Fatal(err)
	}
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, "/test-audit/stage3/") || r.Header.Get("x-amz-expected-bucket-owner") != owner {
			w.WriteHeader(400)
			return
		}
		item, exists := objects[r.URL.Path]
		switch r.Method {
		case "PUT":
			if r.Header.Get("If-None-Match") != "*" || r.Header.Get("x-amz-object-lock-mode") != "COMPLIANCE" {
				w.WriteHeader(400)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			expected := sha256.Sum256(body)
			checksum := base64.StdEncoding.EncodeToString(expected[:])
			if checksum != r.Header.Get("x-amz-checksum-sha256") {
				w.WriteHeader(400)
				return
			}
			if exists {
				w.WriteHeader(412)
				return
			}
			var entry auditEntry
			if err := json.Unmarshal(body, &entry); err != nil || entry.ID <= 0 {
				w.WriteHeader(400)
				return
			}
			item = externalObject{
				version: fmt.Sprintf("v%d", len(objects)+1), checksum: checksum,
				retainUntil: r.Header.Get("x-amz-object-lock-retain-until-date"),
			}
			objects[r.URL.Path] = item
		case "HEAD":
			if !exists || (r.URL.Query().Get("versionId") != "" && r.URL.Query().Get("versionId") != item.version) {
				w.WriteHeader(404)
				return
			}
			if r.Header.Get("x-amz-checksum-mode") != "ENABLED" {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("x-amz-object-lock-mode", "COMPLIANCE")
			w.Header().Set("x-amz-object-lock-retain-until-date", item.retainUntil)
			if !withholdChecksum {
				w.Header().Set("x-amz-checksum-sha256", item.checksum)
			}
		default:
			w.WriteHeader(405)
			return
		}
		w.Header().Set("x-amz-version-id", item.version)
		w.WriteHeader(200)
	}))
	defer fixture.Close()

	awsConfig := filepath.Join(t.TempDir(), "aws-config")
	if err := os.WriteFile(awsConfig, []byte("[default]\ns3 =\n    addressing_style = path\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := archive{bucket: "test-audit", prefix: "stage3", region: "us-east-1", owner: owner, days: 1}
	target.command = func(ctx context.Context, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, aws, append([]string{"--endpoint-url", fixture.URL}, args...)...)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "AWS_ACCESS_KEY_ID=fixture-key", "AWS_SECRET_ACCESS_KEY=fixture-secret",
			"AWS_EC2_METADATA_DISABLED=true", "AWS_CONFIG_FILE=" + awsConfig, "AWS_PAGER=", "AWS_MAX_ATTEMPTS=1",
		}
		output, err := cmd.Output()
		if exit, ok := err.(*exec.ExitError); ok {
			t.Logf("fixture AWS %s: %s", args[1], exit.Stderr)
		}
		return output, err
	}

	mu.Lock()
	withholdChecksum = true
	mu.Unlock()
	if count, err := export(ctx, pool, target); err == nil || count != 0 {
		t.Fatalf("unverifiable external receipt advanced the export: %d, %v", count, err)
	}
	mu.Lock()
	withholdChecksum = false
	mu.Unlock()
	if count, err := export(ctx, pool, target); err != nil || count < 1 {
		t.Fatalf("retry failed: %d, %v", count, err)
	}
	var version string
	if err := pool.QueryRow(ctx, "SELECT version_id FROM omnitrix.audit_archived WHERE audit_id=$1", id).Scan(&version); err != nil || version == "" {
		t.Fatalf("missing durable archive receipt: %v", err)
	}
	mu.Lock()
	matching := 0
	for path := range objects {
		if strings.Contains(path, "/"+tenant+"/") {
			matching++
		}
	}
	mu.Unlock()
	if matching != 1 {
		t.Fatalf("expected a single external version for the test row; got %d", matching)
	}
	var canReadEvents bool
	if err := pool.QueryRow(ctx, "SELECT has_table_privilege(current_user,'omnitrix.events','SELECT')").Scan(&canReadEvents); err != nil || canReadEvents {
		t.Fatalf("archive role should only have audit access: %v", err)
	}
}
