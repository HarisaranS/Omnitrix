package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func errorType(err error) string {
	return fmt.Sprintf("%T", err)
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func (s server) worker(ctx context.Context, rules []rule) {
	s.detectionWorker(ctx, rules, 0)
}

func (s server) detectionWorker(ctx context.Context, rules []rule, offset int) {
	for ctx.Err() == nil {
		busy := false
		for i := range s.config.Tenants {
			tenant := s.config.Tenants[(i+offset)%len(s.config.Tenants)]
			if ctx.Err() != nil {
				return
			}
			taskCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			count, err := s.db.processWithAliases(taskCtx, tenant, rules, s.config.entities[tenant])
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("detection batch failed", "tenant", tenant, "type", errorType(err))
			}
			busy = busy || (err == nil && count > 0)
		}
		if !busy {
			select {
			case <-ctx.Done():
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
}

func (s store) validateRole(ctx context.Context) error {
	var unsafe bool
	err := s.pool.QueryRow(ctx, `SELECT current_user <> 'omnitrix_app' OR rolsuper OR rolbypassrls OR rolinherit OR
        EXISTS (SELECT FROM pg_auth_members WHERE member = pg_roles.oid)
        FROM pg_roles WHERE rolname = current_user`).Scan(&unsafe)
	if err != nil || unsafe {
		return errors.New("connect using the restricted omnitrix_app database role")
	}
	var isolated bool
	err = s.pool.QueryRow(ctx, `SELECT count(*) = 43 AND bool_and(relrowsecurity AND relforcerowsecurity AND
		NOT pg_has_role(relowner, 'MEMBER')) FROM pg_class
		WHERE relnamespace = 'omnitrix'::regnamespace AND relname IN ('events','alerts','cases','audit','event_terms','responses','copilot_summaries','copilot_feedback','oidc_flows','oidc_sessions','collector_health','detection_versions','case_assignments','case_notifications','case_deliveries','setup_members','setup_collectors','connector_history','source_watch','failed_records','case_activity','jira_sync','jira_comments_seen','jira_comment_outbox','tenant_data_policy','tenant_ingestion_daily','event_archive','assets','asset_events','threat_indicators','event_ioc_matches','alert_sequence_events','workspace_entities','alias_suggestion_decisions','case_tasks','case_task_activity','case_closure_reports','case_artifacts','dashboard_layouts','dashboard_presets','scim_users','behavior_windows','case_sla_settings')`).Scan(&isolated)
	if err != nil || !isolated {
		return errors.New("database migration or row isolation check failed")
	}
	var evidenceReady bool
	err = s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_index WHERE indexrelid IN
            (to_regclass('omnitrix.actor_observations'),to_regclass('omnitrix.signin_observations'),to_regclass('omnitrix.behavior_work'),to_regclass('omnitrix.actor_across_sources')) AND indisvalid)=4
        AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid='omnitrix.events'::regclass AND tgname='project_event_lookups' AND tgenabled IN ('O','A'))
        AND has_column_privilege(current_user,'omnitrix.audit','evidence_id','SELECT')
        AND NOT has_column_privilege(current_user,'omnitrix.audit','details','SELECT')
        AND has_column_privilege(current_user,'omnitrix.alerts','triage_case_id','UPDATE')
        AND has_column_privilege(current_user,'omnitrix.setup_collectors','ioc_synced_at','UPDATE')
        AND has_column_privilege(current_user,'omnitrix.alias_suggestion_decisions','rejection_id','SELECT')
        AND has_column_privilege(current_user,'omnitrix.alias_suggestion_decisions','added_aliases','SELECT')`).Scan(&evidenceReady)
	if err != nil || !evidenceReady {
		return errors.New("audit projection or database migration check failed")
	}
	var responseQueueReady bool
	err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_index
		WHERE indexrelid=to_regclass('omnitrix.response_execution_queue') AND indisvalid)
		AND EXISTS (SELECT FROM pg_constraint WHERE conrelid='omnitrix.authored_playbooks'::regclass
			AND conname='authored_playbooks_error_path_limit' AND convalidated)
      AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('omnitrix.responses')
        AND conname='responses_expanded_step_limit' AND convalidated)
		AND has_column_privilege(current_user,'omnitrix.responses','resume_at','UPDATE')
        AND has_column_privilege(current_user,'omnitrix.responses','queued_at','UPDATE')
		AND has_column_privilege(current_user,'omnitrix.responses','failure_code','UPDATE')`).Scan(&responseQueueReady)
	if err != nil || !responseQueueReady {
		return errors.New("response execution queue migration check failed")
	}
	var durable bool
	err = s.pool.QueryRow(ctx, `SELECT current_setting('fsync') = 'on' AND current_setting('synchronous_commit') <> 'off'`).Scan(&durable)
	if err != nil || !durable {
		return errors.New("database durability check failed")
	}
	return nil
}

func secretSetting(name string) (string, error) {
	value, path := os.Getenv(name), os.Getenv(name+"_FILE")
	if path == "" {
		return value, nil
	}
	if value != "" {
		return "", fmt.Errorf("configure either %s or %s_FILE", name, name)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 8192 {
		return "", fmt.Errorf("cannot read %s_FILE", name)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func readiness() error {
	client := http.Client{Timeout: 1500 * time.Millisecond, CheckRedirect: noRedirect}
	response, err := client.Get("http://127.0.0.1:8080/readyz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("Omnitrix is not ready")
	}
	return nil
}

func run(check bool) error {
	mode := env("OMNITRIX_MODE", "all")
	tenable := len(os.Args) == 2 && os.Args[1] == "tenable-sync"
	if tenable {
		mode = "worker"
	}
	if mode != "all" && mode != "server" && mode != "worker" {
		return errors.New("OMNITRIX_MODE must be all, server or worker")
	}
	cfg, err := loadConfig(env("OMNITRIX_CONFIG", "config.local.json"))
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	rules, err := loadRules(env("OMNITRIX_RULES", "rules"))
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	databaseURL, err := secretSetting("DATABASE_URL")
	if err != nil {
		return err
	}
	if databaseURL == "" {
		return errors.New("set DATABASE_URL or DATABASE_URL_FILE")
	}
	var proxySecret, issuer, clientSecret, web string
	var signing *evidenceSigner
	if mode != "worker" {
		signing, err = loadEvidenceSigner()
		if err != nil {
			return err
		}
		proxySecret, err = secretSetting("OMNITRIX_PROXY_SECRET")
		if err != nil {
			return err
		}
		clientSecret, err = secretSetting("OMNITRIX_OIDC_CLIENT_SECRET")
		if err != nil {
			return err
		}
		issuer = os.Getenv("OMNITRIX_OIDC_ISSUER")
		if issuer == "" {
			if (os.Getenv("OMNITRIX_PUBLIC_ORIGIN") != "" && len(cfg.SAML) == 0) || os.Getenv("OMNITRIX_OIDC_CLIENT_ID") != "" || clientSecret != "" {
				return errors.New("incomplete OIDC configuration")
			}
			if len(proxySecret) < 32 && (len(cfg.SAML) == 0 || proxySecret != "") {
				return errors.New("configure OIDC or a trusted identity proxy")
			}
		}
		web = env("OMNITRIX_WEB", "web/dist")
		if _, err := os.Stat(filepath.Join(web, "index.html")); err != nil {
			return errors.New("build the analyst console before launching")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	connectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return errors.New("invalid database connection configuration")
	}
	connectionCount, err := strconv.Atoi(env("OMNITRIX_DB_CONNECTIONS", "16"))
	if err != nil || connectionCount < 4 || connectionCount > 256 {
		return errors.New("OMNITRIX_DB_CONNECTIONS must be between 4 and 256")
	}
	workers, err := strconv.Atoi(env("OMNITRIX_DETECTION_WORKERS", "2"))
	if mode != "server" && (err != nil || workers < 1 || workers > min(32, connectionCount-2)) {
		return errors.New("OMNITRIX_DETECTION_WORKERS must be between 1 and 32, with two connections available to the API")
	}
	poolConfig.MaxConns = int32(connectionCount)
	poolConfig.ConnConfig.RuntimeParams["statement_timeout"] = "5000"
	poolConfig.ConnConfig.RuntimeParams["lock_timeout"] = "3000"
	poolConfig.ConnConfig.RuntimeParams["synchronous_commit"] = "on"
	pool, err := pgxpool.NewWithConfig(connectCtx, poolConfig)
	if err != nil {
		return errors.New("could not initialize database pool")
	}
	defer pool.Close()
	if err := (store{pool}).validateRole(connectCtx); err != nil {
		return err
	}
	if tenable {
		return tenableOnce(ctx, store{pool}, cfg.Tenants)
	}
	s := server{repositoryRules: rules, db: store{pool}, config: cfg, proxySecret: proxySecret, evidenceSigner: signing, integrationHTTP: &http.Client{Timeout: 8 * time.Second, CheckRedirect: noRedirect}}
	if mode != "worker" {
		s.saml, err = loadWorkspaceSAML(cfg, os.Getenv("OMNITRIX_PUBLIC_ORIGIN"), pool)
		if err != nil {
			return err
		}
	}
	s.verifier, err = loadVerifierDistribution(web, signing)
	if err != nil {
		return fmt.Errorf("offline verifier distribution: %w", err)
	}
	if dir := os.Getenv("OMNITRIX_EVENT_ARCHIVE_DIR"); dir != "" {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return errors.New("could not open event archive directory")
		}
		defer root.Close()
		s.archive = &eventArchive{root: root}
	}

	if issuer != "" {
		identityCtx, done := context.WithTimeout(ctx, 10*time.Second)
		defer done()
		s.identity, err = newIdentityGateway(identityCtx, &http.Client{Timeout: 8 * time.Second, CheckRedirect: noRedirect},
			issuer, os.Getenv("OMNITRIX_PUBLIC_ORIGIN"), os.Getenv("OMNITRIX_OIDC_CLIENT_ID"), clientSecret, cfg, pool)
		if err != nil {
			return err
		}
	}
	// Stop before any key activation, worker startup or listener binding.
	if check {
		var writable, validIndexes bool
		checkCtx, done := context.WithTimeout(ctx, 5*time.Second)
		defer done()
		err := pool.QueryRow(checkCtx, `SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off',
    NOT EXISTS (SELECT FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
       WHERE c.relnamespace='omnitrix'::regnamespace AND NOT i.indisvalid)
    AND to_regclass('omnitrix.behavior_pending') IS NOT NULL`).Scan(&writable, &validIndexes)
		if err != nil || !writable || !validIndexes {
			return errors.New("preflight requires a writable primary and valid application indexes")
		}
		if mode == "server" {
			workers = 0
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"configuration": "validated", "mode": mode, "workspaces": len(cfg.Tenants), "repository_rules": len(rules),
			"pool_connections": connectionCount, "detection_workers": workers, "alert_target_seconds": s.alertTarget(),
			"database": "writable primary", "oidc_discovery": s.identity != nil, "saml_workspaces": len(s.saml),
			"proxy_configured": proxySecret != "", "evidence_signer_loaded": signing != nil,
			"verifier_loaded": s.verifier != nil, "event_archive_configured": s.archive != nil,
		})
	}
	if mode != "worker" {
		activationCtx, done := context.WithTimeout(ctx, 10*time.Second)
		defer done()
		if err := s.activateEvidenceSigner(activationCtx, os.Getenv("OMNITRIX_EVIDENCE_PREVIOUS_KEY_ID"), os.Getenv("OMNITRIX_EVIDENCE_ROTATION_REASON")); err != nil {
			return fmt.Errorf("evidence signing key activation: %w", err)
		}
		if err := s.activateTrustSigner(activationCtx, os.Getenv("OMNITRIX_EVIDENCE_TRUST_PREVIOUS_KEY_ID"), os.Getenv("OMNITRIX_EVIDENCE_TRUST_ROTATION_REASON")); err != nil {
			return fmt.Errorf("trust-bundle signing key activation: %w", err)
		}
		if err := s.revokeTrustSigner(activationCtx, os.Getenv("OMNITRIX_EVIDENCE_TRUST_REVOKE_KEY_ID"), os.Getenv("OMNITRIX_EVIDENCE_TRUST_REVOCATION_REASON")); err != nil {
			return fmt.Errorf("trust-bundle signing key revocation: %w", err)
		}
		if err := s.revokeEvidenceKey(activationCtx, os.Getenv("OMNITRIX_EVIDENCE_REVOKE_KEY_ID"), os.Getenv("OMNITRIX_EVIDENCE_REVOCATION_REASON")); err != nil {
			return fmt.Errorf("evidence signing key revocation: %w", err)
		}
	}
	var detectionWorkers sync.WaitGroup
	if mode != "server" {
		if os.Getenv("OMNITRIX_TENABLE_INTERVAL_MINUTES") != "" {
			minutes, e := strconv.Atoi(os.Getenv("OMNITRIX_TENABLE_INTERVAL_MINUTES"))
			tenant := os.Getenv("OMNITRIX_TENABLE_TENANT")
			if e != nil || minutes < 5 || minutes > 10080 || !slices.Contains(cfg.Tenants, tenant) {
				return errors.New("invalid Tenable schedule or workspace")
			}
			detectionWorkers.Go(func() { s.db.tenableWorker(ctx, tenant, minutes, cfg.Tenants) })
		}
		for offset := range workers {
			detectionWorkers.Go(func() { s.detectionWorker(ctx, rules, offset) })
		}
		detectionWorkers.Go(func() { s.responseWorker(ctx) })
		detectionWorkers.Go(func() { s.complianceScheduleWorker(ctx) })
		detectionWorkers.Go(func() { s.caseSLAWorker(ctx) })
		detectionWorkers.Go(func() { s.sourceWatchWorker(ctx) })
		detectionWorkers.Go(func() { s.behaviorWorker(ctx) })
		detectionWorkers.Go(func() { s.dataRetentionWorker(ctx) })
		if len(cfg.caseIntegrations) > 0 {
			detectionWorkers.Go(func() { s.integrationWorker(ctx) })
			detectionWorkers.Go(func() { s.jiraSyncWorker(ctx) })
		}
	}
	if mode == "worker" {
		slog.Info("Omnitrix workers started", "detection_workers", workers)
		<-ctx.Done()
		detectionWorkers.Wait()
		return nil
	}
	httpServer := &http.Server{
		Addr:              env("OMNITRIX_LISTEN", "127.0.0.1:8080"),
		Handler:           http.TimeoutHandler(s.routes(http.FileServer(http.Dir(web))), 15*time.Second, "Request timed out. Retry safely."),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	httpDone := make(chan error, 1)
	go func() { httpDone <- httpServer.ListenAndServe() }()
	slog.Info("Omnitrix started", "listen", httpServer.Addr)
	select {
	case err := <-httpDone:
		stop()
		detectionWorkers.Wait()
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err := httpServer.Shutdown(shutdown)
		detectionWorkers.Wait()
		return err
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "ready" {
		if readiness() != nil {
			os.Exit(1)
		}
		return
	}
	check := len(os.Args) == 2 && os.Args[1] == "check"
	if len(os.Args) > 1 && !check && !(len(os.Args) == 2 && os.Args[1] == "tenable-sync") {
		fmt.Fprintln(os.Stderr, "usage: omnitrix [check|ready|tenable-sync]")
		os.Exit(2)
	}
	if err := run(check); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("Omnitrix stopped", "error", err)
		os.Exit(1)
	}
}
