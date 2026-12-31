package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/threatintel"
	"github.com/jackc/pgx/v5"
)

type server struct {
	saml            map[string]*workspaceSAML
	repositoryRules []rule
	db              store
	config          configuration
	proxySecret     string
	identity        *identityGateway
	integrationHTTP *http.Client
	archive         *eventArchive
	evidenceSigner  *evidenceSigner
	verifier        *verifierDistribution
}

type session struct {
	NativeSAML     bool     `json:"native_saml,omitempty"`
	DashboardTeams []string `json:"dashboard_teams,omitempty"`
	Subject        string   `json:"subject"`
	Tenant         string   `json:"tenant"`
	Role           string   `json:"role"`
	NativeOIDC     bool     `json:"native_oidc,omitempty"`
	Provider       string   `json:"provider,omitempty"`
	Scopes         []string `json:"scopes"`
}

func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		slog.Debug("response interrupted")
	}
}

func problem(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}

func dbError(w http.ResponseWriter, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		problem(w, http.StatusNotFound, "Record not found.")
		return
	}
	// Database error detail can contain event content. Keep it out of operational logs.
	slog.Error("database request failed", "type", errorType(err))
	problem(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable.")
}

type routeRegistrar interface {
	Handle(string, http.Handler)
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

func (s server) registerRoutes(mux routeRegistrar, static http.Handler) {
	if s.identity != nil {
		mux.HandleFunc("GET /auth/login", s.identity.login)
		mux.HandleFunc("GET /auth/callback", s.identity.callback)
	}
	if len(s.saml) != 0 {
		mux.HandleFunc("GET /auth/saml/login", s.samlLogin)
		mux.HandleFunc("GET /auth/saml/{workspace}/metadata", s.samlMetadata)
		mux.HandleFunc("POST /auth/saml/{workspace}/acs", s.samlACS)
	}
	if s.identity != nil || len(s.saml) != 0 {
		mux.HandleFunc("POST /auth/logout", s.signOut)
	}
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /scim/v2/{workspace}/Users", s.scim)
	}
	for _, method := range []string{"GET", "PATCH", "PUT", "DELETE"} {
		mux.HandleFunc(method+" /scim/v2/{workspace}/Users/{user}", s.scim)
	}
	mux.HandleFunc("GET /scim/v2/{workspace}/ServiceProviderConfig", s.scim)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		var writable bool
		if err := s.db.pool.QueryRow(r.Context(), `SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'`).Scan(&writable); err != nil {
			dbError(w, err)
			return
		}
		if !writable {
			problem(w, http.StatusServiceUnavailable, "The database is read-only.")
			return
		}
		reply(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("POST /api/v1/ingest/events", s.ingest)
	mux.HandleFunc("POST /api/v1/ingest/status", s.reportCollectorStatus)
	mux.HandleFunc("POST "+threatintel.MISPSnapshotPath, s.syncMISPIndicators)
	mux.HandleFunc("GET /api/v1/session", s.session)
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/alerts", s.authorize(s.alerts, alertsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/alerts/{id}", s.authorize(s.alert, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/alerts/{id}/raw", s.authorize(s.alertRaw, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/alerts/{id}/endpoint", s.authorize(s.endpointEvidence, alertsRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/alerts/{id}/case", s.authorize(s.openCase, alertsRead, casesWrite))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/case-workload", s.authorize(s.workload, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases", s.authorize(s.cases, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}", s.authorize(s.caseDetail, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/artifacts", s.authorize(s.listCaseArtifacts, casesRead, eventsRead))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/cases/{id}/artifacts/{artifact}", s.authorize(s.uploadCaseArtifact, casesRead, casesWrite, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/artifacts/{artifact}/download", s.authorize(s.downloadCaseArtifact, casesRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/artifacts/{artifact}/custody", s.authorize(s.listArtifactCustody, casesRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/evidence-export", s.authorize(s.exportCaseEvidence, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/evidence-signing-keys", s.authorize(s.downloadEvidenceKeys, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/trust-signing-revocations", s.authorize(s.downloadTrustRevocations, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/auditor-package", s.authorize(s.downloadAuditorPackage, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/closure-reports", s.authorize(s.listClosureReports, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/tasks", s.authorize(s.listCaseTasks, casesRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/tasks", s.authorize(s.saveCaseTask, casesRead, casesWrite))
	mux.HandleFunc("PATCH /api/v1/tenants/{tenant}/cases/{id}/tasks/{task}", s.authorize(s.saveCaseTask, casesRead, casesWrite))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/timeline", s.authorize(s.caseTimeline, casesRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/timeline", s.authorize(s.appendCaseActivity, casesRead, casesWrite))
	mux.HandleFunc("PATCH /api/v1/tenants/{tenant}/cases/{id}", s.authorize(s.updateCase, casesWrite))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/integrations", s.authorize(s.caseDeliveryStatus, caseCoordinate))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/integrations/jira", s.authorize(s.queueJira, caseCoordinate, caseJira))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/integrations/jira/comments", s.authorize(s.queueJiraComment, caseCoordinate, caseJira))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/case-assignees", s.authorize(s.caseAssignees, caseCoordinate))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/assignments", s.authorize(s.caseAssignmentHistory, casesRead))
	mux.HandleFunc("PATCH /api/v1/tenants/{tenant}/cases/{id}/assignment", s.authorize(s.assignCase, caseCoordinate))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/notifications", s.authorize(s.caseInbox, caseCoordinate))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/notifications/unread", s.authorize(s.caseInboxUnread, caseCoordinate))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/notifications/summary", s.authorize(s.caseInboxSummary, caseCoordinate))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/notifications/{id}/read", s.authorize(s.readCaseNotification, caseCoordinate))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/behavior/{id}/risk", s.authorize(s.entityRisk, eventsRead, alertsRead, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/behavior/{id}", s.authorize(s.behaviorDetail, eventsRead, alertsRead, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/behavior", s.authorize(s.behavior, eventsRead, alertsRead, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/asset-discoveries", s.authorize(s.discoverAssets, assetsRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/asset-discoveries/{event}", s.authorize(s.saveAsset, assetsRead, eventsRead, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/tenable", s.authorize(s.tenableHealth, assetsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/tenable/match", s.authorize(s.matchTenable, assetsRead, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/findings", s.authorize(s.findings, assetsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/findings/{id}", s.authorize(s.findings, assetsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/findings", s.authorize(s.saveFinding, assetsRead, caseCoordinate))
	mux.HandleFunc("PATCH /api/v1/tenants/{tenant}/findings/{id}", s.authorize(s.saveFinding, assetsRead, caseCoordinate))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/assets", s.authorize(s.listAssets, assetsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/assets", s.authorize(s.saveAsset, assetsRead, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/assets/{id}", s.authorize(s.assetDetail, assetsRead, eventsRead, alertsRead, casesRead))
	mux.HandleFunc("PATCH /api/v1/tenants/{tenant}/assets/{id}", s.authorize(s.saveAsset, assetsRead, tenantSetup))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/assets/{id}/events/{event}", s.authorize(s.changeAssetEvidence, assetsRead, tenantSetup, eventsRead))
	mux.HandleFunc("DELETE /api/v1/tenants/{tenant}/assets/{id}/events/{event}", s.authorize(s.changeAssetEvidence, assetsRead, tenantSetup, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/hunts", s.authorize(s.hunts, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/hunts", s.authorize(s.hunts, eventsRead))
	mux.HandleFunc("DELETE /api/v1/tenants/{tenant}/hunts/{id}", s.authorize(s.hunts, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/events", s.authorize(s.searchEvents, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/event-archive", s.authorize(s.listEventArchive, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/events/{id}", s.authorize(s.eventDetail, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/events/{id}/graph", s.authorize(s.investigationGraph("event"), eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/alerts/{id}/graph", s.authorize(s.investigationGraph("alert"), alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/graph", s.authorize(s.investigationGraph("case"), casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/alerts/{id}/investigation", s.authorize(s.investigation, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/automation", s.authorize(s.automationHistory, casesRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/automation/triggers", s.authorize(s.automationTriggers, responseRequest))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/automation/triggers", s.authorize(s.automationTriggers, responseRequest))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/playbooks", s.authorize(s.listPlaybooks, responseRequest))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/playbooks", s.authorize(s.createPlaybook, responseRequest))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/responses", s.authorize(s.responses, casesRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/responses/preview", s.authorize(s.previewResponse, responseRequest))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/responses", s.authorize(s.requestResponse, responseRequest))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/responses/{run}/{decision}", s.authorize(s.decideResponse, responseReview))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/cases/{id}/copilot", s.authorize(s.latestSummary, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/copilot", s.authorize(s.generateSummary, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/cases/{id}/copilot/{summary}/feedback", s.authorize(s.submitFeedback, casesRead, alertsRead, eventsRead, casesWrite))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/compliance/reports", s.authorize(s.complianceReport, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/compliance/schedules", s.authorize(s.complianceSchedules, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/compliance/schedules", s.authorize(s.saveComplianceSchedule, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/compliance/schedules/{id}", s.authorize(s.saveComplianceSchedule, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/compliance/schedules/{id}/runs", s.authorize(s.complianceRunHistory, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/compliance/schedules/{id}/runs/{run}", s.authorize(s.scheduledComplianceReport, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/compliance/audit", s.authorize(s.auditLog, complianceRead, casesRead, alertsRead, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/compliance/audit/{id}", s.authorize(s.auditEvidence, complianceRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/threat-intel/feeds", s.authorize(s.mispFeedStatus, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/threat-intel", s.authorize(s.listIndicators, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/threat-intel/matches", s.authorize(s.indicatorMatches, operationsRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/threat-intel", s.authorize(s.importIndicators, operationsRead, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/dashboard", s.authorize(s.dashboard, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/dashboard/attack-catalog", s.authorize(s.dashboardAttackCatalog, operationsRead))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/dashboard/layout", s.authorize(s.saveDashboardLayout, operationsRead, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/dashboard/teams/{team}/presets", s.authorize(s.dashboardPresets, operationsRead))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/dashboard/teams/{team}/presets", s.authorize(s.dashboardPresets, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/connectors", s.authorize(s.connections, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/operations", s.authorize(s.operations, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/operations/live", s.authorize(s.livePipeline, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/operations/performance", s.authorize(s.pipelinePerformance, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/operations/health-history", s.authorize(s.connectorHistory, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/operations/failed-records", s.authorize(s.failedRecords, operationsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/operations/failed-records/{id}", s.authorize(s.failedRecordDetail, tenantSetup))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/operations/failed-records/{id}/replay", s.authorize(s.replayFailedRecord, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup", s.authorize(s.getTenantSetup, tenantSetup))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/setup/team", s.authorize(s.updateSetupMember, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/connectors", s.authorize(s.getSetupConnectors, tenantSetup))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/connectors", s.authorize(s.saveSetupCollector, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/aliases", s.authorize(s.listWorkspaceAliases, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/alias-suggestions", s.authorize(s.listAliasSuggestions, tenantSetup, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/alias-suggestions/history", s.authorize(s.listAliasSuggestionHistory, tenantSetup, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/alias-suggestions/history/{id}/rollback", s.authorize(s.rollbackAliasApproval, tenantSetup, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/alias-suggestions/history/{id}/reopen", s.authorize(s.reopenAliasSuggestion, tenantSetup, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/alias-suggestions/reject", s.authorize(s.rejectAliasSuggestion, tenantSetup, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/alias-suggestions/preview", s.authorize(s.previewAliasApproval, tenantSetup, eventsRead))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/alias-suggestions/history/{id}/rollback-preview", s.authorize(s.previewAliasRollback, tenantSetup, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/alias-suggestions/approve", s.authorize(s.approveAliasSuggestion, tenantSetup, eventsRead))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/setup/aliases/{entity}", s.authorize(s.changeWorkspaceAliases, tenantSetup))
	mux.HandleFunc("DELETE /api/v1/tenants/{tenant}/setup/aliases/{entity}", s.authorize(s.changeWorkspaceAliases, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/data-policy", s.authorize(s.getDataPolicy, tenantSetup))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/setup/data-policy", s.authorize(s.saveDataPolicy, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/setup/case-sla", s.authorize(s.getCaseSLASettings, tenantSetup))
	mux.HandleFunc("PUT /api/v1/tenants/{tenant}/setup/case-sla", s.authorize(s.saveCaseSLASettings, tenantSetup))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/setup/test", s.authorize(s.sendSetupTest, tenantSetup))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/rules", s.authorize(s.detectionCatalog, detectionRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/rules", s.authorize(s.createDetection, detectionAuthor))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/rules/{id}/versions", s.authorize(s.detectionHistory, detectionRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/rules/{id}/versions", s.authorize(s.createDetection, detectionAuthor))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/rules/{id}/versions/{version}/dry-run", s.authorize(s.dryRunDetection, detectionRead, eventsRead))
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/rules/{id}/versions/{version}/decision", s.authorize(s.decideDetection, detectionReview))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		problem(w, http.StatusNotFound, "Endpoint not found.")
	})
	mux.Handle("GET /{$}", static)
	mux.Handle("GET /verify.html", static)
	mux.Handle("GET /dashboard-startup.js", static)
	const verifierPath = "/offline-verifier/" + verifierFilename
	mux.HandleFunc("GET "+verifierPath, s.verifierDownload(verifierFilename, "text/html; charset=utf-8", func(v *verifierDistribution) []byte { return v.page }))
	mux.HandleFunc("GET "+verifierPath+".sha256", s.verifierDownload(verifierFilename+".sha256", "text/plain; charset=utf-8", func(v *verifierDistribution) []byte { return v.checksum }))
	mux.HandleFunc("GET "+verifierPath+".sha256.sig", s.verifierDownload(verifierFilename+".sha256.sig", "application/octet-stream", func(v *verifierDistribution) []byte { return v.signature }))
	mux.HandleFunc("GET /offline-verifier/worker.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'")
		static.ServeHTTP(w, r)
	})
	mux.Handle("GET /offline-verifier/generated/wasm_exec.js", static)
	mux.Handle("GET /offline-verifier/generated/verify.wasm", static)
	mux.HandleFunc("GET /assets/{asset}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		static.ServeHTTP(w, r)
	})
}

func (s server) routes(static http.Handler) http.Handler {
	mux := http.NewServeMux()
	s.registerRoutes(mux, static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (s server) subject(r *http.Request) (string, error) {
	if tenant, token := s.samlSession(r); tenant != "" {
		return s.saml[tenant].store.subject(r.Context(), token)
	}
	if s.identity != nil {
		return s.identity.subject(r)
	}
	subjects := r.Header.Values("X-Omnitrix-Subject")
	secrets := r.Header.Values("X-Omnitrix-Proxy-Secret")
	if s.proxySecret == "" || len(subjects) != 1 || len(secrets) != 1 ||
		subtle.ConstantTimeCompare([]byte(secrets[0]), []byte(s.proxySecret)) != 1 {
		return "", nil
	}
	return subjects[0], nil
}

func (s server) session(w http.ResponseWriter, r *http.Request) {
	subject, err := s.subject(r)
	if err != nil {
		dbError(w, err)
		return
	}
	if subject == "" {
		if s.identity != nil || len(s.saml) != 0 {
			s.signInRequired(w, http.StatusUnauthorized, "Sign in to Omnitrix.")
			return
		}
		problem(w, http.StatusUnauthorized, "Sign in through the identity gateway.")
		return
	}
	if tenant, _ := s.samlSession(r); tenant != "" {
		p, err := s.samlAccess(r.Context(), subject, tenant)
		if err != nil {
			dbError(w, err)
			return
		}
		if p.Role == "" {
			s.signInRequired(w, http.StatusForbidden, "An active SCIM membership is required in this workspace.")
			return
		}
		reply(w, http.StatusOK, []session{p})
		return
	}
	list := make([]session, 0)
	now := time.Now()
	for _, tenant := range s.config.Tenants {
		p, err := s.workspaceAccess(r.Context(), subject, tenant, now)
		if err != nil {
			dbError(w, err)
			return
		}
		if p.Role != "" {
			p.NativeOIDC = s.identity != nil && !p.NativeSAML
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		problem(w, http.StatusForbidden, "No tenant membership is assigned.")
		return
	}
	reply(w, http.StatusOK, list)
}

func (s server) signInRequired(w http.ResponseWriter, status int, detail string) {
	body := map[string]any{"error": detail, "saml_enabled": len(s.saml) != 0}
	if s.identity != nil {
		body["login_url"] = "/auth/login"
	}
	reply(w, status, body)
}

func (p session) permits(scope string) bool { return slices.Contains(p.Scopes, scope) }

func (p session) actor() string {
	if p.Provider != "" {
		return "mssp:" + p.Provider + ":" + p.Subject
	}
	return "user:" + p.Subject
}

func (s server) authorize(next func(http.ResponseWriter, *http.Request, session), scopes ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		subject, err := s.subject(r)
		if err != nil {
			dbError(w, err)
			return
		}
		if subject == "" {
			problem(w, http.StatusUnauthorized, "Sign in through the identity gateway.")
			return
		}
		tenant := r.PathValue("tenant")
		var p session
		if bound, _ := s.samlSession(r); bound != "" {
			if tenant != bound {
				problem(w, http.StatusForbidden, "This sign-in belongs to a different workspace.")
				return
			}
			p, err = s.samlAccess(r.Context(), subject, tenant)
		} else {
			p, err = s.workspaceAccess(r.Context(), subject, tenant, time.Now())
		}
		if err != nil {
			dbError(w, err)
			return
		}
		for _, scope := range scopes {
			if !p.permits(scope) {
				problem(w, http.StatusForbidden, "Your membership does not permit this request.")
				return
			}
		}
		// A cross-origin browser cannot send this header without a successful preflight.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Omnitrix-Request") != "analyst-console" {
			problem(w, http.StatusForbidden, "Missing analyst request header.")
			return
		}
		if id := r.PathValue("id"); id != "" && !uuidPattern.MatchString(id) {
			problem(w, http.StatusNotFound, "Record not found.")
			return
		}
		if p.Provider != "" {
			// Record scoped authorization before disclosing any tenant data.
			err := s.db.transaction(r.Context(), tenant, func(tx pgx.Tx) error {
				return audit(r.Context(), tx, tenant, p.actor(), "mssp.access", r.PathValue("id"),
					map[string]any{"method": r.Method, "route": r.Pattern, "permissions": scopes})
			})
			if err != nil {
				dbError(w, err)
				return
			}
		}
		p.NativeOIDC = s.identity != nil && !p.NativeSAML
		next(w, r, p)
	}
}

func auditRead(ctx context.Context, tx pgx.Tx, p session, action, id string, details any) error {
	return audit(ctx, tx, p.Tenant, p.actor(), action, id, details)
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		problem(w, http.StatusUnsupportedMediaType, "Use application/json.")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := decodeStrict(r.Body, dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			problem(w, http.StatusRequestEntityTooLarge, "Request exceeds the size limit.")
		} else {
			problem(w, http.StatusBadRequest, "Invalid JSON request.")
		}
		return false
	}
	return true
}

func (s server) collectorCredential(w http.ResponseWriter, r *http.Request) (collector, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 32 || len(token) > 256 || len(r.Header.Values("Authorization")) != 1 {
		problem(w, http.StatusUnauthorized, "Invalid collector credential.")
		return collector{}, false
	}
	credential, ok := s.config.byDigest[sha256.Sum256([]byte(token))]
	if !ok {
		var err error
		credential, err = s.managedCredential(r.Context(), token)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			dbError(w, err)
			return collector{}, false
		}
		ok = err == nil
	}
	if !ok {
		problem(w, http.StatusUnauthorized, "Invalid collector credential.")
		return collector{}, false
	}
	return credential, true
}

func (s server) ingest(w http.ResponseWriter, r *http.Request) {
	credential, ok := s.collectorCredential(w, r)
	if !ok {
		return
	}
	if credential.Provider == "misp" {
		problem(w, http.StatusForbidden, "This credential is limited to threat intelligence sync.")
		return
	}
	var input struct {
		Records []json.RawMessage `json:"records"`
	}
	if !readJSON(w, r, 1<<20, &input) {
		return
	}
	if len(input.Records) == 0 || len(input.Records) > 100 {
		problem(w, http.StatusBadRequest, "Send between 1 and 100 records per batch.")
		return
	}
	results, err := s.db.ingest(r.Context(), credential, input.Records)
	if errors.Is(err, errIntakeQuota) {
		respondIntakeQuota(w)
		return
	}
	if errors.Is(err, errBacklog) {
		w.Header().Set("Retry-After", "5")
		problem(w, http.StatusServiceUnavailable, "Tenant backlog is full. Retry the batch.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, results)
}

type page[T any] struct {
	Items []T        `json:"items"`
	Next  string     `json:"next,omitempty"`
	AsOf  *time.Time `json:"as_of,omitempty"`
}

const pageSize = 50

func cursor(w http.ResponseWriter, r *http.Request) (string, bool) {
	after := r.URL.Query().Get("after")
	if after != "" && !uuidPattern.MatchString(after) {
		problem(w, http.StatusBadRequest, "Invalid pagination cursor.")
		return "", false
	}
	return after, true
}

func queueSearch(w http.ResponseWriter, r *http.Request) (string, bool) {
	term := strings.TrimSpace(r.URL.Query().Get("q"))
	if !utf8.ValidString(term) || strings.ContainsRune(term, 0) || utf8.RuneCountInString(term) > 120 {
		problem(w, http.StatusBadRequest, "Queue search must contain valid text of 120 characters or fewer.")
		return "", false
	}
	return term, true
}

func requestPageSize(w http.ResponseWriter, r *http.Request) (int, bool) {
	sizes, supplied := r.URL.Query()["limit"]
	if !supplied {
		return pageSize, true
	}
	if len(sizes) != 1 {
		problem(w, http.StatusBadRequest, "Provide one page size.")
		return 0, false
	}
	size, err := strconv.Atoi(sizes[0])
	if err != nil || size < 1 || size > pageSize {
		problem(w, http.StatusBadRequest, "Page size must be between 1 and 50.")
		return 0, false
	}
	return size, true
}

func (s server) alerts(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit, ok := requestPageSize(w, r)
	if !ok {
		return
	}
	severity := r.URL.Query().Get("severity")
	if !slices.Contains([]string{"", "low", "medium", "high", "critical"}, severity) {
		problem(w, http.StatusBadRequest, "Invalid queue severity.")
		return
	}
	term, ok := queueSearch(w, r)
	if !ok {
		return
	}
	// Match literal text and exact IDs only within the tenant queue.
	match := ` AND ($7='' OR a.id::text=$7 OR strpos(lower(a.title),lower($7))>0)`
	q, ok := readTriageQuery(w, r, after, true, p.permits(casesRead))
	if !ok {
		return
	}
	result := page[alertRow]{Items: []alertRow{}}
	ctx, now := r.Context(), q.at
	joins := ` LEFT JOIN omnitrix.cases c ON $5 AND (a.tenant,a.id)=(c.tenant,c.alert_id)
		LEFT JOIN omnitrix.cases linked ON $5 AND (linked.tenant,linked.id)=(a.tenant,coalesce(c.id,a.triage_case_id))`
	review := `EXISTS(SELECT FROM omnitrix.responses r WHERE (r.tenant,r.case_id)=(linked.tenant,linked.id)
		AND r.state='active' AND r.playbook='priority_review' AND r.active_until>$6)`
	// Keep the projected alert columns on the bounded newest-first page.
	// Joining IDs back to alerts can otherwise scan the entire tenant queue.
	from := "queued a"
	order := "a.created_at DESC,a.id DESC"
	query := `WITH queued AS (
		SELECT tenant,id,created_at,event_id,title,severity,triage_case_id,rule_id,rule_version FROM omnitrix.alerts a WHERE a.tenant=$1 AND ($4='' OR a.severity=$4)` + match + `
		AND ($2='' OR (created_at,id)<(SELECT created_at,id FROM omnitrix.alerts WHERE tenant=$1 AND id=nullif($2,'')::uuid))
		ORDER BY created_at DESC,id DESC LIMIT $3
	) `
	args := []any{p.Tenant, after, limit + 1, severity, p.permits(casesRead), now, term}
	if q.ranked() {
		result.AsOf = &now
		from = "queued JOIN omnitrix.alerts a ON a.tenant=$1 AND a.id=queued.id"
		order = "queued.score DESC,queued.created_at DESC,queued.id DESC"
		query = rankedQueueSQL(`SELECT a.id,a.created_at,a.severity,linked.status,linked.sla_deadline,linked.resolved_at,
			linked.updated_at,`+review+` AS priority_review FROM omnitrix.alerts a`+joins+`
			WHERE a.tenant=$1 AND ($4='' OR a.severity=$4)`+match, "$8", "$9::boolean", "$6::timestamptz")
		args = append(args, q.sla, q.priority)
	}
	query += `SELECT a.id::text,a.title,a.severity,coalesce(c.id,a.triage_case_id)::text,a.created_at,a.rule_id::text,a.rule_version,
		e.id::text,e.source,coalesce(e.normalized->>'actor',''),(e.normalized->>'class_uid')::bigint,e.received_at,
		linked.status,linked.assigned_to,linked.sla_deadline,
		CASE WHEN linked.sla_deadline IS NULL THEN 'pending'
		     WHEN linked.status IN ('confirmed','benign') THEN
		       CASE WHEN coalesce(linked.resolved_at,linked.updated_at)<=linked.sla_deadline THEN 'met' ELSE 'missed' END
		     WHEN linked.sla_deadline<=$6 THEN 'overdue' ELSE 'within_sla' END,` + review + `
		FROM ` + from + `
		JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id)` + joins + `
		ORDER BY ` + order
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item alertRow
			var eventID, source, actor string
			var class int
			var received time.Time
			var state *string
			var linked linkedCaseTriage
			if err := rows.Scan(&item.ID, &item.Title, &item.Severity, &item.CaseID, &item.CreatedAt, &item.RuleID, &item.RuleVersion,
				&eventID, &source, &actor, &class, &received, &state, &linked.Owner, &linked.Deadline, &linked.SLAStatus, &linked.Priority); err != nil {
				return err
			}
			if !p.permits(casesRead) {
				item.CaseID = nil
			}
			if state != nil {
				linked.Status = *state
				item.LinkedCase = &linked
			}
			priority := scoreTriage(item.Severity, item.LinkedCase, now)
			item.Priority = &priority
			if p.permits(eventsRead) {
				item.GroupKey = triageGroup(eventID, source, actor, class, received)
				item.GroupActor, item.GroupSource = actor, source
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > limit {
		result.Next = result.Items[limit-1].ID
		result.Items = result.Items[:limit]
	}
	reply(w, http.StatusOK, result)
}

func (s server) alert(w http.ResponseWriter, r *http.Request, p session) {
	var item alertDetail
	ctx := r.Context()
	includeRaw := r.URL.Query().Get("view") != "summary"
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT a.id::text, a.title, a.severity, coalesce(c.id,a.triage_case_id)::text, a.created_at, a.rule_id::text, a.rule_version,
			e.id::text, e.source, e.source_event_id, e.received_at, e.normalized, CASE WHEN $3 THEN e.raw END
			FROM omnitrix.alerts a
			JOIN omnitrix.events e ON (a.tenant, a.event_id) = (e.tenant, e.id)
			LEFT JOIN omnitrix.cases c ON (a.tenant, a.id) = (c.tenant, c.alert_id)
			WHERE a.tenant = $1 AND a.id = $2`, p.Tenant, r.PathValue("id"), includeRaw).
			Scan(&item.ID, &item.Title, &item.Severity, &item.CaseID, &item.CreatedAt, &item.RuleID, &item.RuleVersion,
				&item.EventID, &item.Source, &item.SourceID, &item.ReceivedAt, &item.Event, &raw)
		if err != nil {
			return err
		}
		if !p.permits(casesRead) {
			item.CaseID = nil
		}
		if err := loadSequenceEvidence(ctx, tx, p.Tenant, &item); err != nil {
			return err
		}
		item.Raw = string(raw)
		item.Behavior = item.RuleID == behaviorRuleID && p.permits(casesRead) && p.permits(eventsRead)
		item.IOCMatches, err = readIOCMatches(ctx, tx, p.Tenant, []string{item.EventID}, 96)
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "evidence.read", item.EventID, map[string]string{"alert_id": item.ID})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, item)
}

func (s server) alertRaw(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	alertID := r.PathValue("id")
	var raw []byte
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var eventID string
		err := tx.QueryRow(ctx, `SELECT e.id::text, e.raw
			FROM omnitrix.alerts a
			JOIN omnitrix.events e ON (a.tenant,e.id)=(e.tenant,a.event_id)
			WHERE a.tenant=$1 AND a.id=$2`, p.Tenant, alertID).Scan(&eventID, &raw)
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "evidence.read", eventID, map[string]string{"alert_id": alertID, "view": "raw"})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, struct {
		Raw string `json:"raw"`
	}{Raw: string(raw)})
}

const caseSelectStart = `SELECT c.id::text, c.alert_id::text, a.title, a.severity, c.status,`
const caseSelectTriage = `c.revision, c.updated_at,
    EXISTS(SELECT FROM omnitrix.responses r WHERE (r.tenant,r.case_id)=(c.tenant,c.id)
        AND r.state='active' AND r.playbook='hold_disposition' AND r.active_until>clock_timestamp()),
    EXISTS(SELECT FROM omnitrix.responses r WHERE (r.tenant,r.case_id)=(c.tenant,c.id)
        AND r.state='active' AND r.playbook='priority_review' AND r.active_until>clock_timestamp()),
	c.assigned_to, c.sla_deadline, c.sla_escalated_at,
	CASE WHEN c.sla_deadline IS NULL THEN 'pending'
	     WHEN c.status IN ('confirmed','benign') THEN
	       CASE WHEN coalesce(c.resolved_at, c.updated_at) <= c.sla_deadline THEN 'met' ELSE 'missed' END
	     WHEN c.sla_deadline <= statement_timestamp() THEN 'overdue' ELSE 'within_sla' END,
	`
const caseSelectFrom = ` FROM omnitrix.cases c JOIN omnitrix.alerts a ON (c.tenant, c.alert_id) = (a.tenant, a.id)`
const caseSelect = caseSelectStart + " c.note, " + caseSelectTriage +
	`EXISTS(SELECT FROM omnitrix.events e WHERE e.tenant=a.tenant AND e.id=a.event_id AND e.normalized ? 'endpoint'),
	EXISTS(SELECT FROM omnitrix.responses r WHERE (r.tenant,r.case_id)=(c.tenant,c.id)
		AND r.state='active' AND r.playbook='handoff_review' AND r.active_until>clock_timestamp())` + caseSelectFrom
const caseQueueSelect = caseSelectStart + " ''::text, " + caseSelectTriage + "false,false" + caseSelectFrom

func caseColumnsAt(columns, at string) string {
	return strings.NewReplacer("clock_timestamp()", at, "statement_timestamp()", at).Replace(columns)
}

func (s server) cases(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit, ok := requestPageSize(w, r)
	if !ok {
		return
	}
	severity := r.URL.Query().Get("severity")
	if !slices.Contains([]string{"", "low", "medium", "high", "critical"}, severity) {
		problem(w, http.StatusBadRequest, "Invalid queue severity.")
		return
	}
	status, assignee := r.URL.Query().Get("status"), r.URL.Query().Get("assignee")
	if !slices.Contains([]string{"", "active", "open", "investigating", "confirmed", "benign"}, status) ||
		!slices.Contains([]string{"", "mine", "unassigned"}, assignee) {
		problem(w, http.StatusBadRequest, "Invalid case status or assignee filter.")
		return
	}
	term, ok := queueSearch(w, r)
	if !ok {
		return
	}
	q, ok := readTriageQuery(w, r, after, false, true)
	if !ok {
		return
	}
	result := page[caseRow]{Items: []caseRow{}}
	ctx := r.Context()
	criteria := ` WHERE c.tenant=$1 AND ($4='' OR a.severity=$4) AND ($5='' OR c.status=$5 OR ($5='active' AND c.status IN ('open','investigating')))
		AND ($6='' OR ($6='mine' AND c.assigned_to=$7) OR ($6='unassigned' AND c.assigned_to IS NULL))
		AND ($8='' OR c.id::text=$8 OR strpos(lower(a.title),lower($8))>0)`
	columns := caseSelect
	if r.URL.Query().Get("view") == "queue" {
		// Keep large notes and endpoint evidence checks off the list and board.
		columns = caseQueueSelect
	}
	query := columns + criteria + `
		AND ($2='' OR (c.created_at,c.id)<
			(SELECT created_at,id FROM omnitrix.cases WHERE tenant=$1 AND id=nullif($2,'')::uuid))
		ORDER BY c.created_at DESC,c.id DESC LIMIT $3`
	args := []any{p.Tenant, after, limit + 1, severity, status, assignee, p.Subject, term}
	if q.ranked() {
		result.AsOf = &q.at
		query = rankedQueueSQL(`SELECT c.id,c.created_at,a.severity,c.status,c.sla_deadline,c.resolved_at,c.updated_at,
			EXISTS(SELECT FROM omnitrix.responses r WHERE (r.tenant,r.case_id)=(c.tenant,c.id)
				AND r.state='active' AND r.playbook='priority_review' AND r.active_until>$9) AS priority_review
			FROM omnitrix.cases c JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)`+criteria,
			"$10", "$11::boolean", "$9::timestamptz") +
			caseColumnsAt(columns, "$9") + ` JOIN queued ON queued.id=c.id WHERE c.tenant=$1
			ORDER BY queued.score DESC,queued.created_at DESC,queued.id DESC`
		args = append(args, q.at, q.sla, q.priority)
	}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanCaseAt(rows, q.at)
			if err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > limit {
		result.Next = result.Items[limit-1].ID
		result.Items = result.Items[:limit]
	}
	reply(w, http.StatusOK, result)
}

func (s server) caseDetail(w http.ResponseWriter, r *http.Request, p session) {
	var item caseRow
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var err error
		item, err = scanCase(tx.QueryRow(ctx, caseSelect+" WHERE c.tenant = $1 AND c.id = $2", p.Tenant, r.PathValue("id")))
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, item)
}

var errRevision = errors.New("case revision changed")
var errDispositionHeld = errors.New("case disposition is held")

var errBoardDisposition = errors.New("resolved case requires disposition review")

func (s server) updateCase(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Status   string         `json:"status"`
		Note     *string        `json:"note"`
		Revision int            `json:"revision"`
		Closure  *closureFields `json:"closure_report,omitempty"`
	}
	if !readJSON(w, r, 64<<10, &input) {
		return
	}
	switch input.Status {
	case "open", "investigating", "confirmed", "benign":
	default:
		problem(w, http.StatusBadRequest, "Invalid case status.")
		return
	}
	resolved := input.Status == "confirmed" || input.Status == "benign"
	if input.Revision < 1 || input.Revision >= 2147483647 ||
		(input.Note != nil && (utf8.RuneCountInString(*input.Note) > 4000 || strings.ContainsRune(*input.Note, 0))) ||
		(resolved && (input.Note == nil || strings.TrimSpace(*input.Note) == "")) {
		problem(w, http.StatusBadRequest, "A valid revision and disposition note are required.")
		return
	}
	if input.Closure != nil && ((input.Status != "confirmed" && input.Status != "benign") || !input.Closure.normalize()) {
		problem(w, http.StatusBadRequest, "Closure reports require a resolved disposition, findings, and actions taken. Each field is limited to 2,000 characters.")
		return
	}
	var item caseRow
	id := r.PathValue("id")
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var previous, previousNote string
		var previousAt time.Time
		var revision int
		err := tx.QueryRow(ctx, `SELECT status, revision, note, coalesce((
			SELECT created_at FROM omnitrix.audit WHERE tenant=$1 AND resource=$2::text AND action='case.updated'
			ORDER BY created_at DESC LIMIT 1),updated_at)
			FROM omnitrix.cases WHERE tenant = $1 AND id = $2::uuid FOR UPDATE`,
			p.Tenant, id).Scan(&previous, &revision, &previousNote, &previousAt)
		if err != nil {
			return err
		}
		if revision != input.Revision {
			return errRevision
		}
		var held bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.responses
            WHERE tenant=$1 AND case_id=$2 AND playbook='hold_disposition'
            AND state='active' AND active_until>clock_timestamp())`, p.Tenant, id).Scan(&held)
		if err != nil {
			return err
		}
		if held {
			return errDispositionHeld
		}
		note := previousNote
		if input.Note != nil {
			note = *input.Note
		} else if previous != "open" && previous != "investigating" {
			return errBoardDisposition
		}
		if previous == input.Status && previousNote == note && input.Closure == nil {
			item, err = scanCase(tx.QueryRow(ctx, caseSelect+" WHERE c.tenant = $1 AND c.id = $2", p.Tenant, id))
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE omnitrix.cases
			SET status = $3, note = $4, revision = revision + 1, updated_at = clock_timestamp(),
				resolved_at = CASE WHEN $3 IN ('confirmed','benign')
					THEN CASE WHEN status IN ('confirmed','benign') THEN coalesce(resolved_at,updated_at) ELSE statement_timestamp() END
					ELSE NULL END
			WHERE tenant = $1 AND id = $2`, p.Tenant, id, input.Status, note)
		if err != nil {
			return err
		}
		item, err = scanCase(tx.QueryRow(ctx, caseSelect+" WHERE c.tenant = $1 AND c.id = $2", p.Tenant, id))
		if err != nil {
			return err
		}
		if err := saveDispositionActivity(ctx, tx, p, id, previousNote, note, previousAt); err != nil {
			return err
		}
		if input.Closure != nil {
			if err := saveClosureReport(ctx, tx, p, id, item.Revision, item.Status, *input.Closure); err != nil {
				return err
			}
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "case.updated", id, map[string]any{
			"previous_status": previous, "status": item.Status, "revision": item.Revision,
		})
	})
	if errors.Is(err, errBoardDisposition) {
		problem(w, http.StatusConflict, "Review the disposition to reopen a resolved case.")
		return
	}
	if errors.Is(err, errDispositionHeld) {
		problem(w, http.StatusConflict, "An active response holds this case disposition.")
		return
	}
	if errors.Is(err, errRevision) {
		problem(w, http.StatusConflict, "This case changed. Reload it before saving.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, item)
}

func loadSequenceEvidence(ctx context.Context, tx pgx.Tx, tenant string, item *alertDetail) error {
	rows, err := tx.Query(ctx, `SELECT e.id::text,e.source_event_id,(e.normalized->>'time')::bigint,e.source
				FROM omnitrix.alert_sequence_events m JOIN omnitrix.events e ON (e.tenant,e.id)=(m.tenant,m.event_id)
				WHERE m.tenant=$1 AND m.alert_id=$2 ORDER BY 3,e.id`, tenant, item.ID)
	if err != nil {
		return err
	}
	item.SequenceEvents, err = pgx.CollectRows(rows, pgx.RowToStructByPos[sequenceEvent])
	if err != nil {
		return err
	}
	item.SigninSequence = item.RuleID == signinSequenceRuleID
	return nil
}
