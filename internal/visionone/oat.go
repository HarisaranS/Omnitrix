package visionone

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

const oatPath = "/v3.0/oat/detections"

var tacticID = regexp.MustCompile(`^TA[0-9]{4}$`)
var techniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

func ValidCustomerID(id string) bool { return businessID.MatchString(id) }

type OATEvidence struct {
	Title      string    `json:"title"`
	Account    string    `json:"account"`
	CustomerID string    `json:"customer_id"`
	ID         string    `json:"detection_id"`
	Severity   string    `json:"severity"`
	Detected   time.Time `json:"detected_at"`
	Ingested   time.Time `json:"-"`
	Tactics    []string  `json:"mitre_tactics,omitempty"`
	Techniques []string  `json:"mitre_techniques,omitempty"`
}

func (e OATEvidence) Valid() bool {
	return ValidAccount(e.Account) && ValidCustomerID(e.CustomerID) && alertID.MatchString(e.ID) &&
		textValid(e.Title, 128) && e.Severity == severity(e.Severity) && e.Detected.UnixMilli() > 0 &&
		e.Detected.UnixMilli() <= 253402300799999 && validTechniqueIDs(e.Tactics, tacticID) && validTechniqueIDs(e.Techniques, techniqueID)
}

func validTechniqueIDs(ids []string, pattern *regexp.Regexp) bool {
	return len(ids) <= 64 && !slices.ContainsFunc(ids, func(id string) bool { return !pattern.MatchString(id) })
}

func addTechniqueIDs(dst, values []string, pattern *regexp.Regexp) []string {
	for _, id := range values {
		if len(dst) == 64 {
			break
		}
		if pattern.MatchString(id) && !slices.Contains(dst, id) {
			dst = append(dst, id)
		}
	}
	return dst
}

func (e OATEvidence) AlertSeverity() string {
	return Evidence{Severity: e.Severity}.AlertSeverity()
}

type oatDetection struct {
	Detail                             struct{ FilterRiskLevel string }
	UUID, CustomerID, RiskLevel        string
	DetectedDateTime, IngestedDateTime time.Time
	Filters                            []struct {
		Name                              string
		MitreTacticIDs, MitreTechniqueIDs []string
	}
}

func (c Connector) oatRecord(item oatDetection, customer string) (collector.Record[OATEvidence], error) {
	var zero collector.Record[OATEvidence]
	if !strings.EqualFold(item.CustomerID, customer) {
		return zero, collector.PollFailure{Code: "vision_one_scope"}
	}
	risk := item.RiskLevel
	if risk == "" {
		risk = item.Detail.FilterRiskLevel
	}
	e := OATEvidence{Account: c.Account, CustomerID: customer, ID: strings.ToLower(item.UUID),
		Severity: severity(risk), Detected: item.DetectedDateTime.UTC(), Ingested: item.IngestedDateTime.UTC()}
	names := make([]string, 0, min(20, len(item.Filters)))
	for _, filter := range item.Filters {
		e.Tactics = addTechniqueIDs(e.Tactics, filter.MitreTacticIDs, tacticID)
		e.Techniques = addTechniqueIDs(e.Techniques, filter.MitreTechniqueIDs, techniqueID)
		if textValid(filter.Name, 128) && !slices.Contains(names, filter.Name) && len(names) < 20 {
			names = append(names, filter.Name)
		}
	}
	slices.Sort(e.Tactics)
	slices.Sort(e.Techniques)
	slices.Sort(names)
	title := "Trend Micro Vision One OAT detection"
	if len(names) != 0 {
		title = names[0]
	}
	e.Title = title
	if !e.Valid() || e.Ingested.UnixMilli() <= 0 {
		return zero, collector.PollFailure{Code: "vision_one_response"}
	}
	// Delivery timestamps can differ for repeated copies of the same detection.
	data, _ := json.Marshal(e)
	return collector.Record[OATEvidence]{ID: fmt.Sprintf("vision-one-oat-%x", sha256.Sum256(data)),
		Raw: e, Normalized: map[string]any{"schema_version": "1.3.0", "time": e.Detected.UnixMilli(), "class_uid": findingClass,
			"activity_id": 1, "status_id": 0, "message": title, "vision_one_oat": e}}, nil
}

func CollectOAT(ctx context.Context, c Connector, customer, dir string, now time.Time) error {
	if !ValidAccount(c.Account) || !ValidCustomerID(customer) {
		return collector.PollFailure{Code: "vision_one_scope"}
	}
	poll := func(ctx context.Context, from, to time.Time) error {
		q := url.Values{"ingestedStartDateTime": {from.Format(time.RFC3339)}, "ingestedEndDateTime": {to.Format(time.RFC3339)}, "top": {"100"}}
		return pollPages(ctx, c, oatPath, q, func(item oatDetection) (collector.Record[OATEvidence], error) {
			return c.oatRecord(item, customer)
		}, func(e OATEvidence) bool {
			return !e.Ingested.Before(from) && e.Ingested.Before(to)
		})
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "vision-one-oat", Scope: c.Account + "\x00" + customer,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, poll)
}
