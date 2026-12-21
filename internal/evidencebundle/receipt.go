package evidencebundle

// VerificationReceipt records the local verifier outcome.
type VerificationReceipt struct {
	ExportID             *string `json:"export_id"`
	AuditorPackageSHA256 *string `json:"auditor_package_sha256"`
	SigningKeyID         *string `json:"signing_key_id"`
	Result               string  `json:"result"`
}

func NewVerificationReceipt(manifest Manifest, fingerprint string, err error) VerificationReceipt {
	receipt := VerificationReceipt{Result: "failed"}
	if fingerprint != "" {
		receipt.AuditorPackageSHA256 = &fingerprint
	}
	if err == nil {
		receipt.Result = "verified"
		receipt.ExportID = &manifest.ID
		receipt.SigningKeyID = &manifest.KeyID
	}
	return receipt
}
