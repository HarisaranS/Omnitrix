import "./verification-fields.css";

export type VerificationReceipt = {
  export_id: string | null;
  auditor_package_sha256: string | null;
  signing_key_id: string | null;
  result: "verified" | "failed";
};

export function VerificationFields({receipt}: {receipt: VerificationReceipt}) {
  return <dl className="verification-fields">
    <div><dt>Export ID</dt><dd><code>{receipt.export_id ?? "Unavailable"}</code></dd></div>
    <div><dt>Auditor package SHA-256</dt><dd><code>{receipt.auditor_package_sha256 ?? "Unavailable"}</code></dd></div>
    <div><dt>Evidence signing key ID</dt><dd><code>{receipt.signing_key_id ?? "Unavailable"}</code></dd></div>
  </dl>;
}
