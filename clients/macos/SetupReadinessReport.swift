import Foundation

/// Validates the daemon's existing seven-phase setup contract before display.
/// Operational readiness is distinct from application or seamless-handoff proof.
struct SetupReadinessReport {
    enum InvalidReport: Error { case unsupported }
    let findings: [JSONValue]
    let ready: Bool

    static func parse(_ value: JSONValue) throws -> SetupReadinessReport {
        let expected: Set<String> = ["artifact", "service", "vault", "source", "identity", "grant", "native"]
        guard case .object = value,
              value["schema_version"].number == 1,
              case .array(let findings) = value["findings"], findings.count == expected.count,
              Set(findings.compactMap { $0["phase"].string }) == expected,
              findings.allSatisfy({ finding in
                  guard let reason = finding["reason"].string, let action = finding["action"].string else { return false }
                  return !reason.isEmpty && !action.isEmpty
              }),
              let ready = value["ready"].boolean,
              ready == findings.allSatisfy({ $0["reason"].string == "ready" }),
              value["seamless_handoff_proven"].boolean == false else {
            throw InvalidReport.unsupported
        }
        return SetupReadinessReport(findings: findings, ready: ready)
    }
}

struct RedactedAccount {
    enum InvalidAccount: Error { case unsupported }
    static let legacyFields: Set<String> = ["id", "label", "account_type", "lifecycle", "identity", "source_ids"]
    static let evidenceFields: Set<String> = ["grant", "entitlement", "readiness"]
    let value: JSONValue

    static func parse(_ value: JSONValue) throws -> RedactedAccount {
        guard case .object(let fields) = value else { throw InvalidAccount.unsupported }
        let hasEvidence = fields["evidence"] != nil
        let expected = hasEvidence ? legacyFields.union(["evidence"]) : legacyFields
        guard Set(fields.keys) == expected,
              let id = value["id"].string, !id.isEmpty,
              value["label"].string != nil, value["account_type"].string != nil,
              let lifecycle = value["lifecycle"].string, ["active", "paused", "draining"].contains(lifecycle),
              case .array(let sourceIDs) = value["source_ids"],
              sourceIDs.allSatisfy({ $0.string?.isEmpty == false }),
              case .object(let identity) = value["identity"], Set(identity.keys) == ["provider", "verified"],
              identity["provider"]?.string?.isEmpty == false, identity["verified"]?.boolean != nil else {
            throw InvalidAccount.unsupported
        }
        if hasEvidence {
            guard case .object(let evidence) = value["evidence"], Set(evidence.keys) == evidenceFields else {
                throw InvalidAccount.unsupported
            }
            for field in evidenceFields {
                guard let state = evidence[field]?.string, ["unknown", "verified", "failed"].contains(state) else {
                    throw InvalidAccount.unsupported
                }
            }
        }
        return RedactedAccount(value: value)
    }
}

struct StateRow: Identifiable {
    let id: String
    let value: JSONValue
    func text(_ field: String) -> String {
        if field == "status", value["complete"].boolean != nil { return "—" }
        if field == "label", value["label"].string == "" { return value["id"].string ?? "Unnamed" }
        if field == "resource.target", value.at(field).string == "" { return value["resource"]["kind"].display }
        if field == "resource.unit", value.at(field).string == "custom" { return value["resource"]["unit_name"].display }
        if field == "window", value["window"] == .null,
           let start = value["window_start"].number, let end = value["window_end"].number {
            let formatter = ISO8601DateFormatter()
            return formatter.string(from: Date(timeIntervalSince1970: start)) + " — "
                + formatter.string(from: Date(timeIntervalSince1970: end))
        }
        if field == "freshness", value["freshness"] == .null {
            if let complete = value["complete"].boolean {
                return complete ? "Complete at snapshot" : "Partial at snapshot: \(value["unknown_buckets"].display) unknown or stale buckets"
            }
            let now = Date().timeIntervalSince1970
            guard let status = value["status"].string, ["ready", "unavailable"].contains(status),
                  let observed = value["observed_at"].number, let expiry = value["expires_at"].number,
                  let start = value["window_start"].number, let end = value["window_end"].number,
                  observed <= now, start <= now else { return "Unknown" }
            return expiry <= now || end <= now ? "Stale" : "Current"
        }
        if field == "capacity" {
            if let explicit = value["capacity"].string { return explicit }
            if let complete = value["complete"].boolean {
                guard complete, let remaining = value["remaining"].number else { return "unknown" }
                return remaining == 0 ? "exhausted" : "available"
            }
            guard text("freshness") == "Current", let status = value["status"].string,
                  value["remaining"].number != nil else { return "unknown" }
            if status == "unavailable" { return "unavailable" }
            guard status == "ready" else { return "unknown" }
            return value["remaining"].number == 0 ? "exhausted" : "available"
        }
        if field == "remaining" {
            if let complete = value["complete"].boolean {
                guard complete else { return "Unknown" }
            } else {
                guard text("freshness") == "Current" else { return "Unknown" }
            }
            return value.at(field).display
        }
        if field.hasSuffix("_at"), let timestamp = value.at(field).number {
            return ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: timestamp))
        }
        if case .array(let elements) = value.at(field) {
            return elements.isEmpty ? "Unknown" : elements.map(\.display).joined(separator: ", ")
        }
        return value.at(field).display
    }
}
