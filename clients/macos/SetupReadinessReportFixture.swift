import Foundation

/// Runs the production parser over redacted wire fixtures. No daemon, vault,
/// service, provider or native application work is performed.
@main
struct SetupReadinessReportFixture {
    enum Failure: Error { case acceptedInvalid(String), rejectedValid(String), wrongProjection }
    static let phases = ["artifact", "service", "vault", "source", "identity", "grant", "native"]

    static func wire(_ allReady: Bool) -> [String: JSONValue] {
        ["schema_version": .integer(1), "ready": .bool(allReady), "seamless_handoff_proven": .bool(false),
         "findings": .array(phases.map { phase in
             let ready = allReady || phase != "native"
             return .object(["phase": .string(phase), "reason": .string(ready ? "ready" : "native_evidence_missing"),
                             "action": .string(ready ? "none" : "verify_native_capability")])
         })]
    }

    static func parseWire(_ fields: [String: JSONValue]) throws -> SetupReadinessReport {
        // Exercise the actual JSON decoding boundary, including boolean types.
        let bytes = try JSONEncoder().encode(JSONValue.object(fields))
        return try SetupReadinessReport.parse(JSONDecoder().decode(JSONValue.self, from: bytes))
    }

    static func rejects(_ fields: [String: JSONValue], _ name: String) throws {
        do { _ = try parseWire(fields) }
        catch SetupReadinessReport.InvalidReport.unsupported { return }
        throw Failure.acceptedInvalid(name)
    }

    static func accountWire() -> [String: JSONValue] {
        ["id": .string("opaque-account"), "label": .string("Fixture account"), "account_type": .string("fixture"),
         "lifecycle": .string("active"), "source_ids": .array([.string("opaque-source")]),
         "identity": .object(["provider": .string("github"), "verified": .bool(true)])]
    }

    static func parseAccount(_ value: JSONValue) throws -> RedactedAccount {
        let bytes = try JSONEncoder().encode(value)
        return try RedactedAccount.parse(JSONDecoder().decode(JSONValue.self, from: bytes))
    }

    static func rejectsAccount(_ value: JSONValue, _ name: String) throws {
        do { _ = try parseAccount(value) }
        catch RedactedAccount.InvalidAccount.unsupported { return }
        throw Failure.acceptedInvalid(name)
    }

    static func redactedStateFixtures() throws {
        var legacyFields = accountWire()
        _ = try parseAccount(.object(legacyFields))
        let evidence: JSONValue = .object(["grant": .string("unknown"), "entitlement": .string("unknown"), "readiness": .string("unknown")])
        legacyFields["evidence"] = evidence
        _ = try parseAccount(.object(legacyFields))
        var nullEvidence = accountWire()
        nullEvidence["evidence"] = .null
        try rejectsAccount(.object(nullEvidence), "explicit null evidence is not the legacy absent shape")
        var rootEvidence = accountWire()
        rootEvidence["evidence"] = evidence
        rootEvidence["grant"] = .string("verified")
        try rejectsAccount(.object(rootEvidence), "evidence fields are not accepted at account level")
        var unexpected = accountWire()
        unexpected["unexpected"] = .bool(true)
        try rejectsAccount(.object(unexpected), "unknown account field")

        for level in ["account", "identity", "evidence"] {
            for field in ["access_token", "refresh_token", "cookie", "cookies", "password", "otp", "issuer", "subject", "tenant"] {
                var fields = accountWire()
                fields["evidence"] = evidence
                switch level {
                case "account": fields[field] = .string("fixture-private-value")
                case "identity":
                    guard case .object(var identity) = fields["identity"] else { throw Failure.wrongProjection }
                    identity[field] = .string("fixture-private-value")
                    fields["identity"] = .object(identity)
                default:
                    guard case .object(var evidenceFields) = fields["evidence"] else { throw Failure.wrongProjection }
                    evidenceFields[field] = .string("fixture-private-value")
                    fields["evidence"] = .object(evidenceFields)
                }
                try rejectsAccount(.object(fields), "\(level) rejects \(field)")
            }
        }

        let now = Date().timeIntervalSince1970
        let resource: JSONValue = .object(["kind": .string("api-calls"), "target": .string("core"), "unit": .string("calls"), "scope": .string("github:rest:core")])
        func observation(_ status: String, _ remaining: Double, _ expiry: Double) -> JSONValue {
            .object(["account_id": .string("opaque-account"), "resource": resource, "remaining": .number(remaining),
                     "status": .string(status), "observed_at": .number(now - 10), "expires_at": .number(now + expiry),
                     "window_start": .number(now - 3600), "window_end": .number(now + 3600), "provenance": .string("fixture")])
        }
        let unavailable = StateRow(id: "unavailable", value: observation("unavailable", 0, 3600))
        guard unavailable.text("freshness") == "Current", unavailable.text("remaining") == "0",
              unavailable.text("capacity") == "unavailable" else { throw Failure.wrongProjection }
        let exhausted = StateRow(id: "exhausted", value: observation("ready", 0, 3600))
        guard exhausted.text("remaining") == "0", exhausted.text("capacity") == "exhausted" else { throw Failure.wrongProjection }
        let unknown = StateRow(id: "unknown", value: observation("unknown", 0, 3600))
        guard unknown.text("remaining") == "Unknown", unknown.text("capacity") == "unknown" else { throw Failure.wrongProjection }
        let stale = StateRow(id: "stale", value: observation("ready", 42, -1))
        guard stale.text("freshness") == "Stale", stale.text("remaining") == "Unknown",
              stale.text("capacity") == "unknown" else { throw Failure.wrongProjection }

        let partial = StateRow(id: "partial", value: .object(["complete": .bool(false), "remaining": .number(42),
            "buckets": .integer(1), "unknown_buckets": .integer(1)]))
        guard partial.text("remaining") == "Unknown", partial.text("capacity") == "unknown" else { throw Failure.wrongProjection }
        let complete = StateRow(id: "complete", value: .object(["complete": .bool(true), "remaining": .number(0),
            "buckets": .integer(1), "unknown_buckets": .integer(0)]))
        guard complete.text("remaining") == "0", complete.text("capacity") == "exhausted" else { throw Failure.wrongProjection }
    }

    static func main() throws {
        let pending = try parseWire(wire(false))
        let ready = try parseWire(wire(true))
        guard !pending.ready, ready.ready, pending.findings.count == 7,
              pending.findings.last?["action"].string == "verify_native_capability" else { throw Failure.wrongProjection }
        // Order is not authority: preserve a valid daemon order for display.
        var reordered = wire(false)
        reordered["findings"] = .array(Array(reordered["findings"]!.array.reversed()))
        guard try parseWire(reordered).findings.first?["phase"].string == "native" else { throw Failure.wrongProjection }
        var absent = wire(false); var absentFindings = absent["findings"]!.array
        absentFindings[6] = .object(["phase": .string("native"), "reason": .string("missing"), "action": .string("install_native_adapter")])
        absent["findings"] = .array(absentFindings)
        let missing = try parseWire(absent)
        guard !missing.ready, missing.findings.last?["action"].string == "install_native_adapter",
              pending.findings.last?["reason"].string == "native_evidence_missing" else { throw Failure.wrongProjection }

        for allReady in [false, true] {
            var contradictory = wire(allReady)
            contradictory["ready"] = .bool(!allReady)
            try rejects(contradictory, "aggregate contradicts phases")
        }
        for key in ["ready", "seamless_handoff_proven", "schema_version", "findings"] {
            var missing = wire(false); missing.removeValue(forKey: key)
            try rejects(missing, "missing " + key)
        }
        for bad in [JSONValue.string("false"), .integer(0), .null, .bool(true)] {
            var promoted = wire(false); promoted["seamless_handoff_proven"] = bad
            try rejects(promoted, "invalid seamless proof")
        }
        for bad in [JSONValue.string("false"), .integer(0), .null] {
            var malformed = wire(false); malformed["ready"] = bad
            try rejects(malformed, "nonboolean aggregate")
        }
        for count in [6, 8] {
            var malformed = wire(false); var findings = malformed["findings"]!.array
            if count == 6 { findings.removeLast() } else { findings.append(findings[0]) }
            malformed["findings"] = .array(findings)
            try rejects(malformed, "wrong phase count")
        }
        for key in ["phase", "reason", "action"] {
            for bad in [JSONValue.null, .integer(0), .string("")] {
                var malformed = wire(false); var findings = malformed["findings"]!.array
                guard case .object(var finding) = findings[0] else { throw Failure.wrongProjection }
                finding[key] = bad; findings[0] = .object(finding); malformed["findings"] = .array(findings)
                try rejects(malformed, "invalid finding " + key)
            }
        }
        for phase in ["service", "unsupported_phase"] {
            var malformed = wire(false); var findings = malformed["findings"]!.array
            guard case .object(var finding) = findings[0] else { throw Failure.wrongProjection }
            finding["phase"] = .string(phase); findings[0] = .object(finding); malformed["findings"] = .array(findings)
            try rejects(malformed, "duplicate or unknown phase")
        }
        var unknown = wire(false); var findings = unknown["findings"]!.array
        guard case .object(var native) = findings[6] else { throw Failure.wrongProjection }
        native["reason"] = .string("future_nonready_reason"); native["action"] = .string("future_action")
        findings[6] = .object(native); unknown["findings"] = .array(findings)
        let future = try parseWire(unknown)
        guard !future.ready else { throw Failure.rejectedValid("unknown nonready finding") }
        try redactedStateFixtures()
        print("OMUX_SETUP_READINESS_FIXTURE_OK")
    }
}
