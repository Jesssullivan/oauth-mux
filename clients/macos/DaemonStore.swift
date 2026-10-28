import AppKit
import Darwin
import Combine
import Foundation
import ServiceManagement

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
                  let remaining = value["remaining"].number else { return "unknown" }
            if remaining == 0 { return "exhausted" }
            if status == "unavailable" { return "unavailable" }
            return status == "ready" ? "available" : "unknown"
        }
        if field == "remaining", text("freshness") == "Unknown" { return "Unknown" }
        if field == "remaining", value["complete"].boolean == false,
           value["buckets"].number == 0 { return "Unknown" }
        if field.hasSuffix("_at"), let timestamp = value.at(field).number {
            return ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: timestamp))
        }
        if case .array(let elements) = value.at(field) {
            return elements.isEmpty ? "Unknown" : elements.map(\.display).joined(separator: ", ")
        }
        return value.at(field).display
    }
}

@MainActor
final class DaemonStore: ObservableObject {
    @Published private(set) var snapshot: JSONValue = .object([:])
    @Published private(set) var integrations: [StateRow] = []
    @Published private(set) var connected = false
    @Published private(set) var custodyAvailable = false
    @Published private(set) var snapshotCurrent = false
    @Published private(set) var custodyGuidance = "Credential custody has not been observed."
    @Published private(set) var reopeningCustody = false
    private var custodyControlVerified = false
    private var custodyHealthCurrent = false
    private var custodyReopenSupported = false
    private var custodyReopenEligible = false
    @Published private(set) var connectionMessage = "Connecting…"
    @Published private(set) var message = ""
    @Published private(set) var serviceStatus = "Not enabled"
    @Published private(set) var serviceRegistered = false
    @Published private(set) var serviceExternallyManaged = false
    @Published private(set) var serviceGuidance = ""
    @Published private(set) var readiness: [StateRow] = []
    @Published private(set) var readinessMessage = "Setup readiness is unverified."
    @Published private(set) var verificationOperationID: String?
    @Published private(set) var integrationMessage = ""
    @Published private(set) var nativeThreads: [StateRow] = []
    @Published private(set) var nativeDiscoveryMessage = "Discover the native application to inspect loaded threads and hook support."
    @Published private(set) var refreshing = false
    private let connection = DaemonConnection()
    private var refreshTask: Task<Void, Never>?
    private let service = SMAppService.agent(plistName: "ai.xoxd.omux.daemon.plist")

    init() {
        updateServiceStatus()
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    deinit { refreshTask?.cancel() }

    func rows(_ domain: String) -> [StateRow] {
        snapshot[domain].array.enumerated().map { index, value in
            StateRow(id: value["id"].string ?? "\(domain)-\(index)", value: value)
        }
    }

    var capacities: [StateRow] {
        let totals = rows("capacity").map { row -> StateRow in
            guard case .object(var fields) = row.value else { return row }
            fields["provider"] = .string(row.text("provider") + " (retained observation total)")
            return StateRow(id: row.id, value: .object(fields))
        }
        let observations = rows("observations").map { row -> StateRow in
            guard case .object(var fields) = row.value else { return row }
            fields["provider"] = .string(accountLabel(row.text("account_id")) + " (observation)")
            return StateRow(id: row.id, value: .object(fields))
        }
        return totals + observations
    }

    func accountLabel(_ accountID: String) -> String {
        guard let row = rows("accounts").first(where: { $0.id == accountID }) else { return accountID }
        let provider = row.value["identity"]["provider"].string ?? ""
        return row.text("label") + (provider.isEmpty ? "" : " (\(provider))")
    }

    var warmAlternatives: Bool { snapshot["policy"]["warm_alternatives"].boolean ?? true }
    var canMutate: Bool { connected && custodyControlVerified && custodyAvailable && snapshotCurrent && !reopeningCustody && uncertainOperations.isEmpty }
    var canReopenCustody: Bool {
        connected && custodyControlVerified && custodyHealthCurrent && custodyReopenSupported && custodyReopenEligible
            && !refreshing && !reopeningCustody
    }
    var canVerifySetup: Bool { canMutate && !refreshing && verificationOperationID == nil }

    func verifySetup() { action("setup.refresh") }

    func refresh() async {
        guard !refreshing && !reopeningCustody else { return }
        refreshing = true
        defer { refreshing = false; updateServiceStatus() }
        snapshotCurrent = false
        custodyAvailable = false
        custodyControlVerified = false
        custodyHealthCurrent = false
        custodyReopenSupported = false
        custodyReopenEligible = false
        connected = false
        connectionMessage = "Service connection is unverified."
        custodyGuidance = "Custody health is unverified. Refresh before requesting recovery; displayed account data may be stale."
        do {
            let handshake = try await connection.request("system.handshake")
            guard handshake["protocol_version"].number == 2,
                  handshake["service"].string == "omuxd",
                  handshake["channel"].string == "control" else { throw ControlError.invalidFrame }
            connected = true
            custodyControlVerified = true
            connectionMessage = "Connected; custody health is unverified"
            custodyReopenSupported = handshake["capabilities"]["credential_free_control"].boolean == true
                && handshake["capabilities"]["custody_reopen"].boolean == true
        } catch {
            connectionMessage = "The control connection could not be verified."
        }
        // Health and readiness remain independently visible when account data
        // cannot be read. Neither observation requests unlock or custody reopen.
        do {
            let health = try await connection.request("system.health")
            try applyCustodyHealth(health)
            connected = true
            connectionMessage = custodyAvailable ? "Connected" : "Connected; credential custody unavailable"
        } catch {
            custodyGuidance = "Custody health could not be verified. Refresh before requesting recovery; displayed account data may be stale."
        }
        do {
            let result = try await connection.request("setup.readiness")
            let report = try SetupReadinessReport.parse(result)
            readiness = report.findings.map { StateRow(id: $0["phase"].display, value: $0) }
            readinessMessage = report.ready
                ? "Operational readiness reported; seamless handoff still requires separate evidence."
                : "Setup has pending or unverified phases."
        } catch {
            readiness = []
            readinessMessage = "Shared setup readiness is unavailable; account data and custody may still be inspected separately."
        }
        guard custodyAvailable else { return }
        do {
            let value = try await connection.request("state.snapshot")
            guard case .object = value, value["custody_available"].boolean == true,
                  case .array(let accounts) = value["accounts"], accounts.allSatisfy(validRedactedAccount),
                  verificationInteger(value["revision"]) != nil else {
                throw ControlError.invalidFrame
            }
            snapshot = value
            snapshotCurrent = true
            await reconcileOperations()
        } catch {
            // A refused account snapshot does not erase the independently
            // acquired control health/readiness or turn retained rows into count0.
            connectionMessage = "Connected; account data could not be refreshed"
            return
        }
        do {
            let result = try await connection.request("integrations.status")
            let installed = result["installed"].array
            let rawRows = result["integrations"] == .null ? result["adapters"].array.map { adapter -> JSONValue in
                let id = adapter["id"].string ?? "unknown"
                let capabilities = adapter["capabilities"].array
                return .object([
                    "id": .string(id), "adapter": .string(id), "installed": .bool(installed.contains(.string(id))),
                    "stock_application_support": adapter["stock_application_support"],
                    "live_continuity": adapter["live_continuity"],
                    "capability": .string(capabilities.map { "\($0["name"].display) (mechanism: \($0["mechanism"].display); evidence: \($0["evidence"].display))" }.joined(separator: "; ")),
                    "limitation": .string(capabilities.map { "\($0["name"].display): \($0["limitation"].display)" }.joined(separator: "\n"))
                ])
            } : result["integrations"].array
            integrations = rawRows.enumerated().map { index, item in
                StateRow(id: item["id"].string ?? "integration-\(index)", value: item)
            }
            integrationMessage = "Mechanisms and evidence are independent; synthetic evidence is not live support."
        } catch {
            integrationMessage = "Integration status is unavailable. Displayed capabilities may be stale."
        }
    }

    private func validRedactedAccount(_ account: JSONValue) -> Bool {
        guard case .object = account,
              let id = account["id"].string, !id.isEmpty,
              let lifecycle = account["lifecycle"].string, ["active", "paused", "draining"].contains(lifecycle),
              case .object(let identity) = account["identity"],
              identity["provider"]?.string != nil, identity["verified"]?.boolean != nil,
              Set(identity.keys).isDisjoint(with: ["issuer", "subject", "tenant"]) else { return false }
        let evidence = account["evidence"]
        if evidence == .null { return true }
        guard case .object = evidence else { return false }
        return ["grant", "entitlement", "readiness"].allSatisfy {
            guard let state = evidence[$0].string else { return false }
            return ["unknown", "verified", "failed"].contains(state)
        }
    }

    private func applyCustodyHealth(_ health: JSONValue) throws {
        guard health["protocol_version"].number == 2,
              let available = health["custody_available"].boolean,
              let loaded = health["metadata_loaded"].boolean,
              health["live_handoff_proven"].boolean == false else { throw ControlError.invalidFrame }
        let status = health["status"].string
        if loaded {
            guard verificationInteger(health["account_count"]) != nil,
                  status == (available ? "ready" : "repair_required") else { throw ControlError.invalidFrame }
            custodyGuidance = available
                ? "Custody is loaded. Source connection, verified identity and usable authority remain separate requirements."
                : "The daemon reports a repair requirement. Retain the original installation and inspect its diagnostics; a vault unlock alone is not a repair."
        } else {
            guard !available, health["account_count"] == .null,
                  health["provider_access"].boolean == false else { throw ControlError.invalidFrame }
            let reason = health["custody_error"].string
            let action = health["recovery_action"].string
            if status == "vault_locked" {
                guard health["custody_error"] == .null || reason == "Locked",
                      action == "unlock_platform_vault_then_reopen_custody" else { throw ControlError.invalidFrame }
            } else {
                guard status == "vault_unavailable", let reason,
                      ["Missing", "InvalidKey", "Denied", "Cancelled", "Unavailable", "Conflict", "BackendFailure", "InvalidRoot"].contains(reason),
                      action == (["Missing", "InvalidKey"].contains(reason)
                        ? "restore_original_vault_key_then_reopen_custody" : "restore_platform_vault_access_then_reopen_custody") else {
                    throw ControlError.invalidFrame
                }
            }
            let fresh = health["custody_origin"].string == "fresh"
            if fresh {
                custodyGuidance = "First initialization is pending. Make the normal default Keychain available through macOS, then explicitly reopen custody. No existing account count has been loaded."
            } else if reason == "Missing" || reason == "InvalidKey" {
                custodyGuidance = "Restore access to the original Keychain wrapping key, then explicitly reopen custody. Retain the encrypted installation. If that key is permanently lost, separate fresh-custody enrollment is not implemented in these controls; never replace its key."
            } else if status == "vault_locked" {
                custodyGuidance = "Unlock the original default Keychain through macOS, then explicitly reopen custody. This retained diagnosis does not establish the current OS lock state; no account count has been loaded."
            } else {
                custodyGuidance = "Restore access to the normal default Keychain, including its daemon permissions, then explicitly reopen custody. The retained access diagnosis does not establish current OS readiness; no account count has been loaded."
            }
            custodyGuidance = "Retained custody diagnosis: \(reason ?? "Locked"). " + custodyGuidance
        }
        custodyAvailable = available
        custodyReopenEligible = !loaded
        custodyHealthCurrent = true
        if custodyReopenEligible && !custodyReopenSupported {
            custodyGuidance += " This service does not advertise supported custody reopen; a compatible service update is required."
        }
    }

    func reopenCustody() {
        guard canReopenCustody else { return }
        reopeningCustody = true
        snapshotCurrent = false
        custodyHealthCurrent = false
        Task {
            do {
                // Custody reopen is its existing empty-parameter operation,
                // not a revisioned account mutation or an OS unlock request.
                let result = try await connection.request("custody.reopen")
                guard case .object(let fields) = result,
                      Set(fields.keys) == Set(["reopened", "custody_available", "metadata_loaded", "account_count", "provider_request_initiated", "live_handoff_proven"]),
                      result["reopened"].boolean != nil,
                      result["custody_available"].boolean == true,
                      result["metadata_loaded"].boolean == true,
                      verificationInteger(result["account_count"]) != nil,
                      result["provider_request_initiated"].boolean == false,
                      result["live_handoff_proven"].boolean == false else { throw ControlError.invalidFrame }
                message = "Custody is loaded. Account metadata will refresh; this does not enroll a source or prove application handoff."
            } catch {
                // No automatic replay. A new health read is required before
                // the user can explicitly retry, including after a lost reply.
                message = "Custody reopen was refused or its result could not be verified. Inspect refreshed health and normal Keychain access before explicitly retrying."
            }
            reopeningCustody = false
            await refresh()
        }
    }

    private var uncertainOperations: [String: String] = [:]
    private var reconcilingOperations: Set<String> = []

    private func reconcileOperations() async {
        for id in Array(uncertainOperations.keys) {
            guard !reconcilingOperations.contains(id), let originalError = uncertainOperations[id] else { continue }
            reconcilingOperations.insert(id)
            defer { reconcilingOperations.remove(id) }
            do {
                let result = try await connection.request("operation.status", params: ["operation_id": .string(id)])
                if result["status"].string == "completed", result["operation_id"].string == id, case .object = result["result"] {
                    if verificationOperationID == id {
                        let terminal = result["result"]
                        guard validVerificationTerminal(terminal, operationID: id) else { throw ControlError.invalidFrame }
                        verificationOperationID = nil
                        uncertainOperations.removeValue(forKey: id)
                        message = terminal["outcome"].string == "verification_completed"
                            ? "Local setup verification ended. Review each readiness phase; this does not install, activate, enroll or prove native handoff."
                            : "Setup verification safely refused: " + terminal["refusal"].display
                        continue
                    }
                    uncertainOperations.removeValue(forKey: id)
                    message = originalError + "\nThe previous action outcome was recovered; account state will refresh."
                } else {
                    message = originalError + "\nThe action outcome remains unresolved. Operation: " + id
                }
            } catch {
                if let failure = error as? ControlError, case .declined(let reason) = failure, reason == "UnknownOperation" {
                    if verificationOperationID == id {
                        // Absence after reconnect may name another daemon generation;
                        // it cannot prove this verification was never admitted.
                        message = originalError + "\nVerification outcome is unknown. Retaining operation: " + id
                        continue
                    }
                    // The same installation never retires durable operation IDs.
                    // An authoritative absence confirms preflight refusal or rollback.
                    uncertainOperations.removeValue(forKey: id)
                    message = originalError + "\nNo committed operation was found; another action may be requested."
                } else {
                    message = originalError + "\nThe action outcome could not be resolved. Operation: " + id
                }
            }
        }
    }

    func action(_ method: String, params: [String: JSONValue] = [:]) {
        guard connected else { message = "The service is disconnected. Reconnect before requesting an action."; return }
        let verification = method == "setup.refresh"
        guard verification ? canVerifySetup : canMutate else { message = "Current account data and credential custody are required before requesting this action."; return }
        guard uncertainOperations.isEmpty else { message = "A previous action has an unknown outcome. Refresh to reconcile it."; return }
        let nativeOperation = method == "integrations.attach" || method == "integrations.detach"
            || (method == "integrations.remove" && (params["adapter"]?.string ?? "codex") == "codex")
        let operationID = nativeOperation
            ? (UUID().uuidString + UUID().uuidString).replacingOccurrences(of: "-", with: "").lowercased()
            : UUID().uuidString
        var mutationParams = params
        mutationParams["operation_id"] = .string(operationID)
        mutationParams["expected_revision"] = snapshot["revision"]
        if verification {
            verificationOperationID = operationID
            uncertainOperations[operationID] = "Setup verification is pending. Operation: " + operationID
            message = uncertainOperations[operationID] ?? "Setup verification is pending."
        }
        Task {
            do {
                let result = try await connection.request(method, params: mutationParams)
                if verification {
                    // Acknowledgement is not completion. Resolve this exact ID;
                    // periodic refresh only reads status and never starts work.
                    await reconcileOperations()
                    await refresh()
                    return
                }
                if method == "integrations.remove",
                   result["removed"].boolean == false || result["pending_safe_detach"].boolean == true {
                    let reason: String
                    switch result["reason"].string {
                    case "NativeRequestsPending": reason = "Accepted native work is still pending."
                    case "NativeCustodyPending": reason = "Safe native detachment is still pending."
                    default: reason = "Safe native detachment has not been verified."
                    }
                    message = "Integration removal did not complete. " + reason
                        + " Native application history stays in place. Refresh status before explicitly requesting removal again."
                    await refresh()
                    return
                }
                message = result["message"].string ?? "Action accepted; account state will refresh."
                if let link = result["authorization_url"].string,
                   let url = URL(string: link), url.scheme == "https", url.host != nil {
                    NSWorkspace.shared.open(url)
                }
                await refresh()
            } catch {
                message = error.localizedDescription
                if let failure = error as? ControlError {
                    switch failure {
                    case .unknownOutcome, .mutationDeclined:
                        // Retain the identity before awaiting the outcome query.
                        // A daemon error after external I/O can be indeterminate.
                        uncertainOperations[operationID] = error.localizedDescription
                        await reconcileOperations()
                    case .unavailable, .peerMismatch, .invalidFrame, .incompatibleVersion, .timedOut, .declined:
                        if verification {
                            // Even preflight-looking failures are not an admission
                            // receipt. Preserve identity until an exact terminal result.
                            uncertainOperations[operationID] = error.localizedDescription
                            await reconcileOperations()
                        }
                        break
                    }
                }
            }
        }
    }

    private func validVerificationTerminal(_ result: JSONValue, operationID: String) -> Bool {
        guard case .object(let fields) = result,
              Set(fields.keys) == Set(["schema_version", "operation_id", "generation", "observed_at", "outcome", "refusal", "phases", "elapsed_ns", "timing_scope"]),
              verificationInteger(result["schema_version"]) == 1, result["operation_id"].string == operationID,
              let generation = verificationInteger(result["generation"]),
              let observed = verificationInteger(result["observed_at"]), observed <= UInt64(Int64.max),
              result["timing_scope"].string == "admission_to_terminal_before_commit_process_local",
              result["phases"].array.count == 7 else { return false }
        let unknownReasons: Set<String> = ["observation_unknown", "observation_stale", "evidence_unobserved", "synthetic_only", "native_evidence_missing", "channel_unknown"]
        let actionReasons: Set<String> = ["channel_mismatch", "missing", "pending", "incompatible", "vault_locked", "vault_key_lost", "vault_key_unavailable", "vault_access_denied", "vault_unavailable", "authority_expired", "browser_required", "native_unsupported"]
        switch result["outcome"].string {
        case "verification_completed":
            guard generation > 0, result["refusal"] == .null else { return false }
            if result["elapsed_ns"] != .null {
                guard verificationInteger(result["elapsed_ns"]) != nil else { return false }
            }
            return result["phases"].array.allSatisfy { phase in
                guard validVerificationPhase(phase), let reason = phase["reason"].string else { return false }
                let expected = reason == "ready" ? "verified_ready"
                    : unknownReasons.contains(reason) ? "unknown"
                    : actionReasons.contains(reason) ? "action_required" : ""
                return !expected.isEmpty && phase["outcome"].string == expected
            }
        case "safe_refusal":
            return ["busy", "installation_selection_required", "collection_timed_out"].contains(result["refusal"].string ?? "")
                && result["elapsed_ns"] == .null
                && result["phases"].array.allSatisfy {
                    validVerificationPhase($0) && $0["outcome"].string == "unknown" && $0["reason"].string == "observation_unknown"
                }
        default: return false
        }
    }

    private func verificationInteger(_ value: JSONValue) -> UInt64? {
        switch value {
        case .integer(let exact): return exact
        case .number(let number):
            // Doubles beyond the safe integer range cannot establish exact
            // authority. Wide wire integers retain their UInt64 representation.
            guard number.isFinite, number >= 0, number <= 9_007_199_254_740_991,
                  number.rounded() == number else { return nil }
            return UInt64(number)
        default: return nil
        }
    }

    private func validVerificationPhase(_ value: JSONValue) -> Bool {
        guard case .object(let fields) = value else { return false }
        return Set(fields.keys) == Set(["outcome", "reason"])
    }

    func setWarmAlternatives(_ enabled: Bool) {
        action("policy.set", params: ["sticky_routes": .bool(true), "warm_alternatives": .bool(enabled)])
    }

    func discoverNative() {
        guard connected else { nativeDiscoveryMessage = "Reconnect before native discovery."; return }
        nativeThreads = []
        Task {
            do {
                let result = try await connection.request("integrations.discover", params:
                    ["adapter": .string("codex")])
                guard case .array(let owners) = result["owners"], owners.count <= 256 else {
                    throw ControlError.invalidFrame
                }
                var discovered: [StateRow] = []
                var identities: Set<String> = []
                for owner in owners {
                    guard nativeHex(owner["owner_id"]), nativeHex(owner["process_nonce"]),
                          nativeGeneration(owner["endpoint_generation"]),
                          let endpoint = owner["owner_endpoint"].string, endpoint.hasPrefix("/"),
                          endpoint.utf8.count <= 107, !endpoint.utf8.contains(0),
                          let version = owner["native_version"].string, !version.isEmpty, version.utf8.count <= 256,
                          owner["support"].string != nil,
                          case .array(let threads) = owner["threads"] else { throw ControlError.invalidFrame }
                    for thread in threads {
                        guard case .object(var fields) = thread,
                              let id = thread["thread_id"].string, !id.isEmpty, id.utf8.count <= 256,
                              id.utf8.allSatisfy({ $0 >= 32 }),
                              nativeGeneration(thread["thread_instance_generation"]),
                              nativeGeneration(thread["attachment_generation"]), discovered.count < 1024 else {
                            throw ControlError.invalidFrame
                        }
                        for field in ["owner_id", "process_nonce", "endpoint_generation", "owner_endpoint"] {
                            fields[field] = owner[field]
                        }
                        fields["version"] = owner["native_version"]
                        fields["support"] = owner["support"]
                        let tuple = [owner["owner_id"], owner["process_nonce"], owner["endpoint_generation"],
                                     thread["thread_instance_generation"], thread["attachment_generation"], .string(id)]
                        let key = String(decoding: try JSONEncoder().encode(tuple), as: UTF8.self)
                        guard identities.insert(key).inserted else { throw ControlError.invalidFrame }
                        fields["id"] = .string(key)
                        let row = StateRow(id: key, value: .object(fields))
                        if thread["native_ref"] != .null && !nativeReference(thread["native_ref"], row: row.value) {
                            throw ControlError.invalidFrame
                        }
                        discovered.append(row)
                    }
                }
                nativeThreads = discovered
                nativeDiscoveryMessage = "Hook compatibility is experimental; live continuity remains unproved. Processes: \(owners.count). Loaded threads: \(nativeThreads.count)."
            } catch { nativeDiscoveryMessage = "Native discovery failed: \(error.localizedDescription)" }
        }
    }

    func nativeAction(_ method: String, threadID: String) {
        guard let row = nativeThreads.first(where: { $0.id == threadID }),
              row.value["support"].string == "compatible_hook" else {
            message = "Discover a compatible native process and select its thread first."; return
        }
        var params: [String: JSONValue] = ["adapter": .string("codex"), "thread_id": row.value["thread_id"]]
        for field in ["owner_endpoint", "owner_id", "process_nonce", "endpoint_generation", "thread_instance_generation"] {
            params[field] = row.value[field]
        }
        if method == "integrations.detach" {
            guard nativeReference(row.value["native_ref"], row: row.value) else {
                message = "This thread has no verified committed attachment to detach. Discover again after attachment."; return
            }
            params["native_ref"] = row.value["native_ref"]
        }
        action(method, params: params)
    }

    func canActOnNative(_ threadID: String?, detaching: Bool = false) -> Bool {
        guard canMutate, let threadID else { return false }
        return nativeThreads.contains { row in
            row.id == threadID && row.value["support"].string == "compatible_hook"
                && (!detaching || nativeReference(row.value["native_ref"], row: row.value))
        }
    }

    private func nativeHex(_ value: JSONValue) -> Bool {
        guard let text = value.string, text.utf8.count == 64 else { return false }
        return text != String(repeating: "0", count: 64)
            && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private func nativeGeneration(_ value: JSONValue) -> Bool {
        guard let text = value.string, !text.isEmpty, text.utf8.count <= 20,
              text.utf8.first != 48, text.utf8.allSatisfy({ (48...57).contains($0) }),
              let generation = UInt64(text) else { return false }
        return generation != 0
    }

    private func nativeReference(_ value: JSONValue, row: JSONValue) -> Bool {
        guard case .object = value, value["owner_id"] == row["owner_id"] else { return false }
        return ["adapter_epoch", "endpoint_generation", "thread_instance_generation", "attachment_generation"]
            .allSatisfy { nativeGeneration(value[$0]) }
            && value["endpoint_generation"] == row["endpoint_generation"]
            && value["thread_instance_generation"] == row["thread_instance_generation"]
            && value["attachment_generation"] == row["attachment_generation"]
    }

    func integrationPath(_ adapter: String) -> String {
        let environment = ProcessInfo.processInfo.environment
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        switch adapter {
        case "git": return environment["GIT_CONFIG_GLOBAL"] ?? home + "/.gitconfig"
        case "codex": return (environment["CODEX_HOME"] ?? home + "/.codex") + "/config.toml"
        case "claude": return (environment["CLAUDE_CONFIG_DIR"] ?? home + "/.claude") + "/settings.json"
        default: return ""
        }
    }

    func setServiceEnabled(_ enabled: Bool) {
        updateServiceStatus()
        guard !serviceExternallyManaged else {
            message = serviceGuidance
            return
        }
        do {
            if enabled { try service.register() }
            else { try service.unregister() }
            updateServiceStatus()
            Task { await refresh() }
        } catch { message = error.localizedDescription }
    }

    func updateServiceStatus() {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        // A fleet launch agent and the bundled SMAppService must never compete.
        // Legacy unqualified definitions cannot establish the selected instance;
        // their presence conservatively blocks a second login service. Existing
        // files are reported, never renamed, removed or treated as active proof.
        let externalLabels = [RuntimePaths.serviceLabel, "dev.xoxd.omux", "ai.xoxd.omux.daemon"]
        var hasExternalDefinition = false
        for label in externalLabels {
            var metadata = stat()
            let path = home + "/Library/LaunchAgents/" + label + ".plist"
            let (result, inspectionError) = path.withCString { pointer in
                let result = lstat(pointer, &metadata)
                return (result, errno)
            }
            if result == 0 {
                hasExternalDefinition = true
                break
            }
            guard inspectionError == ENOENT else {
                serviceExternallyManaged = true
                serviceRegistered = false
                serviceStatus = "External service ownership is unverified"
                serviceGuidance = "Omux could not inspect existing login-service definitions. Restore access or review the deployment configuration before enabling the bundled service."
                return
            }
        }
        serviceExternallyManaged = hasExternalDefinition || RuntimePaths.isDevelopment
            || ProcessInfo.processInfo.environment["OMUX_SOCKET"] != nil
        if serviceExternallyManaged {
            serviceRegistered = connected
            serviceStatus = hasExternalDefinition ? "External launch agent configured; activation unverified" : "Selected instance is externally managed"
            serviceGuidance = "Update the selected instance's package, service and browser registration through its declarative deployment configuration, then activate that generation and reconnect. These controls do not install a second login service. Darwin Home Manager activation remains unproved."
            return
        }
        serviceGuidance = "Standalone app installation uses macOS Login Items. Fleet-managed installations must activate their declarative service instead."
        serviceRegistered = service.status == .enabled || service.status == .requiresApproval
        switch service.status {
        case .enabled: serviceStatus = "Enabled"
        case .requiresApproval: serviceStatus = "Approval required in System Settings"
        case .notRegistered: serviceStatus = "Not enabled"
        case .notFound: serviceStatus = "Service helper is missing from this app bundle"
        @unknown default: serviceStatus = "Unknown"
        }
    }

    func openServiceSettings() { SMAppService.openSystemSettingsLoginItems() }
}
