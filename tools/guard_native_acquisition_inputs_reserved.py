"""Finite offline metadata/SDK admissions; genuine input proofs remain mandatory."""
import re
import guard_native_seed_plan_reserved as kernel

SDK_CARRIER_SEAL = "native-sdk-carrier-seal-reserved"
SDK_CARRIER_METADATA = "native-sdk-carrier-metadata-reserved"
CARRIER_SDK = "native-sdk-carrier-sdk-export-reserved"
CARRIER_PLAN = "native-sdk-carrier-plan-reserved"
CARRIER_QUERY = "native-sdk-carrier-query-reserved"
CARRIER_COMPILE = "native-sdk-carrier-compilation-reserved"
CARRIER_PACKAGE = "native-sdk-carrier-package-reserved"
CARRIER_MODELS = "native-sdk-carrier-route-models-reserved"
MODEL = "native-acquisition-inputs-models-reserved"
BINDING = "native-acquisition-binding-reserved"
METADATA = "native-acquisition-metadata-reserved"
SDK = "native-acquisition-sdk-reserved"
PLAN = "native-acquisition-plan-reserved"
QUERY = "native-acquisition-query-reserved"
COMPILE = "native-acquisition-compilation-reserved"
RUNTIME = "native-acquisition-runtime-qualification-reserved"
PACKAGE = "native-acquisition-package-reserved"
PACKAGE_MODELS = "native-acquisition-package-models-reserved"
BRIDGE = "native-acquisition-bridge-material-reserved"
BRIDGE_MODELS = "native-acquisition-bridge-models-reserved"
CARRIER_ORDINARY = "native-sdk-carrier-ordinary-tui-reserved"
ORDINARY = "native-acquisition-ordinary-tui-reserved"
ORDINARY_MODELS = "native-acquisition-ordinary-models-reserved"
COHORTS = {
    SDK_CARRIER_SEAL: ("//tools:codex_native_sdk_carrier_seal_producer",),
    SDK_CARRIER_METADATA: ("//tools:codex_native_carrier_metadata_producer",),
    CARRIER_SDK: ("//tools:codex_native_carrier_sdk_export_producer",),
    CARRIER_PLAN: ("//tools:codex_native_carrier_plan_producer",),
    CARRIER_QUERY: ("//tools:codex_native_carrier_query_producer",),
    CARRIER_COMPILE: ("//tools:codex_native_carrier_compilation_producer",),
    CARRIER_PACKAGE: ("//tools:codex_native_carrier_runtime_package",),
    CARRIER_MODELS: ("//tools:guard_native_acquisition_inputs_reserved_test",
        "//tools:codex_native_carrier_material_test",
        "//tools:codex_native_carrier_material_declaration_test",
        "//tools:codex_native_carrier_downstream_test",
        "//tools:codex_native_acquisition_metadata_source_closure_test", "//:docs_check"),
    CARRIER_ORDINARY: ("//delivery:installed_carrier_native_tui_test",),
    ORDINARY: ("//delivery:installed_direct_native_tui_test",),
    ORDINARY_MODELS: ("//tools:guard_native_acquisition_inputs_reserved_test",
        "//delivery:direct_native_tui_contract_test", "//delivery:fresh_native_tui_contract_test", "//:docs_check"),
    PACKAGE_MODELS: ("//tools:guard_native_acquisition_inputs_reserved_test",
        "//tools:codex_fresh_native_receipt_scope_test", "//:docs_check"),
    BRIDGE: ("//tools:codex_native_acquisition_bridge_material_producer",),
    BRIDGE_MODELS: ("//tools:guard_native_acquisition_inputs_reserved_test",
        "//tools:codex_native_acquisition_bridge_material_test",
        "//tools:codex_native_acquisition_runtime_qualification_test", "//:docs_check"),
    MODEL: ("//tools:guard_native_acquisition_inputs_reserved_test",
            "//tools:codex_native_acquisition_metadata_sdk_test",
            "//tools:codex_native_acquisition_compilation_test",
            "//tools:codex_native_acquisition_preflight_test",
            "//tools:codex_native_acquisition_material_test",
            "//tools:codex_native_acquisition_runtime_qualification_test",
            "//tools:codex_protocol_history_query_tools_test",
            "//tools:codex_query_registration_test", "//:docs_check"),
    BINDING: ("//tools:codex_native_acquisition_binding_producer",),
    METADATA: ("//tools:codex_native_acquisition_metadata_producer",),
    SDK: ("//tools:codex_native_acquisition_sdk_export_producer",),
    PLAN: ("//tools:codex_native_acquisition_plan_producer",),
    QUERY: ("//tools:codex_native_acquisition_query_producer",),
    COMPILE: ("//tools:codex_native_acquisition_compilation_producer",),
    RUNTIME: ("//tools:codex_native_acquisition_runtime_qualification_producer",),
    PACKAGE: ("//tools:codex_native_acquisition_runtime_package",),
}
PROFILES = tuple(COHORTS)
MEMORY, TASKS, CPU = kernel.MEMORY, kernel.TASKS, kernel.CPU
monitor = kernel.monitor
cleanup_retained = kernel.cleanup_retained
release_worker = kernel.release_worker
properties = kernel.properties
SEAL_GUARD_SECONDS = 3660
SEAL_WORK_SECONDS = 3600
SEAL_CLEANUP_SECONDS = SEAL_GUARD_SECONDS - SEAL_WORK_SECONDS


def require(value):
    if value is not True:
        raise ValueError("native-acquisition-inputs-reservation-refused")


def envelope(entry, deadline, profile):
    if profile != SDK_CARRIER_SEAL:
        return kernel.envelope(entry, deadline)
    require(type(entry) is int and type(deadline) is int and entry > 0
        and deadline - entry == SEAL_GUARD_SECONDS * 10**9)
    return deadline - SEAL_CLEANUP_SECONDS * 10**9


def remaining(entry, deadline, *, cleanup=False, profile=None):
    if profile != SDK_CARRIER_SEAL:
        return kernel.remaining(entry, deadline, cleanup=cleanup)
    require(type(cleanup) is bool)
    work = envelope(entry, deadline, profile)
    bound = deadline if cleanup else work
    now = kernel.time.monotonic_ns()
    require(now >= entry)
    left = bound - now
    require(left > 0)
    return left / 10**9


class _ProfileWitnessClock:
    def remaining(self, *, cleanup=False):
        return remaining(self.entry, self.deadline, cleanup=cleanup, profile=self.profile)


class Witness(_ProfileWitnessClock, kernel.Witness):
    def __init__(self, entry, deadline, *, profile=None):
        self.profile = profile
        super().__init__(entry, deadline)


class WorkloadWitness(_ProfileWitnessClock, kernel.WorkloadWitness):
    def __init__(self, profile, entry, deadline, pin, actual, original_pid, original_ticks):
        self.profile = profile
        super().__init__(profile, entry, deadline, pin, actual, original_pid, original_ticks)


def runtime_seconds(entry, deadline):
    # The measured 5GB seal needs an hour; retain a separate cleanup minute.
    return min(SEAL_GUARD_SECONDS,
        int(remaining(entry, deadline, cleanup=True, profile=SDK_CARRIER_SEAL)))


def verify_runtime(value, seconds):
    require(type(value) is str and len(value) <= 64
        and type(seconds) is int and 1 <= seconds <= SEAL_GUARD_SECONDS)
    matches = list(re.finditer(r'([0-9]+(?:\.[0-9]{1,6})?)(us|ms|s|min|h)', value))
    require(matches and ''.join(match.group(0) for match in matches) == value.replace(' ', ''))
    scales = {'us': 1, 'ms': 1000, 's': 1000000, 'min': 60000000, 'h': 3600000000}
    total = sum(int(float(match.group(1)) * scales[match.group(2)]) for match in matches)
    require(0 < total <= seconds * 1000000)
    return total


def selected(profile, arguments):
    require(profile in COHORTS and arguments == ["test", *COHORTS[profile]])
    return {"PrivateNetwork": "yes"}


def request(args, arguments):
    if args.profile not in PROFILES:
        return False
    selected(args.profile, arguments)
    allowed = {"profile", "manager", "arguments", "python", "systemd_run", "systemctl", "bazel",
        "closure", "bootstrap_closure", "zig_sdk", "java_home", "source_commit", "source_dirty",
        "state_dir", "initialize_state_dir", "coordination_dir", "become_file",
        "reuse_owned_cache", "repository_cache", "nixpkgs_source"}
    require(args.manager == "system" and args.reuse_owned_cache is False
        and not any(value for name, value in vars(args).items() if name not in allowed)
        and type(args.source_commit) is str and re.fullmatch(r"[0-9a-f]{40}", args.source_commit) is not None
        and args.source_dirty == "false")
    from guard_resident_enrollment_profile import repository_inputs
    repository_inputs(args.repository_cache, args.nixpkgs_source)
    return True


def command(builder, bazel, run, arguments, profile, entry, deadline, **kwargs):
    selected(profile, arguments)
    remaining(entry, deadline, profile=profile)
    from guard_resident_enrollment_profile import repository_inputs
    repository_inputs(kwargs.get("repository_cache"), kwargs.get("nixpkgs_source"))
    require(kwargs.get("output_base") is None)
    result = builder(bazel, run, arguments, profile="standard", **kwargs)
    index = result.index("test") + 1
    result[index:index] = ["--repository_disable_download", "--repo_contents_cache="]
    if profile in (PACKAGE,CARRIER_PACKAGE):
        result[index:index] = ["--test_env=OMUX_NATIVE_PACKAGE_MODE=" + PACKAGE,
            "--test_env=OMUX_NATIVE_PACKAGE_ENTRY_NS=" + str(entry),
            "--test_env=OMUX_NATIVE_PACKAGE_DEADLINE_NS=" + str(deadline)]
    if profile == RUNTIME:
        result[index:index] = ["--test_env=OMUX_NATIVE_RUNTIME_MODE=" + RUNTIME,
            "--test_env=OMUX_NATIVE_RUNTIME_ENTRY_NS=" + str(entry),
            "--test_env=OMUX_NATIVE_RUNTIME_DEADLINE_NS=" + str(deadline)]
    if profile in (ORDINARY,CARRIER_ORDINARY):
        result[index:index] = ["--test_env=OMUX_NATIVE_ORDINARY_MODE=" + ORDINARY,
            "--test_env=OMUX_NATIVE_ORDINARY_ENTRY_NS=" + str(entry),
            "--test_env=OMUX_NATIVE_ORDINARY_DEADLINE_NS=" + str(deadline)]
    if profile == CARRIER_ORDINARY:
        result[index:index] = ["--repo_env=OMUX_NATIVE_ORDINARY_MODE=" + ORDINARY,
            "--repo_env=OMUX_NATIVE_ORDINARY_ENTRY_NS=" + str(entry),
            "--repo_env=OMUX_NATIVE_ORDINARY_DEADLINE_NS=" + str(deadline)]
    if profile == BRIDGE:
        from execution_guard import graph_digest
        from pathlib import Path
        result[index:index] = ["--test_env=OMUX_NATIVE_BRIDGE_MODE=" + BRIDGE,
            "--test_env=OMUX_NATIVE_BRIDGE_ENTRY_NS=" + str(entry),
            "--test_env=OMUX_NATIVE_BRIDGE_DEADLINE_NS=" + str(deadline),
            "--test_env=OMUX_NATIVE_BRIDGE_SOURCE_COMMIT=" + kwargs["source_commit"],
            "--test_env=OMUX_NATIVE_BRIDGE_GRAPH_SHA256=" + graph_digest(Path.cwd())[0]]
    if profile in (SDK_CARRIER_SEAL, SDK_CARRIER_METADATA):
        from execution_guard import graph_digest
        from pathlib import Path
        envelope(entry, deadline, profile)
        graph, _ = graph_digest(Path.cwd())
        require(type(graph) is str and re.fullmatch(r"[0-9a-f]{64}", graph) is not None
            and re.fullmatch(r"[0-9a-f]{40}", kwargs["source_commit"]) is not None)
        bindings = {
            "OMUX_SDK_CARRIER_MODE": profile,
            "OMUX_SDK_CARRIER_ENTRY_NS": str(entry),
            "OMUX_SDK_CARRIER_DEADLINE_NS": str(deadline),
            "OMUX_SDK_CARRIER_EPOCH": str(run),
            "OMUX_SDK_CARRIER_SOURCE_COMMIT": kwargs["source_commit"],
            "OMUX_SDK_CARRIER_GRAPH_SHA256": graph,
        }
        # The repository capture and test consumer share the original envelope.
        # A new epoch forces a new local capture; no artifact pin is invented.
        result[index:index] = ["--repo_env=" + key + "=" + value
            for key, value in sorted(bindings.items())] + [
            "--test_env=" + key + "=" + value
            for key, value in sorted(bindings.items())]
    if profile in (CARRIER_SDK,CARRIER_PLAN,CARRIER_QUERY,CARRIER_COMPILE):
        from execution_guard import graph_digest
        from pathlib import Path
        kernel.envelope(entry, deadline)
        graph, _ = graph_digest(Path.cwd())
        require(type(graph) is str and re.fullmatch(r"[0-9a-f]{64}", graph) is not None
            and re.fullmatch(r"[0-9a-f]{40}", kwargs["source_commit"]) is not None)
        bindings = {"OMUX_NATIVE_CARRIER_MODE": profile,
            "OMUX_NATIVE_CARRIER_ENTRY_NS": str(entry), "OMUX_NATIVE_CARRIER_DEADLINE_NS": str(deadline),
            "OMUX_NATIVE_CARRIER_EPOCH": str(run), "OMUX_NATIVE_CARRIER_SOURCE_COMMIT": kwargs["source_commit"],
            "OMUX_NATIVE_CARRIER_GRAPH_SHA256": graph}
        result[index:index] = ["--test_env=" + key + "=" + value for key, value in sorted(bindings.items())]
    return result


def projection(profile, entry, deadline, verified, resident):
    require(profile in PROFILES and (verified is None or type(verified) is bool))
    envelope(entry, deadline, profile)
    return {"scope": "fixed-" + profile + "-v1", "profile": profile,
        "original_entry_monotonic_ns": entry, "original_deadline_monotonic_ns": deadline,
        "verified_after_cleanup": verified, "resident": resident,
        "input_predicates_required": True, "query_tools_qualified": False,
        "metadata_qualified": False, "sdk_qualified": False,
        "schema_qualified": False, "compiler_qualified": False,
        "native_runtime_qualified": False, "continuity_qualified": False,
        "custody_qualified": False, "health_qualified": False,
        "credential_acquisition": False, "native_source_finalized": False,
        "native_support": False, "provider_identity_proved": False,
        "live_handoff_proven": False, "context_rotation": False,
        "daemon_context_acquisition": False}
