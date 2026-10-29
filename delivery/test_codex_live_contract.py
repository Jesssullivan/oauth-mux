"""Provider-free predicates only; never invokes a daemon, native process or provider."""
import copy
import json
import hashlib
import os
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import test_installed_codex_live_continuity as fixture

def receipt():
    return {
        "schema_version": 1,
        "scope": "accepted_history_cold_resume_and_operator_drain_same_process_substitution",
        "transition_reason": "operator_drain", "application": "omux-maintained-codex",
        "application_version": "0.157.0", "model": "fixture-model", "provider_usage_records": 3,
        "native_context_mode": "text_transcript_v1", "reasoning_summary": "none", "reasoning_effort": "low",
        "minimum_reasoning_effort_verified": True, "native_detach_proven": False,
        "integration_restoration_proven": False,
        "upstream_commit": "a" * 40, "candidate_patch_sha256": "b" * 64,
        "runtime_archive_sha256": "c" * 64, "accounts": ["account_a", "account_b"],
        "submitted_turns": 3, "accepted_completed_turns": 3, "tool_calls": 0,
        "same_process": True, "same_native_owner": True, "same_native_thread": True,
        "native_store_identity_preserved": True, "accepted_history_prefix_preserved": True,
        "accepted_work_repeated": False, "empty_native_resume_checkpoint_proven": False,
        "accepted_history_cold_resume_proven": True, "provider_rejection_handoff_proven": False,
        "concurrent_handoff_proven": False, "full_native_account_lifecycle_proven": False,
    }


def golden_receipt():
    value = receipt()
    value.update(scope=fixture.GOLDEN_SCOPE, transition_reason="provider_rejection",
        submitted_turns=6, accepted_completed_turns=5, provider_usage_records=5, tool_calls=2,
        native_detach_proven=True, native_attach_proven=True,
        provider_rejection_handoff_proven=True, provider_rejection_status=429,
        concurrent_handoff_proven=True, native_tools_preserved=True, native_approvals_preserved=True,
        opaque_context_cross_account_reused=False, accepted_stream_ambiguity_fenced=True,
        eof_ambiguity_fenced=True, tool_ambiguity_fenced=True)
    return value


def accepted_report(event="accepted"):
    return {"event": event, "response_started": True, "pre_acceptance": False}


def history(events):
    return ((), (), b"", b"".join(json.dumps(item).encode() + b"\n" for item in events))

def completed_events():
    return [
        {"type": "response_item", "payload": {"type": "message", "role": "user",
                                             "content": [{"type": "input_text", "text": "fixture prompt"}]}},
        {"type": "response_item", "payload": {"type": "message", "role": "assistant",
                                             "content": [{"type": "output_text", "text": "OMUX_A_DONE"}]}},
        {"type": "token_usage_record", "payload": {}},
        {"type": "event_msg", "payload": {"type": "task_complete", "last_agent_message": "OMUX_A_DONE"}},
    ]

class LiveContractTest(unittest.TestCase):
    def test_two_turn_same_process_receipt_cannot_inherit_three_turn_resume_scope(self):
        three = receipt()
        two = {**three,"scope":"operator_drain_same_process_completed_turn_substitution",
            "submitted_turns":2,"accepted_completed_turns":2,"provider_usage_records":2,
            "empty_native_resume_checkpoint_proven":True,"accepted_history_cold_resume_proven":False}
        fixture.validate_same_process_receipt(two)
        fixture.validate_receipt(three)
        with self.assertRaises(ValueError):
            fixture.validate_receipt(two)
        with self.assertRaises(ValueError):
            fixture.validate_same_process_receipt(three)

    def test_initial_accepted_turn_real_loop_has_one_send_and_no_repeat(self):
        scenario = fixture.LiveScenario({"model":"fixture-model","authorized_source_paths":[]})
        scenario.accounts = ["a","b"]
        prompt = fixture.submitted_text_prompt("OMUX_INITIAL_DONE", "00"*16)
        events = completed_events()
        events[0]["payload"]["content"][0]["text"] = prompt
        events[1]["payload"]["content"][0]["text"] = "OMUX_INITIAL_DONE"
        events[-1]["payload"]["last_agent_message"] = "OMUX_INITIAL_DONE"
        accepted = history(events)
        report = {"event":"accepted","response_started":True,"pre_acceptance":False}
        record = {"request_id":"initial","alternate":None,"first":{"account_handle":"a",
            "state":"completed","accepted_report":report,
            "terminal_report":{**report,"event":"completed"}}}
        empty = {"records":[],"pending_requests":False,"pending_outcomes":False}
        audit = {**empty,"records":[record],"binding":{"account_handle":"a"}}
        terminal = mock.Mock()
        terminal.process.pid = 10
        observed = {"nativeRef":"original"}
        with mock.patch.object(scenario,"audit",side_effect=[empty,audit]), \
                mock.patch.object(scenario,"history",return_value=accepted), \
                mock.patch.object(fixture.os,"urandom",return_value=bytes(16)), \
                mock.patch.object(fixture.tui,"process_witness",return_value="witness"), \
                mock.patch.object(fixture.tui,"status",return_value=observed):
            self.assertEqual(scenario.first_accepted_history(None,None,"thread",terminal,None,observed),accepted)
            with self.assertRaises(ValueError):
                scenario.first_accepted_history(None,None,"thread",terminal,None,observed)
        terminal.send.assert_called_once_with(prompt+"\r")
        self.assertEqual(scenario.initial_accepted["request_id"],"initial")

    def test_accepted_resume_refuses_missing_work_old_process_ref_and_changed_prefix(self):
        scenario = fixture.LiveScenario({"model":"fixture-model","authorized_source_paths":[]})
        terminal = mock.Mock()
        terminal.process.pid = 11
        before = ((),(1,2),b"",b"accepted\n")
        with self.assertRaises(ValueError):
            scenario.verify_accepted_resume(before,before,"thread",terminal,{"nativeRef":"new"})
        scenario.initial_accepted = {"history":before,"pid":10,"native_ref":"old"}
        for pid,reference,changed in ((10,"new",before),(11,"old",before),
                (11,"new",((),(1,2),b"",b"changed\n"))):
            terminal.process.pid = pid
            with self.assertRaises(ValueError):
                scenario.verify_accepted_resume(changed,before,"thread",terminal,{"nativeRef":reference})
        terminal.process.pid = 11
        with mock.patch.object(fixture.tui,"resumed_history") as checkpoint:
            scenario.verify_accepted_resume(before,before,"thread",terminal,{"nativeRef":"new"})
        checkpoint.assert_called_once_with(before,before,"thread")
        self.assertTrue(scenario.accepted_resume_verified)

    def test_handoff_refuses_before_verified_accepted_resume_without_sending(self):
        scenario = fixture.LiveScenario({"model":"fixture-model","authorized_source_paths":[]})
        terminal = mock.Mock()
        with self.assertRaises(ValueError):
            scenario.prove(None,None,None,terminal,None,None,None,None,None)
        terminal.send.assert_not_called()

    def setUp(self):
        self.scenario = fixture.LiveScenario({"model": "fixture-model", "authorized_source_paths": []})
        self.previous = history([])

    def complete(self, events):
        return self.scenario.completed_text(history(events), self.previous, "OMUX_A_DONE", "fixture prompt")

    def native_context(self, role, kinds):
        return {"type": "response_item", "payload": {
            "type": "message", "role": role,
            "content": [{"type": "input_text", "text": "synthetic context " + str(index)}
                        for index, _ in enumerate(kinds)],
            "internal_chat_message_metadata_passthrough": {"content_item_kinds": kinds},
        }}

    def test_first_real_turn_retains_qualified_native_context_without_counting_extra_human_input(self):
        context = [
            self.native_context("developer", ["permissions.instructions", "environments.instructions"]),
            self.native_context("user", ["agents_md.instructions", "environments.environment_context"]),
        ]
        events = context + completed_events()
        before = copy.deepcopy(events)
        self.assertTrue(self.complete(events))
        self.assertEqual(events, before)

    def test_exact_nonce_prompt_is_required_independent_of_optional_native_input_order(self):
        first = fixture.submitted_text_prompt("OMUX_A_DONE", "1" * 32)
        second = fixture.submitted_text_prompt("OMUX_A_DONE", "2" * 32)
        self.assertNotEqual(first, second)
        events = completed_events()
        events[0]["payload"]["content"][0]["text"] = first
        self.assertTrue(self.scenario.completed_text(history(events), self.previous, "OMUX_A_DONE", first))
        events[0]["metadata"] = {"user_input_order": 0}
        self.assertTrue(self.scenario.completed_text(history(events), self.previous, "OMUX_A_DONE", first))
        with self.assertRaises(ValueError):
            self.scenario.completed_text(history(events), self.previous, "OMUX_A_DONE", second)
        for nonce in ("short", "z" * 32):
            with self.assertRaises(ValueError):
                fixture.submitted_text_prompt("OMUX_A_DONE", nonce)

    def test_context_annotations_are_role_bound_and_complete(self):
        accepted = self.native_context("developer", ["permissions.instructions"])
        mutations = []
        missing = copy.deepcopy(accepted)
        del missing["payload"]["internal_chat_message_metadata_passthrough"]
        mutations.append(missing)
        for kinds in ([], ["unknown"], ["permissions.instructions", "environments.instructions"],
                      ["agents_md.instructions"], ["arbitrary_extension.instructions"]):
            changed = copy.deepcopy(accepted)
            changed["payload"]["internal_chat_message_metadata_passthrough"]["content_item_kinds"] = kinds
            mutations.append(changed)
        for mutation in mutations:
            with self.subTest(context=mutation), self.assertRaises(ValueError):
                self.complete([mutation] + completed_events())

    def test_native_context_cannot_mask_extra_user_prompt_or_tool_metadata(self):
        accepted = self.native_context("user", ["environments.environment_context"])
        mutations = []
        for field, value in (("client_authored", True), ("user_input_order", 0),
                             ("inherited_user_message", True), ("sender_user_messages", {}),
                             ("delivered_assistant_message", "already executed")):
            changed = copy.deepcopy(accepted)
            changed["metadata"] = {field: value}
            mutations.append(changed)
        for field, value in (("cell_id", "synthetic-cell"), ("executed_tool_calls", []),
                             ("tool_calls_complete", False)):
            changed = copy.deepcopy(accepted)
            changed["payload"]["internal_chat_message_metadata_passthrough"][field] = value
            mutations.append(changed)
        for mutation in mutations:
            with self.subTest(context=mutation), self.assertRaises(ValueError):
                self.complete([mutation] + completed_events())
        extra = copy.deepcopy(completed_events()[0])
        extra["payload"]["content"][0]["text"] = "unexpected human input"
        with self.assertRaises(ValueError):
            self.complete([extra] + completed_events())

    def test_context_shaped_exact_prompt_cannot_impersonate_human_submission(self):
        events = completed_events()
        events[0]["payload"]["internal_chat_message_metadata_passthrough"] = {
            "content_item_kinds": ["environments.environment_context"]}
        with self.assertRaises(ValueError):
            self.complete(events)

    def terminal_constructor(self, *, cli_overrides=None, resume=None):
        launch = mock.Mock(return_value=mock.Mock(pid=123))
        observer = mock.Mock()
        profile = {} if cli_overrides is None else {"cli_overrides": cli_overrides}
        with mock.patch.object(fixture.tui.pty, "openpty", return_value=(101, 102)), \
             mock.patch.object(fixture.tui.fcntl, "ioctl"), \
             mock.patch.object(fixture.tui.os, "set_blocking"), \
             mock.patch.object(fixture.tui.os, "close"), \
             mock.patch.object(fixture.tui.selectors, "DefaultSelector"):
            terminal = fixture.tui.TerminalProcess(
                Path("/fixture/candidate"), {"TERM": "fixture"}, Path("/fixture/work"),
                resume=resume, popen_factory=launch,
                failure_observer=observer, **profile)
        self.assertIs(terminal.failure_observer, observer)
        self.assertIs(terminal.process, launch.return_value)
        return launch.call_args

    def test_actual_constructor_preserves_default_and_optional_hooks(self):
        called = self.terminal_constructor()
        command = called.args[0]
        self.assertIn("--pty-exec", command)
        self.assertNotIn("--cli-overrides", command)
        self.assertTrue(called.kwargs["start_new_session"])
        self.assertEqual(0o077, called.kwargs["umask"])

    def test_actual_constructor_carries_only_explicit_selected_profile(self):
        selected = ('omux_broker.context_mode="text_transcript_v1"',
                    'model_reasoning_summary="none"', 'model_reasoning_effort="low"')
        resume = "11111111-1111-1111-1111-111111111111"
        called = self.terminal_constructor(cli_overrides=selected, resume=resume)
        command = called.args[0]
        self.assertEqual(resume, command[-3])
        self.assertEqual("--cli-overrides", command[-2])
        self.assertEqual(list(selected), json.loads(command[-1]))

    def test_actual_pty_exec_rejects_widened_profile_before_native_exec(self):
        selected = ['omux_broker.context_mode="text_transcript_v1"',
                    'model_reasoning_summary="auto"', 'model_reasoning_effort="low"']
        arguments = ["fixture.py", "--pty-exec", "/fixture/candidate", "/fixture/work", "123",
                     "--cli-overrides", json.dumps(selected)]
        libc = mock.Mock()
        libc.prctl.return_value = 0
        with mock.patch.object(fixture.tui.sys, "argv", arguments), \
             mock.patch.object(Path, "resolve", lambda self, **kwargs: self), \
             mock.patch.object(fixture.tui.os, "getppid", return_value=123), \
             mock.patch.object(fixture.tui.os, "chdir"), \
             mock.patch.object(fixture.tui.os, "execve") as native_exec, \
             mock.patch.object(fixture.tui.ctypes, "CDLL", return_value=libc), \
             mock.patch.object(fixture.tui.fcntl, "ioctl"):
            with self.assertRaises(ValueError):
                fixture.tui.main()
            native_exec.assert_not_called()

    def test_narrow_receipt_accepts_closed_predicates(self):
        fixture.validate_receipt(receipt())

    def test_fresh_receipt_retains_three_patch_chain_without_forging_old_candidate_identity(self):
        value = receipt()
        del value["candidate_patch_sha256"]
        value.update(runtime_kind=fixture.FRESH_KIND, candidate_patch_sha256s=["b" * 64, "d" * 64, "e" * 64])
        fixture.validate_receipt(value)
        for field, replacement in (("runtime_kind", "retained"), ("candidate_patch_sha256s", ["b" * 64]),
                                   ("candidate_patch_sha256s", ["b" * 64, "d" * 64, "bad"])):
            invalid = {**value, field: replacement}
            with self.subTest(field=field), self.assertRaises(ValueError):
                fixture.validate_receipt(invalid)
        with self.assertRaises(ValueError):
            fixture.validate_receipt({**value, "candidate_patch_sha256": "b" * 64})

    def test_protocol_history_receipt_accepts_only_the_exact_new_four_patch_identity(self):
        value = receipt()
        del value["candidate_patch_sha256"]
        value.update(runtime_kind=fixture.FRESH_KIND,
                     candidate_patch_sha256s=list(fixture.PROTOCOL_HISTORY_PATCHES))
        fixture.validate_receipt(value)
        for pins in (["b"*64]*4, list(reversed(fixture.PROTOCOL_HISTORY_PATCHES)),
                     fixture.PROTOCOL_HISTORY_PATCHES+["c"*64]):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                fixture.validate_receipt({**value,"candidate_patch_sha256s":pins})

    def test_protocol_history_runtime_identity_requires_its_distinct_chain(self):
        chain = {"upstream_commit":"a"*40,"patch_sha256":list(fixture.PROTOCOL_HISTORY_PATCHES)}
        with self.assertRaises(ValueError):
            fixture.runtime_identity({"kind":fixture.FRESH_KIND,"chain":chain},"fresh")
        chain["native_protocol_history"] = {
            "protocol":{"kind":"omux-protocol-history-native-checks-v1","stage":1},
            "schema":{"kind":"omux-protocol-history-native-checks-v1","stage":2},
            "cli":{"kind":"omux-protocol-history-cli-qualification-v1"},
            "artifact_envelopes":{},"artifact_files":{}}
        self.assertEqual(fixture.runtime_identity({"kind":fixture.FRESH_KIND,"chain":chain},"fresh")
                         ["candidate_patch_sha256s"],fixture.PROTOCOL_HISTORY_PATCHES)
        chain["native_protocol_history"]["protocol"]["stage"] = True
        with self.assertRaises(ValueError):
            fixture.runtime_identity({"kind":fixture.FRESH_KIND,"chain":chain},"fresh")

    def test_runtime_selection_preserves_default_and_refuses_implicit_or_duplicate_fresh_kind(self):
        self.assertEqual(fixture.runtime_arguments(["bundle", "candidate", "receipt"]),
                         ("retained", None, ["bundle", "candidate", "receipt"]))
        with mock.patch.object(Path, "resolve", lambda self, **kwargs: self):
            kind, pin, arguments = fixture.runtime_arguments([
                "--runtime-kind=fresh", "--runtime-pin=/public/input-pin.json", "bundle"])
            self.assertEqual((kind, pin, arguments), ("fresh", Path("/public/input-pin.json"), ["bundle"]))
        for args in (["--runtime-kind=fresh"], ["--runtime-pin=/public/input-pin.json"],
                     ["--runtime-kind=unknown"],
                     ["--runtime-kind=fresh", "--runtime-pin=/public/input-pin.json", "--runtime-kind=fresh"]):
            with self.subTest(arguments=args), self.assertRaises(ValueError):
                fixture.runtime_arguments(args)

    def test_actual_tui_runtime_reader_defaults_to_retained_and_live_reader_is_explicit(self):
        class VerifiedStop(Exception):
            pass
        selected = mock.Mock(return_value=({}, {}))
        with mock.patch.dict(fixture.tui.os.environ, {"OMUX_ISOLATED_VAULT_PROOF": "private-bus-private-xdg"}), \
             mock.patch.object(fixture.support.runtime_package, "read_runtime_bundle", return_value=({}, {})) as retained, \
             mock.patch.object(Path, "mkdir", side_effect=VerifiedStop):
            with self.assertRaises(VerifiedStop):
                fixture.tui.inside(Path("bundle"), Path("candidate"), Path("receipt"), Path("keyring"), Path("root"))
            retained.assert_called_once_with(Path("candidate"), Path("receipt"))
            retained.reset_mock()
            with self.assertRaises(VerifiedStop):
                fixture.tui.inside(Path("bundle"), Path("candidate"), Path("receipt"), Path("keyring"), Path("root"),
                                   live=mock.Mock(read_runtime_bundle=selected))
            selected.assert_called_once_with(Path("candidate"), Path("receipt"))
            retained.assert_not_called()

    def test_fresh_adapter_checks_independent_input_pins_before_verifier_and_manifest_identity_after(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TEST_TMPDIR"]) as temporary:
            root = Path(temporary)
            candidate, metadata, pin_path = (root / name for name in ("archive", "receipt.json", "input-pin.json"))
            payload = b"generated nonsecret archive transport model"
            document = {"kind": fixture.FRESH_KIND}
            manifest = {"kind": fixture.FRESH_KIND, "files": {}, "chain": {
                "upstream_commit": "a" * 40, "patch_sha256": ["b" * 64, "c" * 64, "d" * 64]}}
            raw_receipt = json.dumps(document).encode()
            raw_manifest = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
            pin = {"kind": fixture.FRESH_KIND}
            for role, raw in (("archive", payload), ("receipt", raw_receipt), ("manifest", raw_manifest)):
                pin[role + "_sha256"] = hashlib.sha256(raw).hexdigest()
                pin[role + "_bytes"] = len(raw)
            for path, raw in ((candidate, payload), (metadata, raw_receipt)):
                path.write_bytes(raw)
                path.chmod(0o600)
            def write_pin(value):
                pin_path.write_text(json.dumps(value))
                pin_path.chmod(0o600)
            write_pin(pin)
            verifier = mock.Mock(return_value=(manifest, {}))
            self.assertEqual(fixture.fresh_runtime_bundle(candidate, metadata, pin_path, verifier), (manifest, {}))
            verifier.assert_called_once_with(payload, document)
            for role in ("archive", "receipt"):
                verifier.reset_mock()
                write_pin({**pin, role + "_sha256": "0" * 64})
                with self.subTest(role=role), self.assertRaises(ValueError):
                    fixture.fresh_runtime_bundle(candidate, metadata, pin_path, verifier)
                verifier.assert_not_called()
            write_pin({**pin, "manifest_sha256": "0" * 64})
            with self.assertRaises(ValueError):
                fixture.fresh_runtime_bundle(candidate, metadata, pin_path, verifier)
            write_pin({**pin, "archive_bytes": True})
            with self.assertRaises(ValueError):
                fixture.fresh_runtime_bundle(candidate, metadata, pin_path, verifier)
            with self.assertRaises(ValueError):
                fixture.fresh_runtime_bundle(candidate, metadata, None, verifier)

    def test_fresh_identity_reads_actual_chain_and_retained_identity_stays_candidate_bound(self):
        chain = {"upstream_commit": "a" * 40, "patch_sha256": ["b" * 64, "c" * 64, "d" * 64]}
        self.assertEqual(fixture.runtime_identity({"kind": fixture.FRESH_KIND, "chain": chain}, "fresh"),
                         {"runtime_kind": fixture.FRESH_KIND, "upstream_commit": chain["upstream_commit"],
                          "candidate_patch_sha256s": chain["patch_sha256"]})
        self.assertEqual(fixture.runtime_identity({"candidate": {"upstream_commit": "a" * 40,
                                                                 "patch_sha256": "b" * 64}}, "retained"),
                         {"upstream_commit": "a" * 40, "candidate_patch_sha256": "b" * 64})

    def test_receipt_rejects_broader_claims(self):
        for field in ("empty_native_resume_checkpoint_proven", "provider_rejection_handoff_proven",
                      "concurrent_handoff_proven", "full_native_account_lifecycle_proven",
                      "native_detach_proven", "integration_restoration_proven"):
            value = receipt()
            value[field] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                fixture.validate_receipt(value)

    def test_receipt_rejects_extra_private_fields_and_raw_identifiers(self):
        for key in ("access_token", "account_id", "thread_id", "source_path", "diagnostics"):
            value = receipt()
            value[key] = "fixture-private-field"
            with self.subTest(field=key), self.assertRaises(ValueError):
                fixture.validate_receipt(value)

    def test_receipt_rejects_replay_tools_and_integer_booleans(self):
        for key, replacement in (("tool_calls", 1), ("accepted_work_repeated", True),
                                 ("same_process", 1), ("submitted_turns", 2)):
            value = receipt()
            value[key] = replacement
            with self.subTest(field=key), self.assertRaises(ValueError):
                fixture.validate_receipt(value)

    def test_supported_minimum_effort_is_catalog_bound(self):
        catalog = {"models": [{"slug": "fixture-model", "input_modalities": ["text"],
                              "supported_reasoning_levels": [{"effort": "medium"}, {"effort": "low"}]}]}
        self.assertEqual("low", fixture.minimum_reasoning_effort(catalog, "fixture-model"))
        with self.assertRaises(ValueError):
            fixture.minimum_reasoning_effort(catalog, "fixture-missing")
        catalog["models"][0]["supported_reasoning_levels"] = []
        with self.assertRaises(ValueError):
            fixture.minimum_reasoning_effort(catalog, "fixture-model")

    def test_readable_reasoning_is_outside_text_policy(self):
        for body in ({"type": "reasoning", "summary": [{"type": "summary_text", "text": "fixture"}]},
                     {"type": "reasoning", "summary": [], "content": [{"type": "reasoning_text", "text": "fixture"}]}):
            events = completed_events()
            events.insert(1, {"type": "response_item", "payload": body})
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.complete(events)
        events = completed_events()
        events.insert(1, {"type": "response_item", "payload": {"type": "reasoning", "summary": [], "content": None}})
        self.assertTrue(self.complete(events))

    def test_completed_text_requires_actual_completion_and_usage_record(self):
        self.assertTrue(self.complete(completed_events()))
        self.assertFalse(self.complete(completed_events()[:-1]))
        self.assertFalse(self.complete([item for item in completed_events()
                                        if item["type"] != "token_usage_record"]))

    def test_task_complete_error_cannot_prove_success(self):
        events = completed_events()
        events[-1]["payload"]["error"] = {"message": "fixture failure"}
        self.assertFalse(self.complete(events))

    def test_tool_record_and_nontext_input_fail_closed(self):
        for payload in ({"type": "function_call"}, {"type": "message", "role": "user",
                       "content": [{"type": "input_image", "image_url": "fixture"}]}):
            events = completed_events()
            events.insert(1, {"type": "response_item", "payload": payload})
            with self.subTest(kind=payload["type"]), self.assertRaises(ValueError):
                self.complete(events)

    def test_repeated_accepted_text_and_wrong_final_text_are_not_completion(self):
        events = completed_events()
        events.insert(1, copy.deepcopy(events[1]))
        self.assertFalse(self.complete(events))
        events = completed_events()
        events[1]["payload"]["content"][0]["text"] = "fixture unexpected output"
        self.assertFalse(self.complete(events))

    def test_golden_receipt_requires_each_observed_acceptance_predicate(self):
        for status in (401, 403, 429):
            value = golden_receipt()
            value["provider_rejection_status"] = status
            fixture.validate_golden_receipt(value)
        for field in ("native_detach_proven", "native_attach_proven", "provider_rejection_handoff_proven",
                      "concurrent_handoff_proven", "native_tools_preserved", "native_approvals_preserved",
                      "accepted_stream_ambiguity_fenced", "eof_ambiguity_fenced", "tool_ambiguity_fenced"):
            value = golden_receipt()
            value[field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                fixture.validate_golden_receipt(value)
        for field in ("accepted_work_repeated", "opaque_context_cross_account_reused",
                      "integration_restoration_proven", "full_native_account_lifecycle_proven"):
            value = golden_receipt()
            value[field] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                fixture.validate_golden_receipt(value)
        for field, replacement in (("provider_rejection_status", 400), ("provider_rejection_status", True),
                                   ("tool_calls", 0), ("accepted_completed_turns", 6)):
            value = golden_receipt()
            value[field] = replacement
            with self.subTest(field=field, replacement=replacement), self.assertRaises(ValueError):
                fixture.validate_golden_receipt(value)
        with self.assertRaises(ValueError):
            fixture.validate_receipt(golden_receipt())

    def test_concurrency_requires_both_requests_pending_in_the_same_observation(self):
        def record(identity, state, alternate=None):
            return {"request_id": identity, "first": {"state": state}, "alternate": alternate}
        for main_state, second_state in (("issued", "issued"), ("accepted", "accepted"),
                                         ("rejected", "issued")):
            main = record("main", main_state, {"state": "accepted"} if main_state == "rejected" else None)
            second = record("second", second_state)
            self.assertTrue(fixture.native_requests_in_flight(main, True, second, True))
        for main, second in (
            (record("main", "issued"), record("second", "completed")),
            (record("main", "completed"), record("second", "issued")),
            (record("main", "rejected", {"state": "completed"}), record("second", "issued")),
        ):
            self.assertFalse(fixture.native_requests_in_flight(main, True, second, True))
        self.assertFalse(fixture.native_requests_in_flight(
            record("main", "issued"), False, record("second", "issued"), True))
        self.assertFalse(fixture.native_requests_in_flight(
            record("main", "issued"), True, record("second", "issued"), False))
        with self.assertRaises(ValueError):
            fixture.native_requests_in_flight(record("same", "issued"), True,
                                              record("same", "issued"), True)

    def test_provider_handoff_classifier_requires_real_safe_rejection_shape(self):
        def record(status):
            return {"request_id": "fixture-request", "first": {
                "account_handle": "a", "issued_sequence": 1, "state": "rejected", "accepted_report": None,
                "terminal_report": {"event": "rejected", "pre_acceptance": True,
                                    "response_started": False, "status": status}}, "alternate": {
                "account_handle": "b", "issued_sequence": 2, "state": "completed",
                "accepted_report": accepted_report(), "terminal_report": accepted_report("completed")}}
        for status in (401, 403, 429):
            self.assertEqual(fixture.provider_rejection_handoff(record(status), "a", ["a", "b"]), (status, "b"))
        mutations = []
        for change in (
            lambda value: value["first"].update(accepted_report=accepted_report()),
            lambda value: value["first"]["terminal_report"].update(response_started=True),
            lambda value: value["first"]["terminal_report"].update(pre_acceptance=False),
            lambda value: value["first"]["terminal_report"].update(status=500),
            lambda value: value.update(alternate=None),
            lambda value: value["alternate"].update(account_handle="a"),
            lambda value: value["alternate"].update(state="abandoned"),
        ):
            value = record(429)
            change(value)
            mutations.append(value)
        for value in mutations:
            with self.subTest(value=value), self.assertRaises(ValueError):
                fixture.provider_rejection_handoff(value, "a", ["a", "b"])

    def test_accepted_ambiguity_classifier_never_admits_preacceptance_or_alternate(self):
        value = {"request_id": "fixture-ambiguous", "alternate": None, "first": {
            "account_handle": "b", "state": "abandoned", "accepted_report": accepted_report(),
            "terminal_report": accepted_report("abandoned")}}
        self.assertIs(fixture.accepted_ambiguity(value), value["first"])
        for change in (
            lambda row: row.update(alternate={"state": "completed"}),
            lambda row: row["first"].update(state="completed"),
            lambda row: row["first"].update(accepted_report=None),
            lambda row: row["first"]["accepted_report"].update(pre_acceptance=True),
            lambda row: row["first"]["terminal_report"].update(response_started=False),
        ):
            changed = copy.deepcopy(value)
            change(changed)
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture.accepted_ambiguity(changed)

    def test_tool_success_and_post_tool_eof_are_distinct_rollout_predicates(self):
        prompt, output = fixture.submitted_tool_prompt("OMUX_INITIAL_DONE", "1" * 32)
        call = {"type": "response_item", "payload": {"type": "function_call", "name": "shell",
            "call_id": "fixture-call", "arguments": json.dumps({"command": ["printf", output]})}}
        result = {"type": "response_item", "payload": {"type": "function_call_output",
            "call_id": "fixture-call", "output": {"output": output}}}
        events = completed_events()
        events[0]["payload"]["content"][0]["text"] = prompt
        for item in events[1:]:
            if item["type"] == "response_item":
                item["payload"]["content"][0]["text"] = "OMUX_INITIAL_DONE"
            elif item["type"] == "event_msg":
                item["payload"]["last_agent_message"] = "OMUX_INITIAL_DONE"
        events[1:1] = [call, result]
        completed = self.scenario.completed_turn(history(events), self.previous,
                                                  "OMUX_INITIAL_DONE", prompt, output)
        self.assertIsNotNone(completed)
        mismatched = copy.deepcopy(events)
        mismatched[2]["payload"]["call_id"] = "different-call"
        self.assertIsNone(self.scenario.completed_turn(history(mismatched), self.previous,
                                                        "OMUX_INITIAL_DONE", prompt, output))
        self.scenario.register_turn_tools(completed)
        with self.assertRaises(ValueError):
            self.scenario.register_turn_tools(completed)
        ambiguous_events = [events[0], call, result, {"type": "event_msg", "payload": {
            "type": "stream_error", "codex_error_info": {"type": "response_stream_disconnected"}}}]
        ambiguous = self.scenario.ambiguous_tool_turn(history(ambiguous_events), self.previous, prompt, output)
        self.assertIsNotNone(ambiguous)
        ambiguous_events.append({"type": "event_msg", "payload": {"type": "turn_aborted"}})
        self.assertIsNotNone(self.scenario.ambiguous_tool_turn(history(ambiguous_events), self.previous,
                                                                 prompt, output))
        ambiguous_events.pop()
        self.assertIsNone(self.scenario.completed_turn(history(ambiguous_events), self.previous,
                                                        "OMUX_INITIAL_DONE", prompt, output))
        ambiguous_events[-1]["payload"]["codex_error_info"] = {"type": "other"}
        self.assertIsNone(self.scenario.ambiguous_tool_turn(history(ambiguous_events), self.previous,
                                                              prompt, output))

    def test_tool_classifier_rejects_shell_chaining_extra_work_and_inexact_output(self):
        prompt, output = fixture.submitted_tool_prompt("OMUX_INITIAL_DONE", "3" * 32)
        call = {"type": "response_item", "payload": {"type": "function_call", "name": "shell",
            "call_id": "fixture-call", "arguments": json.dumps({"command": ["printf", output]})}}
        result = {"type": "response_item", "payload": {"type": "function_call_output",
            "call_id": "fixture-call", "output": {"output": output}}}
        events = completed_events()
        events[0]["payload"]["content"][0]["text"] = prompt
        events[1:1] = [call, result]
        bad_arguments = [
            {"command": ["sh", "-c", "printf " + output + "; printf " + output]},
            {"command": ["printf", output, output]},
            {"command": ["printf", output], "env": {"fixture": "extra"}},
            {"command": ["printf", output], "with_escalated_permissions": True},
        ]
        for arguments in bad_arguments:
            changed = copy.deepcopy(events)
            changed[1]["payload"]["arguments"] = json.dumps(arguments)
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                self.scenario.completed_turn(history(changed), self.previous, "OMUX_A_DONE", prompt, output)
        for raw in ('{"command":["printf","unterminated"]',
                    '{"command":["printf"],"command":["printf"]}'):
            changed = copy.deepcopy(events)
            changed[1]["payload"]["arguments"] = raw
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.scenario.completed_turn(history(changed), self.previous, "OMUX_A_DONE", prompt, output)
        for bad_output in ({"output": output + output}, {"output": output, "success": False},
                           {"output": output, "metadata": {"stdout": output + output}}):
            changed = copy.deepcopy(events)
            changed[2]["payload"]["output"] = bad_output
            with self.subTest(output=bad_output), self.assertRaises(ValueError):
                self.scenario.completed_turn(history(changed), self.previous, "OMUX_A_DONE", prompt, output)
        extra_call = copy.deepcopy(events)
        extra_call.insert(3, copy.deepcopy(call))
        self.assertIsNone(self.scenario.completed_turn(history(extra_call), self.previous,
                                                        "OMUX_A_DONE", prompt, output))
        reversed_tools = copy.deepcopy(events)
        reversed_tools[1], reversed_tools[2] = reversed_tools[2], reversed_tools[1]
        self.assertIsNone(self.scenario.completed_turn(history(reversed_tools), self.previous,
                                                        "OMUX_A_DONE", prompt, output))
        changed = copy.deepcopy(events)
        changed.append({"type": "event_msg", "payload": {"type": "exec_command_begin",
            "call_id": "fixture-call", "command": ["printf", "unexpected"]}})
        with self.assertRaises(ValueError):
            self.scenario.completed_turn(history(changed), self.previous, "OMUX_A_DONE", prompt, output)
        changed = copy.deepcopy(events)
        changed.append({"type": "event_msg", "payload": {"type": "exec_command_begin",
            "call_id": "other", "command": ["printf", output]}})
        self.assertIsNone(self.scenario.completed_turn(history(changed), self.previous,
                                                        "OMUX_A_DONE", prompt, output))
        changed = copy.deepcopy(events)
        changed.extend({"type": "event_msg", "payload": {"type": kind, "call_id": "fixture-call",
            "command": ["printf", output], "exit_code": 0}} for kind in
            ("exec_command_begin", "exec_command_begin"))
        self.assertIsNone(self.scenario.completed_turn(history(changed), self.previous,
                                                        "OMUX_A_DONE", prompt, output))

    def test_opaque_or_incremental_native_context_fails_cross_account_portability(self):
        prompt, output = fixture.submitted_tool_prompt("OMUX_INITIAL_DONE", "2" * 32)
        def tool_history(arguments):
            return history([{"type": "response_item", "payload": {
                "type": "function_call", "name": "shell", "call_id": "fixture", "arguments": arguments}}])
        self.scenario.require_portable_history(tool_history(json.dumps({
            "command": ["printf", output], "metadata": {"portable": [True, {"text": "plain"}]}})))
        for field in ("encrypted_content", "encrypted_function_args", "file_id", "previous_response_id"):
            value = tool_history(json.dumps({field: "opaque", "command": output}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.scenario.require_portable_history(value)
            nested = tool_history(json.dumps({"command": ["printf", output],
                "nested": [{"still_nested": {field: "opaque"}}]}))
            with self.subTest(field=field, nested=True), self.assertRaises(ValueError):
                self.scenario.require_portable_history(nested)
        for raw in ('{"command":["printf","unterminated"]',
                    '{"command":["printf"],"command":["printf"]}',
                    json.dumps({"command": ["printf", output], "padding": "x" * 65536})):
            with self.subTest(raw_length=len(raw)), self.assertRaises(ValueError):
                self.scenario.require_portable_history(tool_history(raw))
        with self.assertRaises(ValueError):
            self.scenario.require_portable_history(history([{"type": "compacted", "payload": {}}]))

    def test_safe_reattach_uses_observed_selector_and_preserves_native_history(self):
        scenario = fixture.LiveScenario({"model": "fixture-model"}, golden=True)
        terminal = mock.Mock()
        terminal.process.pid = 314
        before = history([])
        observed = {"ownerId": "a" * 64, "processNonce": "b" * 64, "endpointGeneration": "2",
            "threadInstanceGeneration": "3", "nativeRef": {"attachment_generation": "4"},
            "registrationOperationId": "c" * 64, "detachOperationId": "d" * 64}
        attached = {**observed, "disposition": "attached", "nativeRef": {"attachment_generation": "5"},
                    "registrationOperationId": "e" * 64, "detachOperationId": None}
        calls = []
        def cli(method, params=None):
            calls.append((method, params))
            if method == "system.health":
                return {"revision": 7}
            return {"registered": True, "operation_id": "e" * 64, "native_ref": attached["nativeRef"]}
        with mock.patch.object(scenario, "history", return_value=before), \
                mock.patch.object(fixture.tui, "status", return_value=attached), \
                mock.patch.object(fixture.tui, "process_witness", return_value="witness"), \
                mock.patch.object(fixture.tui, "detach") as detach, \
                mock.patch.object(fixture.os, "urandom", return_value=bytes.fromhex("e" * 64)):
            scenario.prove_safe_reattach(cli, Path("/fixture-home"), "fixture-thread", terminal,
                                         Path("/fixture-endpoint"), observed, before)
        self.assertTrue(scenario.safe_reattach_proven)
        self.assertEqual(calls[0][0], "system.health")
        self.assertEqual(calls[1][0], "integrations.attach")
        self.assertEqual(calls[1][1]["owner_id"], observed["ownerId"])
        self.assertEqual(calls[1][1]["expected_revision"], 7)
        detach.assert_called_once_with(cli, Path("/fixture-endpoint"), "fixture-thread", attached)

if __name__ == "__main__":
    unittest.main()
