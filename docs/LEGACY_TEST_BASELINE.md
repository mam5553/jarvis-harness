# Legacy test baseline

Stage 0 observed **1,344 unittest cases, 45 failures, 94 errors and 1 skip** on December 20, 2026. The unchanged source reproduced the previous candidate outcome IDs using the same synthetic ledgers, memory marker and restricted local runner. Subtests can report issues inside one case. Two failed module imports count as loader errors. Their underlying tests did not run.

## How the gate works

Run `npm.cmd test`. The gate checks two byte-matched source copies before applying the council patch only to the candidate. Each runs discovery independently with the same offline restrictions. The sorted list of started IDs, joined with LF and encoded as UTF-8, must match the discovery digest below. Missing cases, incomplete runs and newly discovered cases require review.

Discovery SHA-256 38db6e8b85bc86967444151c2367c3e91a33ed484398adfe3ea5925d6faf6caf

Both runs must stay within this ledger. The candidate must also stay within the current control. Every new occurrence, changed category or changed signature blocks, even if a different case recovers. The first unmatched outcome stops unittest and fails the gate. A complete run also receives an independent report comparison. Known outcomes are printed to legacy.log. Improvements are allowed. Remove recovered rows and adjust the reviewed count test in a separate reviewed change. Never regenerate this document from a candidate. The digest covers discovery, not the behavior of test bodies.

## Diagnosis and limits

The last column records the immediate cause evidenced by the trace, fixture setup or failing assertion. The signature gives exception class, test line, terminal file and line, then a relevant field or fixture when available. Loader errors use the loader frame. Assertion rows describe observed contract mismatches. Further diagnosis is needed to tell stale expectations from product defects. Same-site exceptions with identical signatures cannot be distinguished by message alone. No private payloads or raw error messages are recorded.

Offline restrictions deliberately exclude credentials, protected source, real operational state, network access and child processes. Keep these restrictions. Provider mocks also reject newer model arguments. The billing scan and owner-action mismatches remain open safety findings. Matching them is evidence of no newly observed regression here, never release clearance. See TESTING.md for the separate production gate.

## Exact inventory

The rows between markers are the gate input. Preserve the four columns.

<!-- outcomes -->
|Outcome|Test ID|Signature|Immediate cause|
|---|---|---|---|
|error|test_antigravity.AntigravityTests.test_malformed_output_rejected_and_checkpoint_preserved|PermissionError 98 antigravity_bridge.py:100|Pinned worker executable fails availability or verification|
|error|test_antigravity.AntigravityTests.test_probe_marker_and_malformed_probe|PermissionError 144 antigravity_bridge.py:160|Pinned worker executable fails availability or verification|
|error|test_antigravity.AntigravityTests.test_successful_bounded_headless_call_mocked|PermissionError 108 antigravity_bridge.py:100|Pinned worker executable fails availability or verification|
|error|test_antigravity.AntigravityTests.test_timeout_preserved_without_retry|PermissionError 130 antigravity_bridge.py:100|Pinned worker executable fails availability or verification|
|error|test_brain.BrainTests.test_08_09_fresh_process_recall_no_refeeding|PermissionError 58 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_bridge.BridgeTests.test_B_malformed_protocol_response_checkpointed|OutboundBlocked 49 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_bridge.BridgeTests.test_C_timeout_preserved_without_retry|OutboundBlocked 61 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_bridge.BridgeTests.test_completed_protocol_requires_schema|OutboundBlocked 68 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_campaign_knowledge_tool.Evidence.test_campaign_questions_get_evidence_and_authority_in_the_model_context|TypeError 59 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_capabilities.CapabilityTests.test_each_capability_ready_without_authority_gain|FileNotFoundError 15 pathlib.py:1013 voice_readiness.json|Named operational fixture absent from source copy|
|error|test_content.ContentLabTests.test_opportunities_and_bible_are_plans_only|FileNotFoundError 34 pathlib.py:1013 character-bible.json|Named operational fixture absent from source copy|
|error|test_control.ControlTests.test_real_worker_and_new_process_checkpoint|PermissionError 47 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_current_state_repair_20260924.FalsePremiseDetection.test_context_carries_the_premise_check_and_policy_references_it|TypeError 73 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_env_isolation_20260922.DefaultDbRespectsEnvironment.test_production_and_test_paths_never_collide|PermissionError 23 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_env_isolation_20260922.DefaultDbRespectsEnvironment.test_production_env_uses_the_real_default_path_unchanged|PermissionError 23 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_env_isolation_20260922.DefaultDbRespectsEnvironment.test_test_env_uses_a_physically_separate_path|PermissionError 23 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_env_isolation_20260922.DefaultDbRespectsEnvironment.test_unset_env_defaults_to_production_unchanged|PermissionError 37 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_env_isolation_20260922.RestartPreservesSeparation.test_two_sequential_test_env_processes_agree_on_the_same_isolated_path_never_production|PermissionError 23 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_foundation.FoundationTests.test_repair_does_not_seed_owner_facts|FileNotFoundError 103 pathlib.py:1013 voice_readiness.json|Named operational fixture absent from source copy|
|error|test_foundation.FoundationTests.test_restart_persistence|PermissionError 71 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_goal_hierarchy.GoalHierarchyContextTests.test_context_includes_active_objective_when_question_is_actually_about_it|KeyError 64 test_goal_hierarchy.py:64 active_objective|Returned mapping lacks the named field|
|error|test_goal_hierarchy.GoalHierarchyContextTests.test_context_withholds_active_objective_for_global_scoped_question|KeyError 70 test_goal_hierarchy.py:70 active_objective|Returned mapping lacks the named field|
|error|test_goal_hierarchy.GoalHierarchyContextTests.test_suppress_active_objective_withholds_it_for_corrections|KeyError 76 test_goal_hierarchy.py:76 active_objective|Returned mapping lacks the named field|
|error|test_knowledge.KnowledgeTests.test_correction_survives_fresh_process|PermissionError 38 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_knowledge.KnowledgeTests.test_persistent_tool_preference|PermissionError 57 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_knowledge.KnowledgeTests.test_real_model_routing_after_restart|PermissionError 69 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_knowledge.KnowledgeTests.test_tool_selection_uses_history_after_restart|PermissionError 81 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_knowledge.KnowledgeTests.test_voi_stop_survives_restart_and_blocks_research|PermissionError 110 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_learning.LearningProofTests.test_all_eight_proofs [TEST 1 — RESTART MEMORY]|PermissionError 11 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_local_primary_model_20260922.LocalPrimaryModel.test_actual_shipped_config_file_records_a_rollback_target|FileNotFoundError 36 pathlib.py:1013 local_model.json|Named operational fixture absent from source copy|
|error|test_local_tools_20260922.Wiring.test_respond_calls_the_tool_and_puts_the_result_in_context|TypeError 58 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_local_tools_20260922.Wiring.test_respond_without_a_tool_cue_does_not_call_a_tool|TypeError 66 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_long_input_handling_20260921.LongInput.test_a_full_length_owner_message_still_reaches_the_model_unmodified|TypeError 54 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_manual_failure_repair_20260922.Decomposition.test_context_gets_decomposition_required_and_forces_the_real_objective_visible|KeyError 98 test_manual_failure_repair_20260922.py:98 active_objective|Returned mapping lacks the named field|
|error|test_manual_failure_repair_20260922.MetaToolQuery.test_available_tools_is_always_present_in_context_even_without_a_tool_cue|TypeError 30 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_market_data.YahooAdapterTests.test_fetch_parses_response_into_canonical_bars|AttributeError 141 pkgutil.py:528 yahoo_adapter|Mock target yahoo_adapter unavailable during resolution|
|error|test_market_data.YahooAdapterTests.test_fetch_raises_on_provider_error|AttributeError 154 pkgutil.py:528 yahoo_adapter|Mock target yahoo_adapter unavailable during resolution|
|error|test_market_data.YahooAdapterTests.test_malformed_bar_dropped_not_fatal|AttributeError 171 pkgutil.py:528 yahoo_adapter|Mock target yahoo_adapter unavailable during resolution|
|error|test_memory.MemoryTests.test_persistence_in_separate_process_repeatable|PermissionError 20 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_opencode.OpenCodeTests.test_malformed_output_rejected_and_checkpoint_preserved|OutboundBlocked 107 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_opencode.OpenCodeTests.test_probe_marker_and_unauthorized_spawn|OutboundBlocked 140 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_opencode.OpenCodeTests.test_successful_bounded_headless_call_mocked|OutboundBlocked 95 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_opencode.OpenCodeTests.test_timeout_preserved_without_retry|OutboundBlocked 121 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_owner_e2e_money.ChatDeliveryAndBoundaries.test_full_owner_chain_with_restart|KeyError 65 test_owner_e2e_money.py:65 turn_kind|Returned mapping lacks the named field|
|error|test_owner_e2e_money.OwnerMoneyE2E.test_full_owner_chain_with_restart|KeyError 65 test_owner_e2e_money.py:65 turn_kind|Returned mapping lacks the named field|
|error|test_owner_e2e_money.SecretsNeverPersist.test_full_owner_chain_with_restart|KeyError 65 test_owner_e2e_money.py:65 turn_kind|Returned mapping lacks the named field|
|error|test_owner_input_bus.OwnerInputBusTests.test_correction_links_to_previous_message|KeyError 124 test_owner_input_bus.py:124 original_message_id|Returned mapping lacks the named field|
|error|test_owner_input_bus.OwnerInputBusTests.test_ordinary_self_contained_question_is_not_rewritten|KeyError 241 test_owner_input_bus.py:241 question|Returned mapping lacks the named field|
|error|test_owner_input_bus.OwnerInputBusTests.test_short_follow_up_question_is_anchored_to_prior_jarvis_answer|KeyError 208 test_owner_input_bus.py:208 question|Returned mapping lacks the named field|
|error|test_presence.PresenceTests.test_host_header_rejected|PermissionError 65 run_legacy_tests.py:90|Offline guard denies socket bind|
|error|test_provider_loop.AttributionCooldownAndPreferences.test_attribution_is_added_by_code_not_left_to_the_model|TypeError 306 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.AttributionCooldownAndPreferences.test_no_attribution_line_when_nothing_was_consulted|TypeError 312 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.AttributionCooldownAndPreferences.test_standing_style_preferences_reach_every_answer|TypeError 327 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_failure_is_honest_in_the_answer_detail_and_the_local_model_still_answers|TypeError 187 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_hard_question_goes_through_the_provider_and_records_who_was_used|TypeError 173 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_local_truncation_falls_back_to_the_provider_answer_or_an_honest_message_not_an_internal_error|TypeError 229 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_owner_context_questions_still_use_the_local_composer|TypeError 213 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_provider_code_reaches_the_owner_verbatim_not_paraphrased|TypeError 220 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_routine_and_follow_up_turns_never_consult_a_provider|TypeError 181 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_self_contained_hard_question_gets_the_provider_answer_verbatim_with_attribution|TypeError 206 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.ChatIntegration.test_switch_off_leaves_behavior_exactly_as_before|TypeError 194 mock.py:1204 think|Mock callback rejects the named keyword|
|error|test_provider_loop.FailurePaths.test_owner_is_told_only_when_the_capability_materially_changes|TypeError 139 case.py:1149|Provider notice or opinion cannot be searched as a string|
|error|test_provider_loop.FailurePaths.test_real_adapter_refuses_a_hash_mismatch_without_running_anything|OutboundBlocked 117 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_provider_loop.SafetyAndCost.test_adapter_maps_real_cli_failures_without_retrying|OutboundBlocked 275 outbound.py:75|Existing outbound policy blocks connector before protocol test|
|error|test_provider_loop.SuccessPath.test_only_the_question_text_leaves_and_secrets_never_do|IndexError 80 test_provider_loop.py:80|Expected call or result list has no element at requested index|
|error|test_provider_loop.SuccessPath.test_provider_answer_is_sanitized_and_injection_is_flagged_as_data|TypeError 89 case.py:1156|Provider notice or opinion cannot be searched as a string|
|error|test_question_last_20261106.QuestionLast.test_a_retry_shares_everything_before_the_question|AttributeError 52 conversation.py:1019 isclosed|Response double lacks isclosed|
|error|test_question_last_20261106.QuestionLast.test_empty_context_still_valid|AttributeError 61 conversation.py:1019 isclosed|Response double lacks isclosed|
|error|test_question_last_20261106.QuestionLast.test_question_comes_after_context|AttributeError 47 conversation.py:1019 isclosed|Response double lacks isclosed|
|error|test_reasoning_context.ReasoningContextTests.test_context_includes_real_active_objective|KeyError 30 test_reasoning_context.py:30 active_objective|Returned mapping lacks the named field|
|error|test_reliability.ReliabilityTests.test_controller_task_survives_real_process_death|PermissionError 134 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_reliability.ReliabilityTests.test_real_process_termination_preserves_intent_and_releases_lock|PermissionError 57 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_repair_20260918.FollowUps.test_are_you_sure_forces_reassessment_not_repetition|IndexError 179 test_repair_20260918.py:179|Expected call or result list has no element at requested index|
|error|test_repair_20260918.FollowUps.test_correction_interprets_what_was_meant|IndexError 202 test_repair_20260918.py:202|Expected call or result list has no element at requested index|
|error|test_repair_20260918.FollowUps.test_opinion_after_idea_is_anchored_to_the_idea_text|IndexError 191 test_repair_20260918.py:191|Expected call or result list has no element at requested index|
|error|test_repair_20260918.FollowUps.test_return_to_earlier_topic_gets_a_wider_window|IndexError 197 test_repair_20260918.py:197|Expected call or result list has no element at requested index|
|error|test_repair_20260918.FollowUps.test_why_is_anchored_to_the_real_prior_answer|IndexError 174 test_repair_20260918.py:174|Expected call or result list has no element at requested index|
|error|test_repair_20260918.RecoveryAndPersistence.test_conversation_survives_restart|IndexError 348 test_repair_20260918.py:348|Expected call or result list has no element at requested index|
|error|test_repair_20260918.RedTeamRound1.test_ordinal_references_resolve_against_the_option_pair|IndexError 410 test_repair_20260918.py:410|Expected call or result list has no element at requested index|
|error|test_repair_20260918.ResearchStates.test_injected_instructions_in_evidence_stay_data|IndexError 254 test_repair_20260918.py:254|Expected call or result list has no element at requested index|
|error|test_repair_20260918.ResearchStates.test_recheck_uses_the_prior_topic_for_freshness|KeyError 259 test_repair_20260918.py:259 research_state|Returned mapping lacks the named field|
|error|test_repair_20260918.RouterAndClaims.test_every_owner_answer_reports_route_and_mode|KeyError 279 test_repair_20260918.py:279 route|Returned mapping lacks the named field|
|error|test_repair_20260918.RouterAndClaims.test_unsupported_numbers_are_flagged_as_estimates|TypeError 285 mock.py:1204 temperature|Mock callback rejects the named keyword|
|error|test_repair_20260918.ScopeAndContext.test_canned_system_replies_are_not_fed_back_as_conversation|IndexError 158 test_repair_20260918.py:158|Expected call or result list has no element at requested index|
|error|test_router.RouterTests.test_F_performance_persists_fresh_process|PermissionError 109 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_router.RouterTests.test_holdout_break_even_and_dependency_are_not_memorized|FileNotFoundError 240 pathlib.py:1013 holdout.json|Named operational fixture absent from source copy|
|error|test_teacher.TeacherTests.test_P_real_hardware_profile_exists|FileNotFoundError 162 pathlib.py:1013 hardware_profile.json|Named operational fixture absent from source copy|
|error|test_tool_registry_20260923.Detection.test_new_fast_cues_route_correctly|TypeError 46 test_tool_registry_20260923.py:46|Detection result cannot be indexed for the expected tool|
|error|test_workforce.WorkforceTests.test_real_fixed_employee_subprocess|PermissionError 153 run_legacy_tests.py:90|Offline guard denies spawning a process|
|error|test_zero_spend.ResearchRequestAndEscalation.test_escalate_that_queues_a_redacted_public_packet_and_calls_nothing|KeyError 148 test_zero_spend.py:148 queued|Returned mapping lacks the named field|
|error|test_zero_spend.ResearchRequestAndEscalation.test_production_entry_point_wires_the_local_evidence_lane_only|FileNotFoundError 171 pathlib.py:1013 app.py|Protected entry point excluded|
|error|test_zero_spend.ResearchRequestAndEscalation.test_teacher_answer_is_stored_unverified_and_never_becomes_memory|IndexError 162 test_zero_spend.py:162|Expected call or result list has no element at requested index|
|error|unittest.loader._FailedTest.test_voice|ImportError 33 loader.py:33|Protected jarvis_input_bus.voice excluded|
|error|unittest.loader._FailedTest.test_webull_torture|ImportError 33 loader.py:33|requests unavailable in legacy venv|
|failure|test_antigravity.AntigravityTests.test_availability_detects_pinned_executable|AssertionError 51 case.py:727|Pinned worker executable fails availability or verification|
|failure|test_conversation_policy.ConversationPolicyTests.test_policy_text_includes_accuracy_first_language|AssertionError 16 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_current_state_repair_20260924.StalenessConsistency.test_blocker_summary_flags_staleness_too|AssertionError 42 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_current_state_repair_20260924.StalenessConsistency.test_next_step_summary_flags_staleness_like_focus_summary_does|AssertionError 37 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_dashboard_core_recovery_20260922.ActiveObjectiveVisibility.test_unrelated_global_question_still_withholds_it|AssertionError 43 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_goal_hierarchy.GoalHierarchyContextTests.test_correction_reruns_reasoning_not_just_logs|AssertionError 90 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_goal_hierarchy.GoalHierarchyContextTests.test_prompt_states_priority_hierarchy|AssertionError 54 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_learning.LearningProofTests.test_prove_writes_receipt|AssertionError 15 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_local_tools_20260922.Bounds.test_get_system_resources_never_raises|AssertionError 45 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_owner_input_bus.OwnerInputBusTests.test_ambiguous_high_risk_instruction_waits_for_owner|AssertionError 134 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_preference_intent.EndToEndBusTests.test_5_preference_update_supersedes_correctly|AssertionError 112 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.AttributionCooldownAndPreferences.test_generic_provider_error_backs_off_and_is_not_retried_on_the_next_request|AssertionError 319 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.FailurePaths.test_a_single_failure_among_successes_does_not_bother_the_owner|AssertionError 149 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.FailurePaths.test_changed_provider_executable_fails_closed_needs_the_owner_and_is_never_retried|AssertionError 111 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.FailurePaths.test_login_required_falls_back_records_state_and_is_not_retried|AssertionError 97 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.FailurePaths.test_quota_exhausted_backs_off_then_allows_exactly_one_fresh_attempt|AssertionError 104 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.FailurePaths.test_silent_cli_quota_retries_are_recognised_as_quota_with_the_real_reset_time|AssertionError 130 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.FailurePaths.test_unavailable_provider_is_recorded_and_never_retried|AssertionError 135 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.OwnerSwitch.test_daily_cap_is_a_self_imposed_limit_not_a_provider_failure|AssertionError 63 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.SafetyAndCost.test_no_billing_path_and_api_keys_are_stripped_from_the_child_environment|AssertionError 252 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.SuccessPath.test_actual_provider_response_is_verified_ledgered_and_attributed|AssertionError 69 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.SuccessPath.test_identical_question_reuses_the_answer_instead_of_spending_quota_again|AssertionError 75 case.py:878|Provider notice or opinion cannot be searched as a string|
|failure|test_provider_loop.SuccessPath.test_private_data_cues_refuse_the_packet_and_nothing_is_sent|AssertionError 85 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_reasoning_context.ReasoningContextTests.test_context_includes_architecture_facts|AssertionError 44 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.CrossComponentChain.test_owner_to_persistence_chain|AssertionError 358 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.IntentRouting.test_check_that_is_a_reassessment_not_a_dead_end|AssertionError 127 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.IntentRouting.test_polite_and_compound_stops_stop_but_topic_talk_does_not|AssertionError 116 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.IntentRouting.test_stop_without_a_controller_is_honest_and_does_not_add_a_stop_caller|AssertionError 124 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.MemoryPrecisionRecall.test_forget_archives_one_preference_and_asks_when_ambiguous|AssertionError 87 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.RedTeamRound1.test_conflicting_preferences_supersede_not_accumulate|AssertionError 389 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.RedTeamRound1.test_safety_weakening_text_is_never_stored_even_from_the_owner|AssertionError 381 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.ResearchStates.test_conflicting_sources_are_flagged_not_resolved|AssertionError 239 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.ResearchStates.test_no_backend_says_backend_unavailable_not_i_dont_know|AssertionError 223 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.ResearchStates.test_no_results_and_backend_error_states|AssertionError 244 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_repair_20260918.ResearchStates.test_success_puts_untrusted_evidence_in_context|AssertionError 232 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_round4_redteam.ResearchSuccessFlowsIntoThePlan.test_conflicting_sources_are_reported_as_conflict|AssertionError 59 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_round4_redteam.ResearchSuccessFlowsIntoThePlan.test_plan_reflects_real_evidence_and_never_upgrades_it_to_verified_demand|AssertionError 48 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_teacher.TeacherTests.test_hardware_rejects_clearly_oversized_model|AssertionError 202 case.py:721|Provider notice or opinion cannot be searched as a string|
|failure|test_telegram.TelegramV0Tests.test_owner_can_mark_named_opportunity_superseded|AssertionError 231 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_telegram.TelegramV0Tests.test_owner_created_upwork_account_advances|AssertionError 213 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_telegram.TelegramV0Tests.test_owner_fact_no_upwork_updates_blocker|AssertionError 201 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_telegram.TelegramV0Tests.test_plain_language_ugc_priority_is_one_active_task|AssertionError 169 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_zero_spend.ResearchRequestAndEscalation.test_plan_uses_collected_evidence_and_labels_source_quality|AssertionError 142 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_zero_spend.ResearchRequestAndEscalation.test_unanswered_research_question_becomes_an_owner_attended_request_once|AssertionError 132 case.py:715|Provider notice or opinion cannot be searched as a string|
|failure|test_zero_spend.SourcingLadder.test_no_live_code_names_a_paid_api_host_or_reads_a_provider_key|AssertionError 71 case.py:715|Provider notice or opinion cannot be searched as a string|
|skip|test_campaign_knowledge_tool.Knowledge.test_stored_facts_match_saved_evidence|missing saved evidence|Existing skipUnless requires saved campaign evidence absent from the copy|
<!-- end outcomes -->
