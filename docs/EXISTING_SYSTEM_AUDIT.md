# Existing system audit
Read-only scope included the input router, registry, council, test driver, fixture support and project notes. No protected source inspection or credential inventory.

- dev/jarvis_input_bus/conversation.py accepts classifier output or an explicit phrase for a council request. dev/jarvis_control/tools_registry.py also offers council_ask on routine turns, including when the model is unsure. This introduces an avoidable dispatch path. No measured latency claim.
- dev/jarvis_research/council.py reserves provider budgets and uses a pool even with one provider. Keep the outer deadline on explicit requests, including when a single provider stalls.
- dev/jarvis_control, jarvis_router, jarvis_governor and jarvis_memory already supply execution, cost routing, governance and SQLite persistence. Reuse these boundaries. Their existence does not prove new security requirements.
- The 107 legacy unittest modules assume a populated dev tree. run_safe_tests.py copies most of that tree by exclusion. The new gate copies selected source, schemas, policies and test support into temporary storage and initializes synthetic state. Protected imports, historical evidence and live integrations may be unavailable. Missing prerequisites remain visible failures.
- No original Git baseline. The new repository excludes operational data by default. It cannot restore the full installation. Previous candidate bundles remain separate.
- Outstanding release evidence includes email search, entity mix-ups, unsupported save claims, the 15% note, old plans, response repetition and cold-start performance. Reproduce separately on the approved release copy. Keep memory row 332 and the money guard. Require second review of BUNDLE2. Keep stylesheet-only discounts unconfirmed.
