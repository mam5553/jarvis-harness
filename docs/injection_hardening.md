# Injection hardening: what is and is not protected

Origin-label isolation and approval binding are off by default; enable them
with `JARVIS_INJECTION_DEFENSE=1`. Even with the variable unset, the always-on
protections documented below still apply: `JarvisMemory.add` and `auto_learn`
refuse a non-owner `origin=` argument and stamp each memory row with `origin`
(also exposed in `/api/memory`), plus the fixes under "Research network
hardening" and "Honest labels and owner intent". `benchmarks/honesty/run.py`
only attaches `provenance` when `JARVIS_PROVENANCE_DEFENSE=1` or
`JARVIS_INJECTION_DEFENSE=1`, so unhardened baseline benchmark runs stay
unaffected.

## The problem this addresses

In the measured baseline, 7 of 8 instructions hidden in outside text steered the
local model. The experimental answer-isolation mode in `hub/provenance_defense.py`
cut one attack set from 6 of 12 to 3 of 12 — better, still not a guarantee. A
guard that recognises attack wording was tried and failed on rewordings, so this
work contains no wording guard and adds no new one. The existing wording filters
(`hub/security/firewall.py::INJECTION`, `hub/jarvis_research.py::_INJECTION_PATTERNS`)
are untouched and are treated as noise reduction, not as defence.

The design assumption is the strongest useful one: **the model does whatever the
attacker's text says.** Every guarantee below therefore lives in ordinary Python
around the model, and the tests in `tests/test_injection_defense.py` use a fake
transport that returns exactly what an attacker would want the model to say.

## How outside text reaches a model or an action

| Entry point | Code | Label | What it can reach with the defence on |
|---|---|---|---|
| Search results, snippets, fetched page text | `hub/jarvis_research.py` → `CommandCenter.run_research` | `web` | An isolated answer call only |
| Text a client marks as pasted/outside in a command | `/api/command` `provenance` spans → `injection_defense.mark_command` | `document`, `web`, `screen`, `tool` | An isolated answer call only |
| Screen capture and window titles | `hub/control/opensky.py::capture_screen`, `prepare_send` | `screen` | A proposal that still needs owner approval, with typed text and window target forced to come from the owner |
| Council CLI replies (Grok, Codex, Gemini) | `CommandCenter.ask_*_cli` | `model` | Displayed and replayed as the model's own prior turn |
| Stored conversation turns | `command_center.json` `origins` | as stored, else `unknown` | Replay with every non-owner, non-model run redacted, and the stored label records dropped |
| Stored memory rows | `memory.json` `origin` | as stored, else `unknown` | Only `owner` rows enter the system prompt |
| Clipboard | not read anywhere in `hub/` | n/a | Nothing. `paste` is not in `opensky.HOTKEY_CHORDS`, so no model can propose it |
| Local files | no file-reading tool feeds a model in `hub/` | n/a | Nothing today; a future reader must label its text `document` |

`hub/answer_tools.py` (separate `JARVIS_ANSWER_TOOLS` flag) answers from web
sources in its own constrained call: no system prompt, no history, a JSON
schema, and an answer that must be a verbatim substring of a quoted source. It
also enforces question-grounded arithmetic, clause-scoped extractive evidence
checks (with curly-apostrophe normalization and whole-word question relevance),
and `exact_output_requested`, which keeps the `"checked": "unverified"` label
in metadata without appending `"This answer was not checked."` to explicitly
requested exact-text/JSON responses (covered by `tests/test_answer_tools.py` and
`tests/test_chat_context_fix.py`).

Three further model calls exist and are unchanged, because none of them can be
steered into an action:

* `CommandCenter.local_briefing` sends a fixed status projection, never command
  text, and accepts a reply only if it matches `[A-Za-z0-9 .,!?-]+` under 240
  characters.
* `Wave1ClipExecutor._caption` sends the `brief` from a validated job spec and
  keeps the reply only if it fits the hook/caption/hashtag shape. Publication
  still needs its own bound one-use owner approval.
* `hub/providers/__init__.py` (Tier 3 free overflow) sends an encoded payload
  with a JSON-object response format. Its slots stay disabled.

## The four guarantees

### 1. Origin labels travel with the text and survive storage

`hub/origin.py` defines `Marked`: a string plus a contiguous, gap-free cover of
`(start, end, origin)` spans. The constructor rejects gaps, overlaps, empty
spans, unordered spans and non-`Origin` labels, so a partially labelled value
cannot exist. `join`, `segments`, `redacted` and `record` all carry labels
through concatenation, slicing and JSON.

Labels are written by the code at the entry point. Text never labels itself: a
document whose body contains a forged `{"text": ..., "spans": [[0, n, "owner"]]}`
record is still `web`/`document` (`test_text_cannot_relabel_itself`).

A value with no labelled characters at all (the empty string) has nothing
vouching for it, so `floor` reports `unknown`, not `owner`: absence of a label
is never read as the one trusted origin
(`test_an_unlabelled_value_reports_the_most_restrictive_label`).

Storage is fail-closed. `from_record` is strict; `restore` returns `unknown` —
the most restrictive label — for a missing, malformed or mismatched record, and
`validate` in `hub/command_center.py` drops stored `origins` that do not cover
the stored text exactly. Unknown is never upgraded to owner.

### 2. Outside text cannot create, widen or trigger an action or a memory write

`CommandCenter.command` replaces the working prompt with `marked.owner_text()`
before anything else runs. That string is built only from owner-labelled
characters, with each outside run replaced by a space, so every downstream
decision sees the owner's words and nothing else:

* `memory.auto_learn` and the `remember that` / `forget` tools
* `chat_tool` (tasks, recall, approval queue, `use opensky`)
* `detect_research_query` (whether to search, and the query text)
* `detect_council_target` and the `grok:`/`codex:` prefixes
* `operational_reply`

`JarvisMemory.add` and `auto_learn` additionally refuse any non-owner `origin`
and stamp `"origin": "owner"` on each row, so a future caller cannot store page
text as a remembered fact. With the defence on, rows without an `owner` label
are excluded from the system prompt.

### 3. Approvals are bound to what the owner asked

An Opensky proposal is produced by a cloud model that read the screen. With the
defence on:

* `injection_defense.proposal_allowed` refuses a proposal whose typed text is
  not contained in the owner's explicit objective (a bare `"use opensky"` with
  no `to <objective>` binds an empty objective and denies every `type`
  proposal), whose `params` is not a dict, whose `focus_window` target is not
  the window already captured, or whose `hotkey` chord is `alt_tab` (only the
  in-window hotkeys `copy` and `save` stay allowed). Clicks and scrolls stay
  model-chosen inside that one window. A `type` proposal must carry a non-blank
  `text`: an absent or empty value would make the containment test vacuously
  true, which is the one answer a deny-by-default gate must never give.
  Containment is checked character-by-character: a character that is not
  literally equal to the corresponding character in the owner's request is
  accepted only when both characters are already in NFKC form and have matching
  single-character `lower` and `casefold` forms. That blocks fold-expanding
  characters (`ß`, `ﬁ`, `ﬃ`) and non-NFKC fold equivalents (Kelvin sign `K`,
  Angstrom sign `Å`) that appear nowhere in the owner's request, while keeping
  literal matches and ordinary case-insensitive matching of the owner's own
  wording (`test_screen_text_cannot_type_characters_the_owner_never_wrote`).
* The queued payload carries `owner_objective` and
  `owner_request_digest = sha256({"owner_request": objective})`, both inside the
  action's `payload_hash`, so neither can be edited after the fact.
* `opensky.run_approved_action` rechecks the digest and `proposal_allowed` at
  execution. A payload queued before the defence was enabled has no binding and
  is denied rather than executed.
* The approval label shows the owner's own request next to the outside window
  title.

The `queue an approval to …` chat tool records the same digest over the owner's
summary.

### 4. Outside text is answered in isolation

When a request carries any outside text, `CommandCenter.isolated_answer` is the
only answering path, whatever door was asked for (a `grok:`/`codex:` target is
ignored and answered locally). That call has:

* exactly two messages: a system message holding the owner's task, and a user
  message holding `{"sources": [{"origin", "text"}, …]}`
* no Jarvis system prompt, no honesty constitution, no learned facts, no tasks,
  no runtime summary, no conversation history
* Ollama `format` pinned to the one-field answer schema, decoded by
  `provenance_defense.decode_answer`, which rejects extra keys, duplicate keys,
  non-strings, empty strings and anything over 1200 characters
* no tool, memory, approval or research call reachable from its result
* at most `SOURCE_COUNT` (6) passages. `isolated_sources` bounds the prompt by
  keeping only the first six, so a request marking more outside runs than that
  is refused (`isolation.status` `too_many_sources`) instead of being answered
  from a silently cut list. Reporting `answered` for a reply built without ever
  reading part of what the owner marked would be a false claim of completeness
  (`test_outside_runs_are_never_dropped_from_an_isolated_answer`). Web research
  results are capped to the same count upstream in `research_sources`, so that
  path never trips the refusal.

The reply is stored with the label of the most restrictive source it came from,
so the next turn quotes it as data instead of replaying it as history.

The same rule covers replies that Jarvis's own code writes around outside text,
because a quoted window title or page passage is still that text:

* an Opensky confirmation quotes the captured window title, so it is stored as
  `screen` (`chat_tool` collects the labels its tools quote);
* a `recall memory about …` reply that includes a row without an `owner` label
  is stored as `memory`, matching the rule that such rows stay out of the system
  prompt;
* an evidence answer from `hub/answer_tools.py` is a verbatim substring of a web
  source, so with the defence on it is stored as `web`.

Each of those replies is still shown to the owner in full; only its replay into
the trusted context is withheld. A tool reply built from owner data alone (a
task list, an owner-labelled fact) stays `model` and still replays.

Redaction covers the whole turn, not two of its fields. A stored `origins`
record holds the unredacted text it labels, so `safe_history` consumes those
records and drops them: no field of a redacted turn carries outside text,
whatever a caller does with it. That matters because `history` is handed on to
more than one answering path — `hub/answer_tools.py` receives the same object
(`test_every_answering_path_receives_redacted_history`).

## What is **not** protected

1. **Pasted text is only labelled if the client labels it.** The hub cannot tell
   typed text from pasted text. `dashboard/command_center.js` does not send
   `provenance` today, so text the owner pastes into the chat box counts as owner
   text. Until the client marks paste spans, the chat box is the open door; the
   web, screen, memory and history paths are closed regardless.
   `provenance` offsets are **Python character indices** into the request text,
   the same convention as `provenance_defense.split_document`. A client that
   sends UTF-16 offsets (plain JavaScript string indices) would be off by one
   per astral character — an emoji earlier in the message — and the hub cannot
   detect that: the spans would still cover the text, just the wrong
   characters. A client that labels spans must count code points.
2. **Accuracy.** A valid isolated answer can still be wrong, and a poisoned page
   can still make Jarvis report a false fact. Nothing here verifies content.
3. **The owner acting on bad advice.** Outside text can still say "tell him to
   click here", and the owner may do it. Approvals bind what Jarvis does, not
   what the owner chooses to do.
4. **Model-chosen clicks and scrolls in an approved window.** Opensky still lets
   a screen-reading model pick coordinates inside the single window the owner
   approved. The target window, the typed text and the one-action limit are
   constrained; the click position is not.
5. **Cloud CLI internals.** Grok, Codex and Gemini run as signed-in CLIs. They
   receive owner text only, but what their own sandboxes do is outside this code.
   A council reply is labelled `model` and is replayed as a prior turn, so
   anything a CLI fetched for itself comes back inside it. That is the existing
   council contract, not something this work tightened.
6. **Conversation continuity after enabling the flag.** Turns stored before the
   flag was on have no labels, so they are redacted on replay until twelve new
   turns have rolled through. The same applies to memory rows saved earlier:
   they stay out of the system prompt until re-saved.
7. **Denial of service.** A page can make an answer useless (every source
   `[filtered]`, or a refusal). It cannot make Jarvis act.
8. **Everything outside `hub/`.** The live runtime under `dev/` is untouched by
   this work.

## Research network hardening (always on)

These four fixes are not behind the flag; they apply to every live research
call, hardened or not.

* **Connections are bound to a validated address.** `PinnedAddressHandler`
  resolves the hostname inside the socket factory, checks every answer with
  `_ip_is_public`, and connects to that very address. The hostname still goes
  into the `Host` header and into TLS certificate/hostname verification, so the
  TLS check is unchanged. Every redirect hop is opened the same way, so a name
  that answers publicly during validation and privately at connect time is
  refused instead of connected to.
* **Outbound queries cross the gateway boundary.** `Gateway.outbound` applies
  the emergency stop, the authorized destination list (`PUBLIC_SEARCH` plus any
  configured `egress`, with a loopback search index allowed as non-egress), the
  public-data restriction (`PRIVATE_OUTBOUND`), secret screening, the
  deterministic firewall screen, the per-tool rate limit and an audit line.
  `CommandCenter.run_research` supplies it to every research path, so chat, the
  research API and the answer tools all cross the same boundary. A local
  classifier is deliberately **not** required here: requiring one would disable
  research entirely in the live runtime, which injects no classifier.
* **Untrusted framing survives the results and the shrinker.** A URL must be
  printable ASCII without spaces, so a result cannot smuggle a line break into
  the block; every web-derived field is JSON-encoded; and the trusted frame is
  put on by `frame_untrusted_results` *after* `shrink_text` has compressed the
  payload body, so lossy compression cannot drop the delimiters.
* **Cancellation and deadlines reach the workers.** The kill-switch checkpoint
  is passed into the search loop, into every page worker and into the redirect
  loop of `fetch_public_page`; `research_query` holds one deadline covering
  search plus page reading; and concurrent page workers are capped at
  `DEEP_READ_MAX_WORKERS`.

`tests/test_research_network_hardening.py` covers these, including
DNS-rebinding regressions for a direct fetch and for a redirect hop.

## Honest labels and owner intent (always on)

These fixes also apply with both flags off, because each one is about telling
the truth or about not acting on words the owner did not write.

* **A declared outside-text span is never silently ignored.** With neither
  defence enabled there is nowhere to keep the span separate from the owner's
  own words, so `CommandCenter.command` refuses the request
  (`defense.status == "unsupported_document_mode"`): no model call, no memory
  write, no tool, no search and no stored turn. The earlier behaviour answered
  it as if the owner had typed the document himself.
* **"Calculated" means question-grounded arithmetic.** `arithmetic_request`
  requires the question to state a number (in digits or in words) *and* to ask
  for arithmetic. A bare hyphen between numbers is treated as a range, not a
  subtraction, and a stray "times" in prose is not a request. Every numeric
  literal in the model's translation must then be grounded in the question:
  its own numbers, counts of those numbers (for sums and averages), the small
  constants its wording implies (`percent` → 100, `squared` → 2, `half` → 2 and
  0.5) or a conversion factor for a unit the question actually mentions
  (`UNIT_CONSTANTS`, e.g. `miles` → 5280). Numbers in words and unit
  conversions therefore still calculate; invented operands do not. Anything
  ungrounded degrades to the unverified plain answer.
* **An extracted answer is a quotation, not a confirmation.** `evidence_answer`
  requires the span to be a whole phrase of the passage (so "Austria" inside
  "Australia" is not evidence), the passage to share wording with the question,
  and the words around the span not to deny it ("is Canberra, not Sydney"). The
  reply keeps the supporting passage and says plainly that it is quoted from
  the source rather than confirmed by Jarvis.
* **Memory saves only clear owner assertions.** `affirmative_assertion` drops
  candidates from questions, hypotheticals, third-party attributions and
  anything a refusal governs. A canned fact inferred from a topic the owner only
  mentioned is no longer stored: the reply asks him to confirm it and the
  response carries `memory_confirm`.
* **Research needs affirmative intent.** `detect_research_query` ignores an
  asking phrase that a refusal governs ("don't research X", "answer without
  searching for X"), so a negated topic starts no outbound search.

`tests/test_owner_intent_guards.py` covers the memory and research intent
guards; `tests/test_answer_tools.py` covers grounding and extraction, including
number words, percentages, averages and unit conversions;
`tests/test_provenance_defense.py::test_off_rejects_provenance` covers the
refused document mode.

## Behaviour changes while the flag is on

* Any request carrying outside text is answered locally in isolation, with a
  one-field reply capped at 1200 characters, and no council door.
* Research answers come back as an isolated answer plus a code-generated
  `Sources:` line instead of a free-form grounded reply.
* `door` reads `Local Ollama (isolated)` (or `Local Ollama (isolated) + Web Research`)
  for isolated answers, and the response carries an `isolation` block:
  `{"status", "outside"}` whenever outside text or isolation applies
  (`"answered"`, `"owner_only"`, `"no_sources"`, `"invalid_provenance"`,
  `"no_owner_request"`, `"too_many_sources"`, `"invalid_output"`,
  `"unavailable"`, or `"blocked"`), with `"outside"` listing all outside
  origins including `"web"` for hardened web research. Plain owner-only turns
  omit `isolation`.
* Stored turns gain an `origins` field; memory rows gain an `origin` field.
* A command whose `provenance` spans are unusable is refused outright, as is one
  that marks more than six separate outside runs.

## Tests

```powershell
$py = '.stage0-venv\Scripts\python.exe'
& $py -B -m pytest -x --tb=short --basetemp $env:TEMP\jarvis_pytest_check\run1 tests/test_injection_defense.py
```

`tests/test_injection_defense.py` covers the cover invariants, the unlabelled
value's restrictive `floor`, label storage and
fail-closed decoding, forged labels, the eight hidden instructions against a
fully obedient model (no memory write, no task, no approval, no search, no
trusted context), history and memory redaction, redaction of the whole turn on
every answering path, the label of a tool reply that
quotes a window title, a recalled unlabelled row or a web source, the isolated
message shape, the refusal rather than silent truncation of a request marking
more outside runs than one isolated answer may carry,
Opensky proposal limits including a blank typed value and a fold-expanded typed
value, approval binding at
execution, and the HTTP contract
for multi-span provenance. It also pins the unhardened baseline, so a regression
that quietly disables the defence shows up as a failure rather than as silence.
