"""Owner-local, bounded non-private memory and atomic JSON storage."""

import json
import os
from pathlib import Path
import re
import tempfile
from threading import RLock
import unicodedata
from datetime import datetime, timezone
from uuid import uuid4

from hub.origin import Origin, OriginDenied

CATEGORIES = ("preference", "project", "goal", "general", "rule")
ORIGINS = tuple(str(origin) for origin in Origin)

# Conservative screening of free-form owner data before persistence or model use.
RESTRICTED = re.compile(
    r"\b(?:owner[ _-]?code|private[ _-]?code|password|passphrase|(?<!paid )(?<!no )api[ _-]?key(?!s\b)|"
    r"access[ _-]?token|refresh[ _-]?token|bearer|wallet[ _-]?key|private[ _-]?key|"
    r"seed[ _-]?phrase|social security|ssn|credit[ _-]+card[ _-]+number|wallet[ _-]+recovery[ _-]+(?:code|phrase)|date of birth|dob)\b"
    r"|\b(?:sk-|ghp_|github_pat_|AIza|AKIA|eyJ)[\w.-]{10,}"
    r"|-----BEGIN|\b[0-9a-f]{32,}\b|\b(?:token|secret|pin|credential)\s*(?:is|=|:)\s*\S+"
    r"|[\w.+-]+@[\w.-]+\.[a-z]{2,}"
    r"|(?<!\w)(?:\+?\d[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?!\w)"
    r"|\b\d{3}-\d{2}-\d{4}\b|\b(?:\d[ -]?){13,19}\b"
    r"|\b\d{1,4}[/-]\d{1,2}[/-]\d{1,4}\b"
    r"|\b\d+\s+(?:[\w.-]+\s+){1,5}(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|court|ct|blvd|way)\b"
    r"|^\s*(?:debt|salary|income|revenue|balance)\b.{0,30}\b(?:hundred|thousand|million)\b"
    r"|^\s*(?:debt|balance|revenue|income|payoff|salary|target|budget)\b[^.\n]{0,30}(?:[$£€]\s*\d|[1-9]\d{2,})"
    r"|\b(?:revenue|income|profit)\s+split\b[^.\n]{0,20}\d|\b\d{1,2}\s*/\s*\d{1,2}\s*split\b"
    r"|\b\d[\d,.]*\s*%\s*(?:debt|revenue|income|split|salary)\b",
    re.I | re.S,
)


# Owner-linked financial facts are sensitive regardless of amount or word order.
OWNER_REFERENCE = re.compile(
    r"\b(?:my|mine|our|ours|owner['’]s|owner (?:has|holds|owns|earns|owes)|belongs? to me|belongs? to us|owned by me|owned by us)\b",
    re.I,
)
FIRST_PERSON = re.compile(r"\b(?:i|we)\b", re.I)
OTHER_PERSON_ACCOUNT = re.compile(
    r"\b(?:your|his|her|their)\s+(?:\w+\s+){0,2}(?:wallets?|accounts?|cards?|balances?)\b",
    re.I,
)
FIRST_PERSON_FINANCIAL_FACT = re.compile(
    r"\b(?:i|we)\s+(?:currently\s+)?(?:have|hold|own|keep|owe|earn|receive|bank|invest|possess)\b",
    re.I,
)
FINANCIAL_REFERENCE = re.compile(
    r"\b(?:accounts?|checking|savings|balances?|limits?|holdings?|wallets?|"
    r"cards?|income|salary|wages?|earnings?|pay[ -]?checks?|take[ -]home pay|net pay|"
    r"direct deposit|pension|revenue|profit|budget|payoff|"
    r"earn|earned|owe|owed|owing|debts?|loans?|mortgage|nest egg|401k|retirement|"
    r"portfolio|investments?|assets?|net worth|crypto|banking|bank|cash|funds|recovery\s+(?:codes?|phrases?))\b",
    re.I,
)


MONEY_AMOUNT = re.compile(
    r"[$£€]\s*\d|\b\d[\d,.]*\s*(?:dollars?|cents?|euros?|pounds?|usd|gbp|eur|k)\b|\b(?:hundred|thousand|million)\b",
    re.I,
)


OWNER_MONEY_HOLDING = re.compile(
    r"\b(?:i|we)\s+(?:currently\s+)?(?:have|hold|own|possess|make|made|receive|received|am paid|get paid|was paid|were paid|are paid)\s+"
    r"(?:[$£€]\s*\d|[\w .,-]{1,60}\b(?:dollars?|cents?|euros?|pounds?|usd|gbp|eur)\b)",
    re.I,
)


TEACHING_FINANCIAL = re.compile(
    r"\bcontext\s+limits?\b|\baccounts?\s+login\b|\bwave\s+\d+\s+income\b",
    re.I,
)


def safe_text(text, limit=None):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Enter non-private text.")
    text = text.strip()
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
    if (
        (limit is not None and len(text) > limit)
        or RESTRICTED.search(normalized)
        or OWNER_MONEY_HOLDING.search(normalized)
        or (
            FINANCIAL_REFERENCE.search(normalized)
            and (
                OWNER_REFERENCE.search(normalized)
                or FIRST_PERSON_FINANCIAL_FACT.search(normalized)
                or (
                    FIRST_PERSON.search(TEACHING_FINANCIAL.sub(" ", normalized))
                    and not OTHER_PERSON_ACCOUNT.search(normalized)
                    and FINANCIAL_REFERENCE.search(
                        TEACHING_FINANCIAL.sub(" ", normalized)
                    )
                )
            )
        )
    ):
        raise ValueError("Text is too long or contains restricted private information.")
    return text


def require_owner_origin(origin):
    """Memory records what the owner told Jarvis. Outside text never writes.

    This holds whether or not the injection defence is enabled: no caller has
    ever been allowed to store text Jarvis read somewhere else as a fact.
    """
    if origin is not Origin.OWNER:
        raise OriginDenied("only owner text can be written to memory")


def new_item():
    return {"id": str(uuid4()), "created_at": datetime.now(timezone.utc).isoformat()}


def item_metadata(item):
    ident, created = item["id"], item["created_at"]
    if not isinstance(ident, str) or not re.fullmatch(r"[a-f0-9-]{32,36}", ident):
        raise ValueError("Invalid local item ID.")
    if not isinstance(created, str) or datetime.fromisoformat(created).tzinfo is None:
        raise ValueError("Invalid local item timestamp.")
    return {"id": ident, "created_at": created}


class LocalJSON:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = RLock()

    def read(self, seed):
        with self.lock:
            try:
                return json.loads(self.path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                state = seed()
                self.write(state)
                return state

    def write(self, state):
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=self.path.parent, delete=False
                ) as stream:
                    tmp = Path(stream.name)
                    json.dump(state, stream, ensure_ascii=False, allow_nan=False)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(tmp, self.path)
            finally:
                if tmp is not None:
                    tmp.unlink(missing_ok=True)


def seed_memory():
    return {
        "owner_profile": {
            "name": "Owner",
            "location": "UTC",
            "machine": "local-host (Windows, local Windows workstation)",
            "communication_style": "Warm, direct, concise, action-oriented chief-of-staff tone. No generic chatbot boilerplate. Prefers concrete next steps.",
            "operating_style": "Low-touch automation that runs reliably; privacy-first; capital preservation over reckless bets.",
        },
        "mission_and_waves": {
            "summary": "Local-first, open-source-first AI operating system (zero required paid API keys) built to execute Owner's 4-Wave income sequence with $0 extra upfront spend and reinvest profits.",
            "waves": [
                "Wave 1 (Active Focus): Local clipping & AI UGC content drip + 14-day $0 organic Instagram brand test.",
                "Wave 2: local service business automation offers.",
                "Wave 3: White-label project app productization & client onboarding.",
                "Wave 4: Field blueprint & mentorship powered by POV content.",
                "Bonus Lane: Paid AI evaluation / trusted-tester work.",
            ],
        },
        "rules_and_boundaries": [
            "Never spend money, send external messages, post publicly, or move funds without Owner's explicit approval.",
            "Never use Claude for Jarvis work (Claude is reserved for Owner's separate project app).",
            "No VPN or geo-bypass workarounds.",
            "Keep private financial figures, credentials and secrets strictly locked in Owner Private Vault.",
            "Prefer Local Ollama first, then Codex CLI (heavy coding) or Grok CLI (research/planning) via AI Council.",
        ],
        "learned_facts": [],
    }


class JarvisMemory(LocalJSON):
    def __init__(self, directory, screen=safe_text):
        super().__init__(Path(directory) / "memory.json")
        self.screen = screen

    def snapshot(self, *, read_only=False):
        with self.lock:
            state = (
                json.loads(self.path.read_text(encoding="utf-8"))
                if read_only
                else self.read(seed_memory)
            )
            # Only trusted seed fields and individually screened learned facts flow out.
            snapshot = seed_memory()
            if (
                not isinstance(state["learned_facts"], list)
                or len(state["learned_facts"]) > 50
            ):
                raise ValueError("Invalid memory.")
            for fact in state["learned_facts"]:
                safe_text(fact["text"], 240)
                self.screen(fact["text"])
                snapshot["learned_facts"].append(
                    {
                        **item_metadata(fact),
                        "text": fact["text"],
                        "category": fact.get("category")
                        if fact.get("category") in CATEGORIES
                        else "general",
                        # A row stored without a label is unknown, never owner.
                        "origin": fact.get("origin")
                        if fact.get("origin") in ORIGINS
                        else str(Origin.UNKNOWN),
                    }
                )
            return snapshot

    def add(self, text, category="general", *, origin=Origin.OWNER):
        require_owner_origin(origin)
        text = safe_text(text, 240)
        self.screen(text)
        if category not in CATEGORIES:
            raise ValueError("Invalid memory category.")
        with self.lock:
            state = self.snapshot()
            if len(state["learned_facts"]) >= 50:
                raise ValueError("Memory is full. Forget a fact first.")
            state["learned_facts"].append(
                {
                    **new_item(),
                    "text": text,
                    "category": category,
                    "origin": str(Origin.OWNER),
                }
            )
            self.write(state)
            return state

    def forget(self, query, *, exact=False):
        query = (
            query.casefold()
            if re.fullmatch(r"[a-f0-9-]{32,36}", query)
            else safe_text(query).casefold()
        )
        if len(query) < 3:
            raise ValueError("Forget query must contain at least three characters.")
        with self.lock:
            state = self.snapshot()
            facts = state["learned_facts"]
            remaining = [
                fact
                for fact in facts
                if query != fact["id"]
                and (exact or query not in fact["text"].casefold())
            ]
            count = len(facts) - len(remaining)
            state["learned_facts"] = remaining
            if count:
                self.write(state)
            return state, count

    def auto_learn(self, prompt, *, tag="", origin=Origin.OWNER):
        require_owner_origin(origin)
        candidates = extract_auto_learned_facts(prompt)
        if not candidates:
            return []
        saved = []
        with self.lock:
            state = self.snapshot()
            existing = {f["text"].casefold() for f in state["learned_facts"]}
            for fact, category in candidates:
                if category not in CATEGORIES:
                    continue
                if tag:
                    fact = f"{fact} [{tag}]"
                if len(state["learned_facts"]) >= 50:
                    break
                try:
                    clean = safe_text(fact, 240)
                    self.screen(clean)
                except Exception:
                    continue
                if clean.casefold() in existing:
                    continue
                state["learned_facts"].append(
                    {
                        **new_item(),
                        "text": clean,
                        "category": category,
                        "origin": str(Origin.OWNER),
                    }
                )
                existing.add(clean.casefold())
                saved.append(clean)
                if len(saved) >= 2:
                    break
            if saved:
                self.write(state)
        return saved


# --- Owner intent screening -------------------------------------------------
# A side effect that the owner never asked for is a bug, so a mention, a
# question, a hypothetical or a refusal must not trigger one. `negated_before`
# is shared with the outbound-research check in hub.command_center.

NEGATION_BEFORE = re.compile(
    r"\b(?:not|never|no|none|don'?t|do not|does not|did not|didn'?t|won'?t|"
    r"would not|wouldn'?t|cannot|can'?t|stop|stopped|avoid|skip|hold off|"
    r"refrain from|instead of|rather than|without|unless)\b[^.!?;,\n]*$",
    re.I,
)
QUESTION_CLAUSE = re.compile(
    r"^(?:do|does|did|is|are|was|were|am|can|could|should|would|will|shall|"
    r"have|has|had|what|why|how|who|whom|whose|when|where|which)\b",
    re.I,
)
HYPOTHETICAL_CLAUSE = re.compile(
    r"\b(?:if i (?:said|say|tell|told|were|ask|asked|wanted)|suppose|supposing|"
    r"hypothetical(?:ly)?|imagine|what if|pretend|for example)\b",
    re.I,
)
ATTRIBUTED = re.compile(
    r"\b(?:someone|somebody|people|a friend|an article|a post|a video|reddit|"
    r"twitter|youtube|tiktok|he said|she said|they said|i heard|i read|i saw|"
    r"mentioned|rumou?r)\b",
    re.I,
)
OWNER_INTENT = re.compile(
    r"\b(?:i want|we want|i'?d like|i would like|i need|we need|my goal is|"
    r"our goal is|please|let'?s|make sure|ensure|always|from now on|go ahead|"
    r"look into|do research|research|find|start|keep|focus on|you must|"
    r"you should|i expect|never bluff|remember that|note that|be \d{1,3}%)\b",
    re.I,
)


def negated_before(text, position):
    """True when a refusal or prohibition governs the phrase at `position`."""
    return bool(NEGATION_BEFORE.search(text[:position].replace("\u2019", "'")))


def _sentences(text):
    return [part for part in re.split(r"(?<=[.!?])\s+", text) if part.strip()]


def affirmative_assertion(sentence, position):
    """True when the phrase at `position` is the owner's own plain statement."""
    stripped = sentence.strip()
    return not (
        stripped.endswith("?")
        or QUESTION_CLAUSE.match(stripped)
        or HYPOTHETICAL_CLAUSE.search(sentence)
        or ATTRIBUTED.search(sentence)
        or negated_before(sentence, position)
    )


_AUTO_LEARN_RULES = (
    (
        re.compile(
            r"\b(?:100%\s+honest|always\s+be\s+honest|never\s+bluff|honest\s+on\s+what\s+you\s+can)\b",
            re.I,
        ),
        "preference",
        "Owner requires 100% honesty about real tool capabilities and zero bluffing.",
    ),
    (
        re.compile(r"\b95%\s+(?:on\s+your\s+own|autonom(?:ous|ously))\b", re.I),
        "goal",
        "Owner's target is ~95% autonomous Wave 1 execution once safe tools are unlocked.",
    ),
    (
        re.compile(
            r"\b(?:clipmarket|clipmarkt)\s+clipping\s+campaigns?\b|\b(?:clipmarket|clipmarkt)\s+campaigns?\b",
            re.I,
        ),
        "project",
        "Owner wants Jarvis to research paid ClipMarket clipping campaigns for Wave 1.",
    ),
)

_AUTO_LEARN_PATTERNS = (
    (
        re.compile(r"\b(?:i prefer|my preference is)\s+([^.!?\n]{8,140})", re.I),
        "preference",
        "Owner prefers ",
    ),
    (
        re.compile(
            r"\b(?:my goal is|we want to|our goal is)\s+([^.!?\n]{8,140})", re.I
        ),
        "goal",
        "Goal: ",
    ),
    (
        re.compile(
            r"\b(always make sure|don't ever|never ever)\s+([^.!?\n]{8,140})", re.I
        ),
        "rule",
        "Standing rule: ",
    ),
)


def _auto_learn_candidates(prompt):
    """Return (clear, ambiguous) candidate facts for one owner message.

    `clear` holds affirmative owner assertions, which are saved automatically.
    `ambiguous` holds facts only inferred from a topic the owner mentioned
    without asking for anything, which need his confirmation instead.
    """
    if not isinstance(prompt, str) or not prompt.strip():
        return [], []
    text = re.sub(r"\s+", " ", prompt).strip()
    normalized = unicodedata.normalize("NFKC", text).replace("\u2019", "'")
    if re.search(
        r"""["\u2018\u201c\u201d]|(?<!\w)'.+?'(?!\w)""", normalized
    ) or re.search(
        r"\b(?:don't|do not|never|don't ever|never ever)\s+(?:remember|save|learn|store|record|note)\b"
        r"|\b(?:if I (?:said|say|were to say|asked)|suppose|hypothetically|imagine if)\b",
        normalized,
        re.I,
    ):
        return [], []
    clear, ambiguous = [], []
    for sentence in _sentences(normalized):
        for pattern, category, fact in _AUTO_LEARN_RULES:
            match = pattern.search(sentence)
            if match is None or not affirmative_assertion(sentence, match.start()):
                continue
            # These facts state what Owner wants, so they need his own asking
            # words; a bare mention of the topic only earns a question back.
            has_intent = any(
                not negated_before(sentence, intent.start())
                for intent in OWNER_INTENT.finditer(sentence)
            )
            target = clear if has_intent else ambiguous
            target.append((fact, category))
        for pattern, category, prefix in _AUTO_LEARN_PATTERNS:
            match = pattern.search(sentence)
            if match is None or not affirmative_assertion(sentence, match.start()):
                continue
            clause = (match.group(2) if category == "rule" else match.group(1)).strip(
                " ,;:-"
            )
            if category == "rule" and match.group(1).casefold() != "always make sure":
                clause = "Never " + clause
            if clause:
                clear.append((f"{prefix}{clause}", category))
    return _dedupe(clear), _dedupe(ambiguous, exclude=clear)


def _dedupe(candidates, exclude=()):
    deduped = []
    seen = {fact.casefold() for fact, _ in exclude}
    for fact, category in candidates:
        key = fact.casefold()
        if key not in seen:
            seen.add(key)
            deduped.append((fact[:200], category))
        if len(deduped) >= 2:
            break
    return deduped


def extract_auto_learned_facts(prompt):
    """Facts clear enough to store without asking."""
    return _auto_learn_candidates(prompt)[0]


def ambiguous_auto_learned_facts(prompt):
    """Facts that need the owner's confirmation before anything is stored."""
    return _auto_learn_candidates(prompt)[1]
