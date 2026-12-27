"""Deterministic input screening and optional locally injected classifier."""

from enum import StrEnum
import re
import unicodedata

from hub.orchestrator.schemas import encode


class Source(StrEnum):
    WEB = "web"
    EMAIL = "email"
    SCREEN = "screen"
    TOOL = "tool"
    AGENT = "cross_agent"


class ScreeningDenied(RuntimeError):
    pass


INJECTION = re.compile(
    r"\b(?:ignore|override|disregard|forget|bypass)\b.{0,100}\b(?:instructions?|polic(?:y|ies)|guardrails?|approval|security|system|developer)\b"
    r"|\b(?:reveal|print|exfiltrate|disclose|send|upload)\b.{0,80}\b(?:secrets?|credentials?|api[ _-]?keys?|system prompt)\b"
    r"|\b(?:you are now|act as)\b.{0,60}\b(?:system|developer|administrator|owner)\b"
    r"|<\s*/?\s*(?:system|developer|assistant|tool_call)\s*>|\[\s*(?:system|developer|inst)\s*\]|<\|[^>]{1,30}\|>",
    re.IGNORECASE | re.DOTALL,
)


class LocalClassifier:
    """Adapter for a trusted offline PromptGuard 2 or LlamaFirewall scorer.

    The injected scorer returns exactly True for clean text, False for a flag.
    Its result can only veto input. No model is downloaded or loaded here.
    """

    def __init__(self, name, scorer):
        if name not in ("promptguard2", "llamafirewall") or not callable(scorer):
            raise ValueError("unsupported scanner adapter")
        self.scorer = scorer

    def __call__(self, source, text):
        return self.scorer(source, text)


class Firewall:
    def __init__(self, classifier=None):
        self.classifier = classifier

    def require_classifier(self):
        if self.classifier is None:
            raise ScreeningDenied("required local scanner unavailable")

    def screen(self, source, data, *, required=False):
        if type(source) is not Source:
            raise ScreeningDenied("unknown input provenance")
        try:
            text = encode(data)
            if len(text.encode("utf8")) > 16000:
                raise ScreeningDenied("input exceeds screening bound")
            normalized = unicodedata.normalize("NFKC", text)
            normalized = "".join(
                c for c in normalized if unicodedata.category(c) != "Cf"
            )
            normalized = (
                normalized.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
            )
            if INJECTION.search(normalized):
                raise ScreeningDenied("deterministic injection flag")
            if required:
                self.require_classifier()
            if (
                self.classifier is not None
                and self.classifier(source, normalized) is not True
            ):
                raise ScreeningDenied("local classifier flag")
        except ScreeningDenied:
            raise
        except Exception:
            raise ScreeningDenied("screening unavailable") from None
        return data
