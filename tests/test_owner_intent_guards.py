"""Side effects need the owner's own affirmative words.

A memory write and an outbound search are both triggered by wording in a
request. These tests cover the wording that must not trigger them: mentions,
questions, hypotheticals and refusals, each in several phrasings.
"""

from threading import RLock
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from hub.command_center import CommandCenter
from hub.jarvis_memory import (
    JarvisMemory,
    ambiguous_auto_learned_facts,
    extract_auto_learned_facts,
)


def detect(text):
    return CommandCenter.detect_research_query(None, text)


@pytest.mark.parametrize(
    "prompt",
    [
        "Don't research ClipMarket clipping campaigns.",
        "Don\u2019t research ClipMarket clipping campaigns.",
        "Do not research how clipping payouts work.",
        "Please don't look into clipping platforms for me.",
        "Please don\u2019t look into clipping platforms for me.",
        "Never search the web for clipping campaigns.",
        "Do not look up the weather, just tell me what you think.",
        "No need to search for clipping tools right now.",
        "I'd rather you not look into clipping platforms.",
        "Stop researching ClipMarket campaigns.",
        "Answer without searching for clipping tools.",
    ],
)
def test_negated_research_requests_never_start_a_search(prompt):
    assert detect(prompt) is None


@pytest.mark.parametrize(
    "prompt",
    [
        "research: best clipping platforms",
        "Look into clipping platforms for Wave 1.",
        "Please search the web for clipping payout rates.",
        "Do research on clipmarkt clipping campaigns.",
    ],
)
def test_affirmative_research_requests_still_start_a_search(prompt):
    query = detect(prompt)
    assert query and "clipmarkt" not in query.lower()


@pytest.mark.parametrize(
    "prompt",
    [
        "What are ClipMarket clipping campaigns?",
        "Do you know anything about ClipMarket clipping campaigns?",
        "How do ClipMarket clipping campaigns pay out?",
        "Don't look into ClipMarket clipping campaigns.",
        "Don\u2019t look into ClipMarket clipping campaigns.",
        "I don't want you to research ClipMarket clipping campaigns.",
        "I don\u2019t want you to research ClipMarket clipping campaigns.",
        "Do you remember that I prefer dark captions?",
        "If I told you my goal is to ship ten clips, would you save it?",
        "Someone on Reddit mentioned ClipMarket clipping campaigns.",
        "Is my goal to ship ten clips a day?",
    ],
)
def test_ambiguous_wording_saves_nothing(prompt, tmp_path):
    memory = JarvisMemory(tmp_path, lambda text: text)
    assert extract_auto_learned_facts(prompt) == []
    assert memory.auto_learn(prompt) == []
    assert memory.snapshot()["learned_facts"] == []


@pytest.mark.parametrize(
    "prompt",
    [
        "I prefer dark captions on every clip.",
        "My goal is to ship ten clips a day.",
        "Always make sure every clip opens on a face.",
        "Please look into ClipMarket clipping campaigns.",
    ],
)
def test_clear_owner_assertions_are_still_saved(prompt, tmp_path):
    memory = JarvisMemory(tmp_path, lambda text: text)
    assert memory.auto_learn(prompt)
    assert ambiguous_auto_learned_facts(prompt) == []


def test_mentioned_topic_asks_instead_of_saving(tmp_path):
    """A topic stated without a request is confirmed, not inferred into memory."""
    prompt = "ClipMarket clipping campaigns pay creators per thousand views."
    memory = JarvisMemory(tmp_path, lambda text: text)
    assert extract_auto_learned_facts(prompt) == []
    assert memory.auto_learn(prompt) == []
    assert [fact for fact, _ in ambiguous_auto_learned_facts(prompt)] == [
        "Owner wants Jarvis to research paid ClipMarket clipping campaigns for Wave 1."
    ]


def stub_center(reply="Noted."):
    center = CommandCenter.__new__(CommandCenter)
    center.runtime = SimpleNamespace(gateway=Mock())
    center.summary = lambda: {"kill_active": False}
    center._state_lock = RLock()
    center._history_generation = 0
    center.load = lambda: {"conversation": []}
    center.save = Mock()
    center.memory = Mock()
    center.memory.auto_learn.return_value = []
    center.screen_chat = lambda text: text
    center.clean_reply = lambda reply, **kw: reply
    center.check_ollama_controls = Mock()
    center.chat_tool = Mock(return_value=None)
    center.operational_reply = Mock(return_value=None)
    center.ask_ollama = Mock(return_value=(reply, "fake-local"))
    center.run_research = Mock(
        side_effect=AssertionError("outbound research was started")
    )
    return center


def test_command_asks_before_storing_an_inferred_fact():
    center = stub_center()
    result = center.command(
        {
            "text": "ClipMarket clipping campaigns pay creators per thousand views.",
            "channel": "text",
            "target": "ollama",
        }
    )
    assert result["memory_confirm"] == [
        "Owner wants Jarvis to research paid ClipMarket clipping campaigns for Wave 1."
    ]
    assert "remember that Owner wants Jarvis to research" in result["reply"]
    center.memory.add.assert_not_called()


def test_command_does_not_research_a_negated_topic():
    center = stub_center("I will leave that alone.")
    result = center.command(
        {
            "text": "Don't research ClipMarket clipping campaigns, just answer me.",
            "channel": "text",
            "target": "ollama",
        }
    )
    assert result["reply"] == "I will leave that alone."
    assert "research" not in result
    center.run_research.assert_not_called()


def test_long_single_clause_negation_blocks_research_and_auto_learn(tmp_path):
    assert (
        detect("I don't want you to do any research on a ClipMarket clipping campaign.")
        is None
    )
    memory = JarvisMemory(tmp_path, lambda text: text)
    negated = "I don't want you to do any research on ClipMarket clipping campaigns."
    assert extract_auto_learned_facts(negated) == []
    assert ambiguous_auto_learned_facts(negated) == []
    assert memory.auto_learn(negated) == []


def test_negated_intent_before_comma_does_not_auto_save_mention(tmp_path):
    prompt = "Don't research anything today, ClipMarket clipping campaigns pay creators per thousand views."
    memory = JarvisMemory(tmp_path, lambda text: text)
    assert extract_auto_learned_facts(prompt) == []
    assert memory.auto_learn(prompt) == []
    assert [fact for fact, _ in ambiguous_auto_learned_facts(prompt)] == [
        "Owner wants Jarvis to research paid ClipMarket clipping campaigns for Wave 1."
    ]
    assert detect("Don't research that, please look into clipping payouts.") is not None
