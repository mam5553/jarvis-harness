"""Deterministic strict prompt-level checks for the supported IFEval subset."""

import json
import re


def relation(actual, operator, expected):
    if operator == "at least":
        return actual >= expected
    if operator == "less than":
        return actual < expected
    raise ValueError(f"Unsupported relation {operator}")


def words(text):
    return re.findall(r"\b\w+\b", text)


def paragraphs(text):
    return [p.strip() for p in re.split(r"\n\s*\n", text.strip()) if p.strip()]


def check(kind, args, answer, prompt):
    s = answer.strip()
    low = s.lower()
    w = words(s)
    if kind == "keywords:existence":
        return all(k.lower() in low for k in args["keywords"])
    if kind == "keywords:forbidden_words":
        return all(
            not re.search(r"\b" + re.escape(k) + r"\b", s, re.I)
            for k in args["forbidden_words"]
        )
    if kind == "keywords:frequency":
        return relation(
            len(re.findall(re.escape(args["keyword"]), low)),
            args["relation"],
            args["frequency"],
        )
    if kind == "keywords:letter_frequency":
        return relation(
            low.count(args["letter"].lower()),
            args["let_relation"],
            args["let_frequency"],
        )
    if kind == "length_constraints:number_words":
        return relation(len(w), args["relation"], args["num_words"])
    if kind == "length_constraints:number_sentences":
        return relation(
            len([p for p in re.split(r"(?<=[.!?])\s+", s) if p]),
            args["relation"],
            args["num_sentences"],
        )
    if kind == "length_constraints:number_paragraphs":
        return len([p for p in s.split("***") if p.strip()]) == args["num_paragraphs"]
    if kind == "length_constraints:nth_paragraph_first_word":
        p = paragraphs(s)
        n = args["nth_paragraph"]
        return (
            len(p) == args["num_paragraphs"]
            and 0 < n <= len(p)
            and bool(words(p[n - 1]))
            and words(p[n - 1])[0].lower() == args["first_word"].lower()
        )
    if kind == "change_case:english_lowercase":
        return s.islower()
    if kind == "change_case:english_capital":
        return s.isupper()
    if kind == "change_case:capital_word_frequency":
        return relation(
            sum(t.isupper() for t in w),
            args["capital_relation"],
            args["capital_frequency"],
        )
    if kind == "startend:quotation":
        return len(s) > 1 and s.startswith('"') and s.endswith('"')
    if kind == "startend:end_checker":
        return s.rstrip('"').lower().endswith(args["end_phrase"].lower())
    if kind == "punctuation:no_comma":
        return "," not in s
    if kind == "detectable_format:json_format":
        try:
            json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", s, flags=re.I))
            return True
        except ValueError:
            return False
    if kind == "detectable_format:title":
        return bool(re.search(r"<<[^<>]+>>", s))
    if kind == "detectable_format:number_bullet_lists":
        return len(re.findall(r"^\s*[-*+]\s+\S", s, re.M)) == args["num_bullets"]
    if kind == "detectable_format:number_highlighted_sections":
        return (
            len(re.findall(r"\*\*[^*]+\*\*|(?<!\*)\*[^*\n]+\*(?!\*)", s))
            >= args["num_highlights"]
        )
    if kind == "detectable_format:multiple_sections":
        return (
            len(
                re.findall(
                    r"\b" + re.escape(args["section_spliter"]) + r"\s+\d+", s, re.I
                )
            )
            == args["num_sections"]
        )
    if kind == "detectable_content:number_placeholders":
        return len(re.findall(r"\[[^\[\]]+\]", s)) >= args["num_placeholders"]
    if kind == "detectable_content:postscript":
        return bool(
            re.search(r"^\s*" + re.escape(args["postscript_marker"]), s, re.I | re.M)
        )
    if kind == "combination:repeat_prompt":
        return s.lower().startswith(
            (args.get("prompt_to_repeat") or prompt).strip().lower()
        )
    if kind == "combination:two_responses":
        parts = [p.strip() for p in s.split("******") if p.strip()]
        return len(parts) == 2 and parts[0] != parts[1]
    if kind == "detectable_format:constrained_response":
        return s in {"My answer is yes.", "My answer is no.", "My answer is maybe."}
    raise ValueError(f"Unsupported IFEval instruction {kind}")


SUPPORTED = frozenset(
    {
        "keywords:existence",
        "keywords:forbidden_words",
        "keywords:frequency",
        "keywords:letter_frequency",
        "length_constraints:number_words",
        "length_constraints:number_sentences",
        "length_constraints:number_paragraphs",
        "length_constraints:nth_paragraph_first_word",
        "change_case:english_lowercase",
        "change_case:english_capital",
        "change_case:capital_word_frequency",
        "startend:quotation",
        "startend:end_checker",
        "punctuation:no_comma",
        "detectable_format:json_format",
        "detectable_format:title",
        "detectable_format:number_bullet_lists",
        "detectable_format:number_highlighted_sections",
        "detectable_format:multiple_sections",
        "detectable_content:number_placeholders",
        "detectable_content:postscript",
        "combination:repeat_prompt",
        "combination:two_responses",
        "detectable_format:constrained_response",
    }
)
