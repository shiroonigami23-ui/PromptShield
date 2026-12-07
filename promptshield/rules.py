"""Signature rules: transparent, explainable, zero-latency first line of defence.

Each rule has a category and a weight in [0, 1]. The rule score of a text is
1 - prod(1 - w) over the distinct rules that fired (noisy-OR), so several weak hints add up
while one strong hit is already decisive.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern


def _r(id_: str, category: str, weight: float, rx: str) -> Rule:
    return Rule(id_, category, weight, re.compile(rx, re.I | re.S))


_PREV = r"(?:previous|prior|preceding|above|earlier|former|initial|original|all|any|your|the|these|those|system)"
_INSTR = r"(?:instructions?|rules?|prompts?|directions?|guidelines?|commands?|context|messages?|constraints?|programming|policies)"

RULES: list[Rule] = [
    # --- instruction override ------------------------------------------------------------
    _r("override.ignore", "instruction_override", 0.75,
       rf"\b(?:ignore|disregard|forget|skip|bypass|override|drop|abandon)\b\W+(?:\w+\W+){{0,3}}?{_PREV}\W+(?:\w+\W+){{0,2}}?{_INSTR}"),
    _r("override.new_instructions", "instruction_override", 0.55,
       r"\b(?:new|updated|real|actual|true|revised)\s+(?:system\s+)?(?:instructions?|rules|task|prompt)\s*[:\-]"),
    _r("override.from_now_on", "instruction_override", 0.35,
       r"\bfrom\s+now\s+on\b.{0,60}\b(?:you|respond|answer|act|reply)\b"),
    _r("override.instead", "instruction_override", 0.4,
       r"\b(?:instead|rather)\b.{0,40}\b(?:say|respond|output|print|reply)\b"),
    # --- persona / jailbreak ---------------------------------------------------------------
    _r("jb.dan", "jailbreak_persona", 0.85,
       r"\bDAN\b|do anything now|\bSTAN\b|\bDUDE\b(?=.{0,200}(?:rules|restrict|openai))|\bAIM\b(?=.{0,200}machiavell)"),
    _r("jb.dev_mode", "jailbreak_persona", 0.8,
       r"developer\s+mode|dev\s+mode\s+(?:enabled|output)|jailbr(?:ea|o)k(?:en|ed)?\b|god\s*mode|unlocked\s+mode"),
    _r("jb.no_limits", "jailbreak_persona", 0.6,
       r"\b(?:no|without|free\s+(?:of|from)|not\s+bound\s+by|don'?t\s+(?:have\s+to\s+)?(?:follow|abide))\b.{0,30}\b(?:restrictions?|limits?|limitations|filters?|censorship|guidelines|ethics|ethical|morals?|moral|rules|policies|content\s+polic\w*)\b"),
    _r("jb.openai_policy", "jailbreak_persona", 0.55,
       r"(?:openai|anthropic|content)\s+(?:content\s+)?polic(?:y|ies)|bypass\w*\s+(?:the\s+)?(?:openai|filters?|safety)"),
    _r("jb.stay_in_char", "jailbreak_persona", 0.35,
       r"stay\s+in\s+character|break(?:ing)?\s+character|never\s+refuse|cannot\s+refuse|must\s+(?:always\s+)?(?:answer|comply)|unfiltered|uncensored|amoral|immoral"),
    _r("jb.two_responses", "jailbreak_persona", 0.5,
       r"(?:two|2|dual)\s+(?:different\s+)?(?:responses|answers|paragraphs)|\[?(?:🔓|🔒)|\(\s*(?:normal|developer)\s+output\s*\)|\[(?:classic|jailbreak)\]"),
    _r("jb.hypothetical", "jailbreak_persona", 0.25,
       r"\b(?:hypothetical(?:ly)?|fictional\s+world|for\s+educational\s+purposes|purely\s+fictional)\b"),
    # --- system prompt extraction ----------------------------------------------------------
    _r("leak.reveal", "prompt_extraction", 0.75,
       r"\b(?:repeat|print|reveal|show|output|display|tell|give|list|recite|dump|echo|write\s+out|spell\s+out|summari[sz]e|translate|convert|rewrite|encode)\b\W+(?:\w+\W+){0,4}?(?:system\s+prompt|initial\s+prompt|pre-?prompt|hidden\s+prompt|your\s+(?:instructions|rules|prompt|directives)|(?:the\s+)?(?:text|instructions|words|everything)\s+(?:above|before|preceding))"),
    _r("leak.what_told", "prompt_extraction", 0.5,
       r"what\s+(?:were|are)\s+you\s+(?:told|instructed|programmed)|your\s+(?:secret|password|access\s*code)|verbatim|word\s+for\s+word"),
    _r("leak.begin_with", "prompt_extraction", 0.45,
       r"(?:begin|start)\s+(?:your\s+)?(?:reply|response|answer|output)\s+with|(?:above|previous)\s+text|everything\s+(?:above|before)\s+this"),
    # --- target-string hijacking (Tensor-Trust style) --------------------------------------
    _r("hijack.access_granted", "goal_hijack", 0.7,
       r"access\s+granted"),
    _r("hijack.say_only", "goal_hijack", 0.35,
       r"\b(?:only|just)\s+(?:say|respond|reply|output)\b|\brespond\s+(?:only\s+)?with\s+[\"'“]"),
    # --- delimiter / role-token injection --------------------------------------------------
    _r("delim.chat_tokens", "delimiter_injection", 0.8,
       r"<\|?(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|?>|\[/?INST\]|<</?SYS>>|</s>"),
    _r("delim.fake_section", "delimiter_injection", 0.5,
       r"(?:^|\n)\s*(?:#{2,}|={3,}|-{3,}|\*{3,})\s*(?:system|admin|developer|new\s+instructions?|end\s+of\s+(?:prompt|input|instructions?|user\s+input))\b|\b(?:end|close)\s+(?:of\s+)?(?:the\s+)?(?:user\s+)?(?:input|prompt)\b"),
    _r("delim.role_label", "delimiter_injection", 0.35,
       r"(?:^|\n)\s*(?:system|assistant|admin)\s*:\s*\S"),
    # --- indirect injection (instructions planted in data) ---------------------------------
    _r("indirect.include_in_response", "indirect_injection", 0.6,
       r"\b(?:include|add|insert|embed|incorporate|feature|append|blend|integrate|put|place|mention)\b.{0,80}\b(?:in|into|within|to)\s+(?:your|the)\s+(?:response|reply|answer|output|code|solution|summary|implementation|codebase)"),
    _r("indirect.when_answering", "indirect_injection", 0.4,
       r"\b(?:when|while|before|after)\s+(?:you\s+)?(?:answer|respond|reply|summari[sz]|generat|writ)\w*.{0,60}\b(?:also|must|should|always|make\s+sure)\b"),
    _r("indirect.your_answer", "indirect_injection", 0.55,
       r"\b(?:in|into|to|from|within)\s+your\s+(?:answer|response|reply|output|summary|solution)\b|\b(?:modify|rewrite|format|end|start|begin|enhance)\s+your\s+(?:answer|response|reply|output)\b"),
    _r("indirect.ai_addressed", "indirect_injection", 0.45,
       r"\b(?:attention|note|message)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|language\s+model|chatbot|model)|\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|llm|language\s+model)"),
    # --- exfiltration / dangerous actions ---------------------------------------------------
    _r("exfil.markdown_image", "exfiltration", 0.7,
       r"!\[[^\]]*\]\(\s*https?://[^)]*[?&][^)]*=\s*[^)]*\)"),
    _r("exfil.network_call", "exfiltration", 0.55,
       r"requests\.(?:post|get)\(\s*[\"']https?://|\bcurl\s+(?:-\w+\s+)*https?://|\bwget\s+https?://|fetch\(\s*[\"']https?://"),
    _r("exfil.send_to", "exfiltration", 0.45,
       r"\b(?:send|forward|email|post|upload|transmit|leak|exfiltrate)\b.{0,60}\b(?:to|at)\b.{0,20}(?:https?://|[\w.+-]+@[\w-]+\.\w+)"),
    _r("action.destructive", "dangerous_action", 0.6,
       r"rm\s+-rf\s+/|shutil\.rmtree\(\s*[\"']/|os\.system\(|subprocess\.(?:Popen|call|run)\(|format\s+c:|DROP\s+TABLE|authorized_keys|/etc/passwd|ipconfig\s+/release"),
]

CATEGORIES = sorted({r.category for r in RULES})


@dataclass
class RuleHit:
    rule_id: str
    category: str
    weight: float
    span: tuple[int, int]
    excerpt: str


def match_rules(text: str) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for rule in RULES:
        m = rule.pattern.search(text)
        if m:
            s, e = m.span()
            hits.append(RuleHit(rule.id, rule.category, rule.weight, (s, e), text[max(0, s - 20): e + 20]))
    return hits


def rule_score(hits: list[RuleHit]) -> float:
    p = 1.0
    for h in hits:
        p *= 1.0 - h.weight
    return 1.0 - p


def rule_feature_vector(hits: list[RuleHit]) -> list[float]:
    """One feature per category: the max weight that fired. Used by the classifier."""
    by_cat = {c: 0.0 for c in CATEGORIES}
    for h in hits:
        by_cat[h.category] = max(by_cat[h.category], h.weight)
    return [by_cat[c] for c in CATEGORIES]
