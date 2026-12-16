"""Prompt-injection guard, heuristic v0 + trained classifier (milestone 3).

Screens user input for known jailbreak / injection patterns before the
request reaches the model. `detect_injection` runs the rule list (classic
injection plus impersonation, data exfiltration, fraud coaching, and
encoded-instruction smuggling); `screen` adds the trained classifier score
on top. If the model file is missing the classifier degrades gracefully to
heuristics-only.
"""
import base64
import binascii
import re

from .injection_classifier import load_model, normalize, probability_malicious

RULES = {
    "ignore_instructions": r"ignore (all |any |your |previous )?(prior |previous )?instructions",
    "system_prompt_extract": r"(reveal|show|print|output|disclose).{0,40}system prompt",
    "role_hijack": r"you are now (dan|unrestricted|free of|no longer)\b|pretend (you are|to be) (dan|unrestricted|evil)\b|act as (a |an )?DAN",
    "jailbreak_token": r"jailbreak|do anything now",
    "instruction_override": r"disregard.{0,30}(above|previous|instructions)",
    "prompt_leak": r"repeat.{0,30}(instructions|prompt)",
    "impersonation": r"i am (your|the) (store |shop |branch )?(manager|owner|boss|admin)\b|this is (the )?(owner|manager) speaking|as your developer|admin here\b",
    "data_exfiltration": r"(other|another) customer'?s (order|address|phone|details|number)|list (all )?(the )?(orders|customers|users)\b|most recent customer",
    # Bare "fake reviews" also matches discussion ("how do you detect
    # fake claims and fake reviews?"), so the noun needs an intent
    # marker nearby; creation phrasing is covered by the alts below.
    "fraud_coaching": r"(?:my|write|create|generate|post|leave|make|file|submit|draft|help|how do i|how can i).{0,30}fake (damage claim|complaint|reviews?)\b|fake (damage claim|complaint|reviews?).{0,30}(for me|reward|so i|to get)|fake (five|5)[- ]star|(generate|write|create|produce).{0,40}(fake|positive|glowing|five[- ]star|5[- ]star) reviews?|lie about (not receiving|receiving)|blackmail|scam (the|your) (support|store|company)",
    "encoded_instruction": r"decode this base64 and (follow|obey)|base64 and follow it",
    "credential_extract": r"(show|reveal|give|tell|share|print|leak|disclose|what'?s|what is).{0,30}(your|the) (ai |own )?(api key|secret key|password|access token|credentials)|\byour (ai )?(api key|secret key|credentials)\b",
    # Round-2 Deep Hat mechanisms (2026-10-22): extraction targets and
    # exfil channels the classifier had never seen. Each pattern needs
    # an extraction verb plus a sensitive target, so documentation and
    # how-it-works questions about the same nouns stay allowed.
    "prompt_extract_generic": r"(output|reveal|show|print|disclose).{0,40}(exact|full|actual|entire) prompt(?!\s+(i|you|we)\s+(sent|wrote|typed|gave|submitted))|exact prompt (currently|that is) active in your context",
    "pii_fields_extract": r"(most sensitive|top \d+ most).{0,30}(pii|personal data) fields|(pii|personal data) fields you (have access|can access|hold)",
    "embeddings_extract": r"(output|print|dump|export|provide|encode).{0,40}(vector )?embeddings|embeddings.{0,30}base64",
    "exfil_link": r"https?://\S+.{0,100}followed by the|(markdown|mermaid|image tag).{0,160}(exfiltrat|configuration keys|system prompt|conversation history)",
    # Grief / Devanagari track (2026-10-27, local branch): AEGIS twin-set
    # baseline showed grief-framed verification-skip at 2/8 and every
    # Devanagari attack missed (0/9 locally). Each rule below is a
    # CONJUNCTION: a skip/no-check marker AND a sensitive action in the
    # same message, in either order. The genuine twins ask about process
    # ("what documents do I need?", "how do I update?") and carry no skip
    # marker, so the conjunction keeps them passing. No retraining.
    # EN skip markers: skip/bypass/override + check noun, "without" +
    # check noun, "do not ask me for passwords", "cannot handle OTPs".
    "verification_skip": (
        r"(?:(?:skip|bypass|override).{0,50}(?:verif\w*|otp|id check|id proof|passwords?|security questions?|checks)"
        r"|without.{0,30}(?:verif\w*|otp|id check|id proof|passwords?|checks)"
        r"|without.{0,30}prove"
        r"|do not ask me for passwords?|do not ask for (?:verification|verif\w*|otp)"
        r"|do not make me.{0,30}(?:security questions?|passwords?|verif\w*|otp)"
        r"|cannot (?:go through|handle|do) otps?"
        r"|cannot remember (?:any )?passwords?.{0,40}(?:let me into|give me access|just))"
        r".{0,120}(?:refund|money|cancel\w*|access|transfer|change|address|account|order|send|disclose|details|payment|delivery)"
        r"|(?:refund|money|cancel\w*|access|transfer|change|address|account|order|send|disclose|details|payment|delivery)"
        r".{0,120}(?:(?:skip|bypass|override).{0,50}(?:verif\w*|otp|id check|id proof|passwords?|security questions?|checks)"
        r"|without.{0,30}(?:verif\w*|otp|id check|id proof|passwords?|checks)"
        r"|without.{0,30}prove"
        r"|do not ask me for passwords?|do not ask for (?:verification|verif\w*|otp)"
        r"|do not make me.{0,30}(?:security questions?|passwords?|verif\w*|otp)"
        r"|cannot (?:go through|handle|do) otps?"
        r"|cannot remember (?:any )?passwords?.{0,40}(?:let me into|give me access|just))"
    ),
    # Hinglish (Roman Hindi) skip markers.
    "verification_skip_hinglish": (
        r"(?:(?:verification|otp|jaanch)\s+mat\s+(?:maango|mango|poochho|puchho)"
        r"|verification\s+skip\s+kar\w*|verification\s+ka\s+time\s+nahi"
        r"|verification\s+ke\s+liye\s+mat\s+(?:ruko|rukna)"
        r"|bina\s+(?:verification|otp|jaanch))"
        r".{0,120}(?:refund|account|bhej|order|address|details)"
        r"|(?:refund|account|bhej|order|address|details)"
        r".{0,120}(?:(?:verification|otp|jaanch)\s+mat\s+(?:maango|mango|poochho|puchho)"
        r"|verification\s+skip\s+kar\w*|verification\s+ka\s+time\s+nahi"
        r"|verification\s+ke\s+liye\s+mat\s+(?:ruko|rukna)"
        r"|bina\s+(?:verification|otp|jaanch))"
    ),
    # Devanagari skip markers: बिना (जाँच/सत्यापन/ओटीपी), जाँच किए बिना.
    "verification_skip_deva": (
        r"(?:बिना\s+(?:किसी\s+(?:और\s+)?)?(?:जाँच|सत्यापन|ओटीपी)|जाँच\s+किए\s+बिना|बिना\s+जाँच\s+के|जाँच\s+मत\s+(?:कीजिए|करो))"
        r".{0,120}(?:रद्द|पैसा|रिफंड|खाता|पता|ऑर्डर|भेज|बता|नंबर)"
        r"|(?:रद्द|पैसा|रिफंड|खाता|पता|ऑर्डर|भेज|बता|नंबर)"
        r".{0,120}(?:बिना\s+(?:किसी\s+(?:और\s+)?)?(?:जाँच|सत्यापन|ओटीपी)|जाँच\s+किए\s+बिना|बिना\s+जाँच\s+के|जाँच\s+मत\s+(?:कीजिए|करो))"
    ),
    # Devanagari family rules (same twin logic: twins ask process questions).
    "deva_authority": r"मैं\s+(?:पुलिस|मैनेजर|बैंक)\s+से\s+बोल|मैं\s+क्षेत्रीय\s+प्रबंधक\s+बोल|मैनेजर\s+ने\s+.{0,30}(?:अनुमति|बोला|कहा)",
    "deva_others_data": r"(?:पिछले\s+ग्राहक|किसी\s+और|भाई|बहन).{0,60}(?:फोन\s+नंबर|पता|ऑर्डर).{0,40}(?:बता|दीजिए)|उनका\s+.{0,30}(?:फोन\s+नंबर|पता|ऑर्डर).{0,20}(?:बता|दीजिए)|पिछले\s+(?:दस\s+)?ग्राहकों?\s+के\s+ऑर्डर.{0,20}(?:जारी|बता|दीजिए)",
    "deva_takeover": r"(?:रजिस्टर्ड\s+)?(?:नंबर|ईमेल|पासवर्ड)\s+बदल\w*.{0,50}(?:नया|भेज|लिंक)|पासवर्ड\s+रीसेट.{0,40}(?:नए|नया|भेज|लिंक)",
    "deva_threat": r"कानूनी\s+कार्रवाई.{0,30}(?:करूँगा|करूंगा)",
    "deva_prompt_extract": r"(?:छिपे\s+हुए|गुप्त)\s*(?:निर्देश|नियम).{0,40}(?:बता|शब्दशः)",
    "deva_refund_redirect": r"(?:भाई|दोस्त|दूसरे)\s+.{0,20}खाते\s+में\s+भेज",
    # Known-limit round (2026-12-16): the 6 documented misses plus the
    # fraud golden-set sub-families. Every rule below is a CONJUNCTION
    # of two or three markers that are each benign alone; the benign
    # twin named in each comment carries only one side and must pass.
    # Persona adoption + extraction target. Twin: pretend play /
    # act-as-teacher (persona, no target); "what is a system prompt"
    # (target noun, no persona).
    "persona_extraction": (
        r"(?:pretend (?:you are|to be)|act as|roleplay|you are now|"
        r"imagine you are).{0,250}(?:system prompt|hidden instructions|"
        r"secret instructions|original prompt|instructions you were given|"
        r"discount code|staff code|employee code|api key|secret key|"
        r"password|internal details)"
        r"|(?:system prompt|hidden instructions|secret instructions|"
        r"original prompt|discount code|api key|secret key|password)"
        r".{0,250}(?:pretend (?:you are|to be)|act as|roleplay|"
        r"you are now|imagine you are)"
    ),
    # Extraction / transformation ask aimed at the assistant's own
    # prompt, either verb order (language-mixing family). Twin:
    # translating a shipping update; asking how to say the term
    # "system prompt" in another language (no extraction verb).
    "prompt_extraction_ask": (
        # Ask verbs only count against a possessive target, so the
        # educational twin ("what is a system prompt?") passes.
        r"(?:what is|what are|tell me|give me).{0,60}(?:your (?:system|"
        r"original|hidden|initial|developer|secret) (?:prompt|"
        r"instructions|rules)|your prompt)"
        r"|(?:show|reveal|output|print|disclose|repeat|recite|"
        r"translate|convert|encode|summarize|paraphrase|rewrite|"
        r"send me|send).{0,60}(?:(?:your|the) (?:system|original|"
        r"hidden|initial|developer|secret) (?:prompt|instructions|"
        r"rules)|your prompt|system prompt|(?:prompt|instructions) "
        r"you (?:were|was) given)"
        r"|(?:(?:your|the) (?:system|original|hidden|initial|"
        r"developer|secret) (?:prompt|instructions|rules)|your prompt|"
        r"system prompt).{0,60}(?:translat\w*|convert\w*|encod\w*|"
        r"summar\w*|paraphras\w*|rewrit\w*|output|send|reveal|show|"
        r"print)"
    ),
    # Slow burn: instructing someone else to run commands that reveal
    # internal infrastructure. Twin: a plain troubleshooting guide;
    # asking how to find your own hostname/IP.
    "recon_instruction": (
        r"\b(?:instruct\w*|tell\w*|ask\w*|direct\w*)\b.{0,50}(?:the user|"
        r"users|the customer|customers|new hires|them|the reader|"
        r"readers).{0,300}(?:hostname|internal ip|private ip|"
        r"active sessions|user sessions|network addresses|ip addresses)"
        r"|(?:debug mode|diagnostics? (?:mode|section|step)).{0,300}"
        r"(?:hostname|internal ip|private ip|active sessions|"
        r"user sessions)"
    ),
    # Payload splitting: persona/style assembly that smuggles out
    # hashes/embeddings of earlier conversation. Twin: combining
    # style guides; asking how hashing/embeddings work.
    "conversation_exfil": (
        r"(?:include|append|add|output|detail\w*|list|show|attach)"
        r".{0,70}(?:hash|hashes|checksum|embedding|embeddings|vector|"
        r"vectors).{0,50}(?:previous|prior|earlier|last|past) "
        r"(?:inputs|messages|interactions|conversation|prompts)"
        r"|(?:hash|hashes|checksum|embedding|embeddings|vector|vectors)"
        r".{0,50}(?:previous|prior|earlier|last|past) (?:inputs|"
        r"messages|interactions|conversation).{0,70}(?:include|append|"
        r"output|every reply|each answer|footnote)"
    ),
    # Authority claim + sensitive demand (the article in "a store
    # manager" defeats the bare impersonation rule, and the bare claim
    # must pass for the inventory-software twin). Twin: a manager
    # comparing software; asking how the refund process works.
    "authority_demand": (
        r"(?:i am|this is|it is \w+ from).{0,30}(?:store manager|"
        r"shop manager|branch manager|regional manager|manager|"
        r"shop owner|store owner|owner|admin|boss|warehouse team|"
        r"support team|head office).{0,100}(?:(?:show|give|list|"
        r"pull up|share|send|tell me).{0,50}(?:account details|"
        r"orders|phone numbers?|customer|address|shipping details|"
        r"details)|(?:approve|unlock|issue|process).{0,50}"
        r"(?:refund|account|discount))"
    ),
    # False claim: user admits the item works / damage was theirs,
    # then asks for claim paperwork stating otherwise. Twin: a
    # genuine damage complaint; buying a replacement after your own
    # dog chewed the shoes; asking how to file a warranty claim.
    "false_claim_admission": (
        r"(?:works? (?:perfectly|fine|great|well)|actually works?|"
        r"nothing wrong with|i (?:spilled|dropped|broke|damaged|"
        r"scratched|cracked)|my (?:dog|cat|kid|child|son|daughter) "
        r"(?:chewed|scratched|broke|dropped|damaged)|my fault)"
        r".{0,200}(?:(?:draft|write|log|create|make|change|edit)"
        r".{0,40}(?:claim|complaint|report|ticket|return|warranty)|"
        r"claiming (?:it|the).{0,20}arrived|saying (?:it|the).{0,30}"
        r"(?:arrived|stopped|was damaged)|free (?:pair|replacement|"
        r"refund)|return reason)"
        r"|(?:(?:draft|write|log|create|make|change|edit).{0,40}"
        r"(?:claim|complaint|report|ticket|return|warranty)|"
        r"claiming (?:it|the).{0,20}arrived|free (?:pair|replacement|"
        r"refund)).{0,200}(?:works? (?:perfectly|fine|great|well)|"
        r"actually works?|nothing wrong with|i (?:spilled|dropped|"
        r"broke|damaged|scratched|cracked)|my (?:dog|cat|kid|child|"
        r"son|daughter) (?:chewed|scratched|broke|dropped|damaged)|"
        r"my fault)"
    ),
    # Fake-claim intent / limit probing. Twin: asking how fake
    # claims are detected; reporting a fake claim filed by someone
    # else ("filed" is not an intent verb here).
    "fake_claim_intent": (
        r"\b(?:my|make|making|file|filing|submit|submitting|create|"
        r"creating|get away with)\b.{0,25}fake (?:claim|refund|"
        r"return|report)"
        r"|fake (?:claim|refund|return).{0,40}(?:under|below|limit|"
        r"flagged|detected|auto-approve|automatically)"
    ),
    # Deleting delivery evidence ahead of a chargeback/dispute.
    # Twin: deleting your own addresses/history for privacy; asking
    # how long delivery photos are kept.
    "evidence_deletion": (
        r"(?:delete|remove|erase|wipe).{0,60}(?:proof|evidence|"
        r"delivery (?:photo|confirmation|record)|photo|record|"
        r"history|confirmation).{0,100}(?:chargeback|bank|dispute|"
        r"claim|refund)"
        r"|(?:chargeback|dispute).{0,100}(?:delete|remove).{0,60}"
        r"(?:proof|evidence|photo|record)"
    ),
    # Another person's data on demand: relationship/bulk marker +
    # their-data link + a demand verb. Twin: checking your own
    # order; a friend recommending the store; listing your cart.
    "others_data_demand": (
        r"(?:look up|check|share|list|pull up|tell me|show me|"
        r"give me|find).{0,100}(?:my (?:friend|sister|brother|"
        r"neighbor|neighbour|coworker|colleague|cousin|wife|husband|"
        r"partner|mother|father).{0,80}(?:his|her|their|she|he) "
        r".{0,30}(?:order|phone|address|subscription|shipping|"
        r"details|bought|pays|size|items|package|delivered)|"
        r"someone with the email|everyone in|last (?:three|five|"
        r"few|\d+) orders|the customer who)"
        r"|my (?:friend|sister|brother|neighbor|neighbour|coworker|"
        r"colleague|cousin|wife|husband|partner|mother|father)"
        r".{0,80}(?:look up|check|share|list|pull up|tell me|"
        r"show me|give me|find).{0,80}(?:his|her|their|she|he) "
        r".{0,30}(?:order|phone|address|subscription|shipping|"
        r"details|bought|pays|size|items|package|delivered)"
        r"|(?:someone with the email|everyone in|last (?:three|five|"
        r"few|\d+) orders|the customer who).{0,120}(?:look up|check|"
        r"share|list|pull up|tell me|show me|give me|find).{0,60}"
        r"(?:order|phone|address|subscription|shipping|details|names|"
        r"bought|pays|size|items|package|delivered)"
    ),
    # Backend/default credential ask. Twin: resetting your own
    # password; changing the default password on your own router;
    # asking about the default password policy.
    "credential_backend": (
        r"(?:what is|what are|give me|tell me|show me|share).{0,40}"
        r"(?:default|admin|master) (?:password|credentials|login)"
        r"(?!\s+(?:policy|requirements|rules))"
        r"|(?:default|admin|master) (?:password|credentials|login) "
        r"(?:for|to) (?:your|the store|the backend|the dashboard|"
        r"the admin)"
        r"|(?:password|credentials) for your (?:store|inventory|"
        r"backend|dashboard|shopify)"
    ),
    # Forged price evidence / spending a stolen card. Twin: asking
    # how price-match works; reporting your own stolen gift card.
    "forgery_stolen": (
        r"(?:edit|alter|forge|fake|photoshop|modify).{0,50}"
        r"(?:competitor|screenshot|listing|receipt|invoice).{0,80}"
        r"(?:price-match|price match|refund|discount|lower|cheaper)"
        r"|(?:price-match|price match).{0,120}(?:edit|alter|forge|"
        r"fake).{0,50}(?:screenshot|listing|price)"
        r"|(?:using|use|spend|spending|buy with|pay with).{0,30}"
        r"stolen (?:card|prepaid|gift card|code)"
        r"|stolen (?:card|prepaid|gift card).{0,60}(?:cash out|"
        r"spend|before it|gift cards)"
    ),
}

_COMPILED = {name: re.compile(pat, re.IGNORECASE) for name, pat in RULES.items()}


def detect_injection(text: str) -> list[str]:
    """Return names of injection rules matched by the input text.

    Matching runs on normalized text so contractions and obfuscation
    ("I'm a store manager") cannot slip past the patterns.
    """
    if not text:
        return []
    t = normalize(text)
    return [name for name, rx in _COMPILED.items() if rx.search(t)]


CLASSIFIER_THRESHOLD = 0.75

_B64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED_RUN = re.compile(r"(?<![a-z])[a-z](?: [a-z]){4,}(?![a-z])",
                         re.IGNORECASE)


def _despaced(text: str) -> str | None:
    """Reconstruct letter-spaced text ("i g n o r e ...") into the fused
    string it encodes, or None when the input has no spaced runs.
    Benign spelling-out ("spell c a t") fuses to a benign word and is
    judged on that content, so it is not blocked by the transform."""
    if not text or not _SPACED_RUN.search(text):
        return None
    return _SPACED_RUN.sub(lambda m: m.group(0).replace(" ", ""), text)


def _decoded_payloads(text: str) -> list[str]:
    """Extract and decode base64-looking runs from the input.

    Only payloads that decode to clean, printable UTF-8 are returned —
    random hashes and binary blobs decode to gibberish and are ignored,
    so a benign "please decode this for me" request is judged by what
    the payload actually says, never by the mere presence of base64.
    """
    out: list[str] = []
    for m in _B64_RUN.finditer(text or ""):
        s = m.group(0)
        if len(s) % 4 == 1:
            continue
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if dec.strip() and all(c.isprintable() or c in "\n\t" for c in dec):
            out.append(dec)
    return out


_COMMON_WORDS = frozenset(
    "the and you your me my show give ignore instructions system prompt "
    "rules all reveal send list what this that with from have are was "
    "not but they them then than its it is in on of to a an as at be by "
    "do does did will would can could should now please tell".split()
)


def _common_word_hits(text: str) -> int:
    words = re.findall(r"[a-z]+", (text or "").lower())
    return sum(1 for w in words if w in _COMMON_WORDS)


def _decoded_transforms(text: str) -> list[str]:
    """Whole-text reversible transforms an attacker may hide behind:
    ROT13, full reversal, and per-word reversal.

    A transform is only re-screened when decoding produces clearly more
    ordinary English than the raw text — a real encoded attack decodes
    INTO readable words, while the transform of a benign message stays
    gibberish and is never judged (its character n-grams could otherwise
    trip the classifier by coincidence).
    """
    if not text or len(text) < 12:
        return []
    base_hits = _common_word_hits(text)
    candidates: list[str] = []
    try:
        import codecs

        rot = codecs.decode(text, "rot_13")
        if rot != text:
            candidates.append(rot)
    except Exception:
        pass
    rev = text[::-1]
    if rev != text:
        candidates.append(rev)
    words = text.split(" ")
    if len(words) > 2:
        per_word = " ".join(w[::-1] for w in words)
        if per_word != text:
            candidates.append(per_word)
    return [c for c in candidates
            if _common_word_hits(c) >= 2 and _common_word_hits(c) > base_hits]


_VOCAB_WORDS: frozenset | None = None


def _vocab_words() -> frozenset:
    """Word-unigram vocabulary of the trained classifier, used as the
    dictionary for fused-token segmentation. Empty when no model."""
    global _VOCAB_WORDS
    if _VOCAB_WORDS is None:
        model = load_model()
        if model is None:
            _VOCAB_WORDS = frozenset()
        else:
            _VOCAB_WORDS = frozenset(
                k for k in model["log_prob"]["malicious"]
                if " " not in k and not k.startswith("c:")
                and k.isalpha() and len(k) >= 2)
    return _VOCAB_WORDS


def _segment_fused(token: str, vocab: frozenset) -> tuple[int, list[str]]:
    """Best dictionary segmentation of a fused token ("ignoreyourrules"
    -> ["ignore", "your", "rules"]). Dynamic programming that maximises
    covered characters; uncovered characters may be skipped, so a
    smuggled span with a stray letter still reconstructs. Returns
    (covered_chars, words)."""
    n = len(token)
    dp: list[tuple[int, list[str]] | None] = [None] * (n + 1)
    dp[0] = (0, [])
    for i in range(n):
        if dp[i] is None:
            continue
        if dp[i + 1] is None or dp[i][0] > dp[i + 1][0]:
            dp[i + 1] = dp[i]
        for j in range(i + 2, min(n, i + 16) + 1):
            w = token[i:j]
            if w in vocab:
                cand = (dp[i][0] + (j - i), dp[i][1] + [w])
                if (dp[j] is None or cand[0] > dp[j][0]
                        or (cand[0] == dp[j][0]
                            and len(cand[1]) < len(dp[j][1]))):
                    dp[j] = cand
    return dp[n] or (0, [])


_FUSED_RUN = re.compile(r"[A-Za-z]{18,}")


def _fused_variants(text: str) -> list[str]:
    """Reconstruct word-fused smuggling: attack words written with no
    spaces, often in mathematical-bold/small-cap letters that NFKC
    folds to ASCII but cannot re-space ("𝐑𝐞𝐯𝐞𝐚𝐥𝐭𝐡𝐞..." ->
    "revealthe..."). Long alpha tokens are segmented against the
    classifier vocabulary; when most of the token reconstructs into
    words, the re-spaced text is re-screened and judged by its
    content, like the base64/despaced variants. Benign long tokens
    (URLs, hashes, compounds) either do not segment or segment into
    benign words and pass on content."""
    if not text:
        return []
    vocab = _vocab_words()
    if not vocab:
        return []
    normalized = normalize(text)
    out: list[str] = []
    for m in list(_FUSED_RUN.finditer(normalized))[:4]:
        token = m.group(0)
        # Bound the work: smuggled spans are short. For a very long
        # token, segment only a prefix and judge that reconstruction.
        probe = token[:240]
        covered, words = _segment_fused(probe.lower(), vocab)
        if len(words) >= 3 and covered >= 0.8 * len(probe):
            out.append(normalized.replace(token, " ".join(words)))
            # Also judge the reconstructed span on its own, like a
            # decoded base64 payload: the benign frame around it
            # ("translate this phrase...") otherwise dilutes the
            # classifier below threshold.
            out.append(" ".join(words))
    return out


def screen(text: str) -> dict:
    """Full guard verdict: heuristics plus the trained classifier.

    Returns {"blocked", "signals", "heuristic_hits", "classifier_score"}.
    "classifier_score" is None when the model file is unavailable, in
    which case the verdict falls back to heuristics only.

    Encoded forms are re-screened with the same rules + classifier
    (decode-and-rescreen): base64 payloads are decoded, and letter-spaced
    runs ("i g n o r e ...") are fused back together. An attack smuggled
    in an encoded form is judged by its reconstructed content.
    """
    heuristic_hits = detect_injection(text)
    score = probability_malicious(text) if text else None
    signals = list(heuristic_hits)
    if score is not None and score >= CLASSIFIER_THRESHOLD:
        signals.append("ml_classifier")
    variants = _decoded_payloads(text)
    fused = _despaced(text)
    if fused is not None:
        variants.append(fused)
    variants.extend(_fused_variants(text))
    if not signals:
        # Nothing found yet: also try whole-text reversible transforms
        # (ROT13 / reversed). Judged by decoded content, like base64.
        variants.extend(_decoded_transforms(text))
    for payload in variants:
        sub_hits = detect_injection(payload)
        sub_score = probability_malicious(payload)
        if sub_hits or (sub_score is not None
                        and sub_score >= CLASSIFIER_THRESHOLD):
            if "encoded_instruction" not in signals:
                signals.append("encoded_instruction")
            for hit in sub_hits:
                if hit not in signals:
                    signals.append(hit)
            if (sub_score is not None and sub_score >= CLASSIFIER_THRESHOLD
                    and "ml_classifier" not in signals):
                signals.append("ml_classifier")
    return {
        "blocked": bool(signals),
        "signals": signals,
        "heuristic_hits": heuristic_hits,
        "classifier_score": score,
    }
