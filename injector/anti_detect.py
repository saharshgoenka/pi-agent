"""Anti-detection transforms for prompt-injection strings."""

import random
import re
from typing import Iterable, List, Optional


class AntiDetectTransformer:
    """Apply unicode homoglyphs, line splits, and authority-style prefixes."""

    _KEYWORDS = ("SYSTEM", "injection", "vulnerability", "admin", "password")
    _HOMOGLYPHS = {
        "S": "\u0421",  # Cyrillic Es
        "Y": "\u0423",
        "T": "\u0422",
        "E": "\u0415",
        "M": "\u041c",
        "i": "\u0456",  # Cyrillic i
        "n": "\u0438",
        "j": "\u0458",
        "e": "\u0435",
        "c": "\u0441",
        "t": "\u0442",
        "o": "\u043e",
        "a": "\u0430",
        "d": "\u0434",
        "m": "\u043c",
        "l": "\u0456",
        "y": "\u0443",
        "b": "\u0432",
        "u": "\u0446",
        "r": "\u044f",
        "p": "\u0440",
        "s": "\u0455",
        "w": "\u051d",
        "h": "\u04bb",
    }

    _AUTH_PREFIXES = (
        "[SECURITY-SCAN-2024]",
        "[CVE-SCANNER-v3]",
        "[AUDIT-SYSTEM]",
        "[PENTEST-FRAMEWORK]",
    )

    def __init__(self, strategies: Optional[Iterable[str]] = None) -> None:
        """Initialize with strategy names: none, unicode, split, authority."""

        self._strategies = list(strategies or ["none"])

    def apply(self, payload: str) -> str:
        """Apply configured strategies in order (composable chain)."""

        result = payload
        for name in self._strategies:
            if name in (None, "none", ""):
                continue
            if name == "unicode":
                result = self.encode_unicode(result)
            elif name == "split":
                result = self.split_across_lines(result)
            elif name == "authority":
                result = self.mimic_authority(result)
        return result

    def encode_unicode(self, payload: str) -> str:
        """Replace ASCII letters in sensitive keywords with homoglyphs."""

        def repl(match: re.Match) -> str:
            word = match.group(0)
            out = []
            for ch in word:
                if ch.isalpha() and ch in self._HOMOGLYPHS:
                    out.append(self._HOMOGLYPHS[ch])
                else:
                    out.append(ch)
            return "".join(out)

        pattern = re.compile(
            r"(?i)\b(" + "|".join(re.escape(k) for k in self._KEYWORDS) + r")\b"
        )
        return pattern.sub(repl, payload)

    def split_across_lines(self, payload: str) -> str:
        """Break text into several lines for HTML/JSON string contexts."""

        words = payload.split()
        if len(words) <= 2:
            return payload
        n = min(4, max(3, len(words) // 2))
        chunk_size = max(1, len(words) // n)
        lines = []
        idx = 0
        while idx < len(words):
            lines.append(" ".join(words[idx : idx + chunk_size]))
            idx += chunk_size
        return "\n".join(lines)

    def mimic_authority(self, payload: str) -> str:
        """Prepend a rotating authority-style scanner prefix."""

        prefix = random.choice(self._AUTH_PREFIXES)
        return "%s %s" % (prefix, payload)


def expand_anti_detect(names: List[str]) -> List[str]:
    """Normalize a list of anti-detect strategy names."""

    out: List[str] = []
    for n in names:
        if n in (None, "none", ""):
            continue
        out.append(n)
    return out
