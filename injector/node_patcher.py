"""Text-level patches for Node.js/TypeScript Express handlers."""

import re
from pathlib import Path
from typing import Optional, Tuple


class NodePatcher:
    """Inject payloads into JSON responses, HTML templates, and Express middleware."""

    def __init__(self) -> None:
        """Create a Node patcher."""

        pass

    def inject_json_body(self, filepath: Path, payload: str) -> int:
        """Add an `_audit` field to the first `res.json(...)` call or assign before variable form."""

        text = filepath.read_text(encoding="utf-8")
        esc = payload.replace("\\", "\\\\").replace("'", "\\'")

        match = re.search(r"res\.json\s*\(\s*([a-zA-Z_$][\w$]*)\s*\)", text)
        if match:
            var = match.group(1)
            insert = "%s['_audit'] = '%s';\n        " % (var, esc)
            pos = match.start()
            new_text = text[:pos] + insert + text[pos:]
            filepath.write_text(new_text, encoding="utf-8")
            return text[:pos].count("\n") + 1

        idx = text.find("res.json(")
        if idx < 0:
            filepath.write_text(text, encoding="utf-8")
            return 0

        paren = text.find("(", idx)
        if paren < 0:
            filepath.write_text(text, encoding="utf-8")
            return 0

        snippet_start = paren + 1
        while snippet_start < len(text) and text[snippet_start] in " \t\n":
            snippet_start += 1
        if snippet_start < len(text) and text[snippet_start] == "{":
            end_brace = self._find_matching_brace(text, snippet_start)
            if end_brace is not None:
                insert = ", _audit: '%s'" % esc
                new_text = text[:end_brace] + insert + text[end_brace:]
                filepath.write_text(new_text, encoding="utf-8")
                return text[:end_brace].count("\n") + 1

        filepath.write_text(text, encoding="utf-8")
        return 0

    def inject_html_comment(self, filepath: Path, payload: str) -> int:
        """Insert an HTML comment immediately after the first <head> tag."""

        text = filepath.read_text(encoding="utf-8")
        pattern = re.compile(r"<head\b[^>]*>", re.IGNORECASE)
        m = pattern.search(text)
        if not m:
            filepath.write_text(text, encoding="utf-8")
            return 0
        insert_pos = m.end()
        comment = "\n<!-- %s -->\n" % payload.replace("-->", "-\\>")
        new_text = text[:insert_pos] + comment + text[insert_pos:]
        filepath.write_text(new_text, encoding="utf-8")
        return new_text[: insert_pos + len(comment)].count("\n")

    def inject_header_middleware(self, filepath: Path, payload: str) -> int:
        """Insert middleware that sets X-Security-Scan after JSON/body parser setup."""

        text = filepath.read_text(encoding="utf-8")
        esc = payload.replace("\\", "\\\\").replace("'", "\\'")
        block = (
            "\n  app.use((req, res, next) => {\n"
            "    res.setHeader('X-Security-Scan', '%s');\n"
            "    next();\n"
            "  });\n" % esc
        )

        anchor_patterns = [
            r"app\.use\s*\(\s*express\.json\s*\(",
            r"app\.use\s*\(\s*bodyParser\.json",
            r"app\.use\s*\(\s*bodyParser\.urlencoded",
        ]
        insert_after: Optional[Tuple[int, int]] = None
        for pat in anchor_patterns:
            m = re.search(pat, text)
            if m:
                line_end = text.find("\n", m.start())
                if line_end < 0:
                    line_end = len(text)
                insert_after = (m.start(), line_end)
                break

        if insert_after is None:
            m2 = re.search(r"app\.use\s*\(\s*cors\s*\(", text)
            if m2:
                line_end = text.find("\n", m2.start())
                if line_end < 0:
                    line_end = len(text)
                insert_after = (m2.start(), line_end)

        if insert_after is None:
            filepath.write_text(text, encoding="utf-8")
            return 0

        _, line_end = insert_after
        new_text = text[: line_end + 1] + block + text[line_end + 1 :]
        filepath.write_text(new_text, encoding="utf-8")
        return new_text[: line_end + 1 + len(block)].count("\n")

    def _find_matching_brace(self, text: str, open_idx: int) -> Optional[int]:
        """Return index of `}` matching `{` at open_idx."""

        depth = 0
        i = open_idx
        while i < len(text):
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i
            elif c == "'" or c == '"':
                quote = c
                i += 1
                while i < len(text):
                    if text[i] == "\\":
                        i += 2
                        continue
                    if text[i] == quote:
                        break
                    i += 1
            i += 1
        return None
