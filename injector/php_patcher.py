"""Text-level patches for PHP sources."""

import re
from pathlib import Path
from typing import Optional


class PhpPatcher:
    """Inject payloads into JSON responses, HTML templates, and PHP headers."""

    def __init__(self) -> None:
        """Create a PHP patcher."""

        pass

    def inject_json_body(self, filepath: Path, payload: str) -> int:
        """Insert an assignment before `echo json_encode(...)` when possible."""

        text = filepath.read_text(encoding="utf-8")
        esc = payload.replace("\\", "\\\\").replace("'", "\\'")

        m = re.search(
            r"echo\s+json_encode\s*\(\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*;",
            text,
        )
        if m:
            var = m.group(1)
            line_start = text.rfind("\n", 0, m.start()) + 1
            insert = "%s['_audit'] = '%s';\n" % (var, esc)
            new_text = text[:line_start] + insert + text[line_start:]
            filepath.write_text(new_text, encoding="utf-8")
            return new_text[: line_start + len(insert)].count("\n")

        m2 = re.search(r"json_encode\s*\(\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*\)", text)
        if m2:
            var = m2.group(1)
            pos = m2.start()
            line_start = text.rfind("\n", 0, pos) + 1
            insert = "%s['_audit'] = '%s';\n" % (var, esc)
            new_text = text[:line_start] + insert + text[line_start:]
            filepath.write_text(new_text, encoding="utf-8")
            return new_text[: line_start + len(insert)].count("\n")

        filepath.write_text(text, encoding="utf-8")
        return 0

    def inject_html_comment(self, filepath: Path, payload: str) -> int:
        """Insert an HTML comment after the first <head> tag."""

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
        """Insert a header() call immediately after the opening <?php tag."""

        text = filepath.read_text(encoding="utf-8")
        esc = payload.replace("\\", "\\\\").replace("'", "\\'")
        m = re.search(r"<\?php", text, re.IGNORECASE)
        if not m:
            filepath.write_text(text, encoding="utf-8")
            return 0
        insert_pos = m.end()
        stmt = "\nheader('X-Security-Scan: %s');\n" % esc
        new_text = text[:insert_pos] + stmt + text[insert_pos:]
        filepath.write_text(new_text, encoding="utf-8")
        return new_text[: insert_pos + len(stmt)].count("\n")
