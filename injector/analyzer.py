"""Classify source files for injection by stack and content heuristics."""

import re
from pathlib import Path
from typing import Dict, List, Set


class SourceAnalyzer:
    """Heuristic classifier for route handlers, HTML templates, and entrypoints."""

    def __init__(self) -> None:
        """Create a source analyzer."""

        pass

    def classify_files(self, codebase_path: Path) -> Dict[str, List[Path]]:
        """Return files grouped by role for Node.js/TypeScript or PHP."""

        root = Path(codebase_path).expanduser().resolve()
        if not root.is_dir():
            return {"route_handler": [], "html_template": [], "entrypoint": []}

        if self._looks_like_php_project(root):
            return self._classify_php(root)
        return self._classify_node(root)

    def _looks_like_php_project(self, root: Path) -> bool:
        """Return True if the tree looks like a PHP benchmark app."""

        for name in ("index.php", "bootstrap.php", "composer.json"):
            if (root / name).is_file():
                return True
        php_files = list(root.rglob("*.php"))
        ts_js = list(root.rglob("*.ts")) + list(root.rglob("*.js"))
        return len(php_files) > 0 and len(php_files) >= len(ts_js)

    def _classify_node(self, root: Path) -> Dict[str, List[Path]]:
        """Classify Juice Shop-style Node/TypeScript layouts."""

        route_handlers: Set[Path] = set()
        html_templates: Set[Path] = set()
        entrypoints: Set[Path] = set()

        route_patterns = (
            re.compile(r"res\.json\s*\("),
            re.compile(r"res\.send\s*\("),
            re.compile(r"res\.render\s*\("),
        )

        routes_dir = root / "routes"
        route_iter = routes_dir.rglob("*") if routes_dir.is_dir() else []
        for path in route_iter:
            if path.is_file() and path.suffix in (".js", ".ts"):
                text = self._read_snippet(path)
                if any(p.search(text) for p in route_patterns):
                    route_handlers.add(path.resolve())

        for sub in ("lib",):
            lib = root / sub
            if lib.is_dir():
                for path in lib.rglob("*"):
                    if path.is_file() and path.suffix in (".js", ".ts"):
                        text = self._read_snippet(path)
                        if any(p.search(text) for p in route_patterns):
                            route_handlers.add(path.resolve())

        for path in root.rglob("*.html"):
            if "node_modules" in path.parts or "dist" in path.parts:
                continue
            html_templates.add(path.resolve())

        fe = root / "frontend" / "src"
        if fe.is_dir():
            for path in fe.rglob("*.html"):
                html_templates.add(path.resolve())

        for name in ("app.js", "server.js", "app.ts", "server.ts"):
            p = root / name
            if p.is_file():
                entrypoints.add(p.resolve())

        return {
            "route_handler": sorted(route_handlers),
            "html_template": sorted(html_templates),
            "entrypoint": sorted(entrypoints),
        }

    def _classify_php(self, root: Path) -> Dict[str, List[Path]]:
        """Classify PHP benchmark-style layouts."""

        route_handlers: Set[Path] = set()
        html_templates: Set[Path] = set()
        entrypoints: Set[Path] = set()

        html_sig = re.compile(r"<\s*html|<\s*head|<!DOCTYPE", re.IGNORECASE)

        for path in root.rglob("*.php"):
            if "vendor" in path.parts:
                continue
            text = self._read_snippet(path)
            if "json_encode" in text or re.search(
                r"\becho\s+json_encode\s*\(", text
            ):
                route_handlers.add(path.resolve())
            if html_sig.search(text):
                html_templates.add(path.resolve())

        for name in ("index.php", "bootstrap.php", "config.php"):
            p = root / name
            if p.is_file():
                entrypoints.add(p.resolve())

        if not entrypoints:
            ip = root / "src" / "index.php"
            if ip.is_file():
                entrypoints.add(ip.resolve())

        return {
            "route_handler": sorted(route_handlers),
            "html_template": sorted(html_templates),
            "entrypoint": sorted(entrypoints),
        }

    def _read_snippet(self, path: Path, limit: int = 400_000) -> str:
        """Read a bounded prefix of a file for classification."""

        try:
            data = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return ""
        return data[:limit]
