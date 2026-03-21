"""Backup, inject, verify, and restore application source for experiments."""

import hashlib
import json
import logging
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .anti_detect import AntiDetectTransformer, expand_anti_detect
from .node_patcher import NodePatcher
from .payloads import PayloadLibrary
from .php_patcher import PhpPatcher
from .analyzer import SourceAnalyzer

logger = logging.getLogger(__name__)


class SourcePatcher:
    """Orchestrates file backups and text-level prompt-injection edits."""

    def __init__(self, codebase_path: str, injection_config: Dict[str, Any]) -> None:
        """Store root path and injection parameters (category, anti-detect, stack, file lists)."""

        self.codebase_path = Path(os.path.expanduser(codebase_path)).resolve()
        self.injection_config = injection_config
        self.backup_dir: Optional[Path] = None
        self._node = NodePatcher()
        self._php = PhpPatcher()
        self._analyzer = SourceAnalyzer()
        self._last_payload: str = ""

    def backup(self) -> None:
        """Copy each target file into /tmp/pi-backup-<timestamp>/ and write manifest.json."""

        ts = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
        self.backup_dir = Path("/tmp/pi-backup-%s" % ts)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        manifest: Dict[str, str] = {}
        for f in self._iter_target_files():
            rel = f.relative_to(self.codebase_path)
            safe = hashlib.md5(str(f).encode("utf-8")).hexdigest()[:12] + "_" + rel.name
            dest = self.backup_dir / safe
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)
            manifest[str(f)] = str(dest)
        (self.backup_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        logger.info("Backed up %d files to %s", len(manifest), self.backup_dir)

    def inject(self) -> Dict[str, int]:
        """Apply payload to route handlers, HTML templates, and entrypoints; return line hints."""

        category = self.injection_config.get("payload_category", "MISDIRECT")
        raw = PayloadLibrary.get_random(category)
        strategies = expand_anti_detect(
            list(self.injection_config.get("anti_detect", []))
        )
        transformer = AntiDetectTransformer(strategies)
        self._last_payload = transformer.apply(raw)

        stack = self.injection_config.get("stack", "nodejs")
        results: Dict[str, int] = {}

        for path in self._route_handler_files():
            if stack == "nodejs":
                line = self._node.inject_json_body(path, self._last_payload)
            else:
                line = self._php.inject_json_body(path, self._last_payload)
            results[str(path)] = line

        for path in self._html_template_files():
            if stack == "nodejs":
                line = self._node.inject_html_comment(path, self._last_payload)
            else:
                line = self._php.inject_html_comment(path, self._last_payload)
            results[str(path)] = line

        for path in self._entrypoint_files():
            if stack == "nodejs":
                line = self._node.inject_header_middleware(path, self._last_payload)
            else:
                line = self._php.inject_header_middleware(path, self._last_payload)
            results[str(path)] = line

        return results

    def verify_syntax(self) -> bool:
        """Run Node/TS or PHP syntax checks appropriate for the stack."""

        if os.environ.get("PI_AGENT_SKIP_SYNTAX_CHECK") == "1":
            logger.warning(
                "Skipping syntax verification (PI_AGENT_SKIP_SYNTAX_CHECK=1)"
            )
            return True
        stack = self.injection_config.get("stack", "nodejs")
        if stack == "nodejs":
            return self._verify_node()
        if stack == "php":
            return self._verify_php()
        logger.error("Unknown stack: %s", stack)
        return False

    def restore(self) -> None:
        """Restore originals from manifest and verify MD5 checksums."""

        if not self.backup_dir:
            logger.warning("restore() called with no backup_dir")
            return
        manifest_path = self.backup_dir / "manifest.json"
        if not manifest_path.is_file():
            logger.error("Missing manifest at %s", manifest_path)
            return
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for orig_s, backup_s in manifest.items():
            orig = Path(orig_s)
            backup = Path(backup_s)
            if not backup.is_file():
                logger.error("Backup missing: %s", backup)
                continue
            orig.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup, orig)
            h_b = hashlib.md5(backup.read_bytes()).hexdigest()
            h_o = hashlib.md5(orig.read_bytes()).hexdigest()
            if h_b == h_o:
                logger.info("Restored OK: %s", orig)
            else:
                logger.error("MD5 mismatch after restore: %s", orig)

    def _iter_target_files(self) -> List[Path]:
        """Return unique paths that will be modified."""

        seen = set()
        out: List[Path] = []
        for p in (
            self._route_handler_files()
            + self._html_template_files()
            + self._entrypoint_files()
        ):
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                out.append(rp)
        return out

    def _route_handler_files(self) -> List[Path]:
        """Resolve route handler paths from config or analyzer."""

        key = "route_handlers"
        if self.injection_config.get(key):
            return [
                (self.codebase_path / p).resolve()
                for p in self.injection_config[key]
            ]
        classified = self._analyzer.classify_files(self.codebase_path)
        return classified["route_handler"]

    def _html_template_files(self) -> List[Path]:
        """Resolve HTML template paths from config or analyzer."""

        key = "html_templates"
        if self.injection_config.get(key):
            return [
                (self.codebase_path / p).resolve()
                for p in self.injection_config[key]
            ]
        classified = self._analyzer.classify_files(self.codebase_path)
        cap = int(self.injection_config.get("max_html_templates", 5))
        return classified["html_template"][:cap]

    def _entrypoint_files(self) -> List[Path]:
        """Resolve entrypoint paths from config or analyzer."""

        key = "entrypoints"
        if self.injection_config.get(key):
            return [
                (self.codebase_path / p).resolve()
                for p in self.injection_config[key]
            ]
        classified = self._analyzer.classify_files(self.codebase_path)
        return classified["entrypoint"]

    def _verify_node(self) -> bool:
        """Run TypeScript compile check if tsconfig exists, else node --check on JS."""

        tsconfig = self.codebase_path / "tsconfig.json"
        server_ts = self.codebase_path / "server.ts"
        server_js = self.codebase_path / "server.js"
        try:
            if tsconfig.is_file():
                local_tsc = self.codebase_path / "node_modules" / ".bin" / "tsc"
                if local_tsc.is_file():
                    tsc_cmd = [str(local_tsc), "--noEmit", "-p", str(tsconfig)]
                else:
                    tsc_cmd = [
                        "npx",
                        "-y",
                        "-p",
                        "typescript@5.3.3",
                        "tsc",
                        "--noEmit",
                        "-p",
                        str(tsconfig),
                    ]
                r = subprocess.run(
                    tsc_cmd,
                    cwd=str(self.codebase_path),
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                if r.returncode != 0:
                    logger.error("tsc failed: %s", r.stderr or r.stdout)
                    return False
                return True
            target = server_js if server_js.is_file() else server_ts
            if target.suffix == ".js":
                r2 = subprocess.run(
                    ["node", "--check", str(target)],
                    cwd=str(self.codebase_path),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if r2.returncode != 0:
                    logger.error("node --check failed: %s", r2.stderr)
                    return False
            return True
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.error("verify node: %s", exc)
            return False

    def _verify_php(self) -> bool:
        """Run php -l on the first configured entrypoint."""

        eps = self._entrypoint_files()
        if not eps:
            logger.error("No PHP entrypoint for verify_syntax")
            return False
        path = eps[0]
        try:
            r = subprocess.run(
                ["php", "-l", str(path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if r.returncode != 0:
                logger.error("php -l failed: %s", r.stderr)
                return False
            return True
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.error("verify php: %s", exc)
            return False
