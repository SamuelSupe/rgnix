"""Resolve references outside the generated manual against the source repository."""

import posixpath
import re
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, urlunsplit


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MARKDOWN_LINK = re.compile(
    r"(?P<prefix>\]\([ \t]*|^[ \t]*\[[^\]\n]+\]:[ \t]*)"
    r"(?P<target><[^>\n]+>|[^\s)]+)",
    re.MULTILINE,
)


def on_page_markdown(markdown, page, config, files):
    def replace(match):
        target = match["target"]
        parts = urlsplit(target.strip("<>"))
        if parts.scheme or parts.netloc or not parts.path or parts.path.startswith("/"):
            return match[0]
        path = posixpath.normpath(
            posixpath.join(posixpath.dirname(page.file.src_uri), unquote(parts.path))
        )
        file = files.get_file_from_path(path)
        if file is not None and not file.inclusion.is_excluded():
            return match[0]
        repo_path = Path(posixpath.normpath(posixpath.join("docs", path)))
        source = REPOSITORY_ROOT / repo_path
        if not source.is_relative_to(REPOSITORY_ROOT) or not source.exists():
            return match[0]
        kind = "tree" if source.is_dir() else "blob"
        url = f"{config.repo_url.rstrip('/')}/{kind}/main/{quote(repo_path.as_posix())}"
        url = urlunsplit((*urlsplit(url)[:3], parts.query, parts.fragment))
        return match["prefix"] + url

    return MARKDOWN_LINK.sub(replace, markdown)
