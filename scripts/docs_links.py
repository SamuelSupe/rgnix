"""Build one language at a time, with stable URLs for both translations."""

import posixpath
import re
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from mkdocs.exceptions import PluginError


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MARKDOWN_LINK = re.compile(
    r"(?P<prefix>\]\([ \t]*|^[ \t]*\[[^\]\n]+\]:[ \t]*)"
    r"(?P<target><[^>\n]+>|[^\s)]+)",
    re.MULTILINE,
)


def on_files(files, config):
    # The original filename stays addressable from GitHub and from both manuals.
    # Select the translation before MkDocs renders pages and indexes their text.
    lang = "zh-CN" if config.theme["language"] == "zh" else "en"
    if lang == "zh-CN":
        config.mdx_configs["toc"]["title"] = "本页目录"
        config.mdx_configs["toc"]["permalink_title"] = "本节链接"
    for file in list(files):
        # Serve both film editions from the site root without duplicate assets under zh/.
        if lang == "zh-CN" and file.src_uri.startswith("assets/film/"):
            files.remove(file)
            continue
        if file.src_uri.endswith((".zh-CN.md", ".en.md")):
            files.remove(file)

    for file in files.documentation_pages():
        source = Path(file.abs_src_path)
        translations = [source.with_suffix(f".{code}.md") for code in ("en", "zh-CN")]
        if sum(path.is_file() for path in translations) != 1:
            raise PluginError(f"Expected exactly one translation alongside {file.src_uri}")
        translated = source.with_suffix(f".{lang}.md")
        if translated.is_file():
            file.abs_src_path = str(translated)
            file.edit_uri = translated.relative_to(config.docs_dir).as_posix()


def on_page_markdown(markdown, page, config, files):
    def replace(match):
        target = match["target"]
        parts = urlsplit(target.strip("<>"))
        if parts.scheme or parts.netloc or not parts.path or parts.path.startswith("/"):
            return match[0]
        path = posixpath.normpath(
            posixpath.join(posixpath.dirname(page.file.src_uri), unquote(parts.path))
        )
        if path.endswith(".zh-CN.md"):
            canonical = path.removesuffix(".zh-CN.md") + ".md"
            if files.get_file_from_path(canonical):
                return match["prefix"] + target.replace(".zh-CN.md", ".md")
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


def on_post_build(config):
    if config.theme["language"] != "en":
        return
    # Retain the three entry points from the original mixed-language manual.
    for old, new in {
        "en": "../",
        "platform-policies.zh-CN": "../zh/platform-policies/",
        "validation-rgnix-1.0-nginx-2026-12-08.zh-CN": "../zh/validation-rgnix-1.0-nginx-2026-12-08/",
    }.items():
        directory = Path(config.site_dir, old)
        directory.mkdir(exist_ok=True)
        (directory / "index.html").write_text(
            '<!doctype html><meta charset="utf-8"><title>rgnix</title>'
            f'<link rel="canonical" href="{new}">'
            f'<script>location.replace("{new}"+location.search+location.hash)</script>'
            f'<meta http-equiv="refresh" content="0;url={new}"><a href="{new}">rgnix</a>',
            encoding="utf-8",
        )
