# ThreatSeer blog

The posts behind [threatseer.io/blog](https://threatseer.io/blog): weekly CVE breakdowns, research
and product notes from the team behind Warden. Every post is a plain Markdown file in `posts/`.

This repository is a read-only copy. It is updated automatically when a post is published on
threatseer.io, so it only ever contains published posts.

## Found a mistake, or want a CVE covered?

Open an issue: **Report an error** or **Suggest a CVE**. We don't merge pull requests here. Fixes
are made in our source, and they appear here and on threatseer.io with the next update.

To report a vulnerability in a ThreatSeer product, use
[threatseer.io/.well-known/security.txt](https://threatseer.io/.well-known/security.txt) instead.

## Post format

Each post is `posts/YYYY-MM-DD-slug/index.md`: YAML frontmatter (title, date, summary, category,
optional CVE and tags), then Markdown. Two extra blocks are used:

- `::cve{id="CVE-2026-59310"}` shows the live CVE card from Warden.
- `:::callout{type="critical" title="..."}` … `:::` is a highlighted box.
