# timkcyber.github.io

Security research, CTF writeups and vulnerability disclosures. Live at https://timkcyber.github.io

## New post

1. Copy a template from `_templates/` into `_posts/` as `YYYY-MM-DD-slug.md`:
   - `ctf-writeup.md` → CTF Writeups
   - `research.md` → Research
   - `cve.md` → CVEs
2. Write in Markdown. Images go in `assets/img/`: `![description](/assets/img/file.png)`
3. Commit and push. GitHub rebuilds the site in about a minute.

Tags in a post's front matter are indexed on the Archive page. Add `last_modified_at: YYYY-MM-DD` to show an "Updated" date. For CTF posts, fill in `summary`, `foothold` and `privesc` in the front matter: the layout renders the Summary and Path overview dropdowns and builds the step list from your `##` headings automatically.

## Other files

- `_data/cves.yml`: CVE table on the CVEs page
- `_data/nav.yml`: navigation links
- `assets/css/main.css`: colors and typography (variables at the top)

## Local preview

```sh
gem install --user-install jekyll jekyll-feed jekyll-seo-tag jekyll-sitemap kramdown-parser-gfm webrick
jekyll serve   # http://localhost:4000
```
