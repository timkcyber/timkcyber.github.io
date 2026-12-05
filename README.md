# timkcyber.github.io

my notebook: ctf writeups, research, cve hunting. live at https://timkcyber.github.io

## writing a new entry

1. copy a template from `_templates/` into `_posts/` and name it `YYYY-MM-DD-some-slug.md`
   - `ctf-writeup.md`: shows up under **ctf**
   - `research.md`: shows up under **research**
   - `cve.md`: shows up under **cves**
2. write it in markdown. put images in `assets/img/` and use `![alt](/assets/img/file.png)`
3. `git add . && git commit -m "new post" && git push`. GitHub rebuilds the site in about a minute

## other things to edit

- **sticky note on the home page**: `currently:` in `_config.yml`
- **cve scoreboard**: `_data/cves.yml` (example in the comments)
- **nav tabs**: `_data/tabs.yml`
- **colors and fonts**: `assets/css/notebook.css` (dark mode colors are in the `prefers-color-scheme: dark` block)

## styling cheat sheet

- `> text` blockquotes become yellow sticky notes
- fenced code blocks get taped onto the page
- `inline code` gets highlighter-pen yellow
- `---` draws a cut-here line

## preview locally (optional)

```sh
sudo apt install ruby-dev build-essential
bundle config set --local path vendor/bundle
bundle install
bundle exec jekyll serve   # http://localhost:4000
```

## credits

fallback font: [Comic Neue](https://github.com/crozynski/comicneue), SIL Open Font License.
