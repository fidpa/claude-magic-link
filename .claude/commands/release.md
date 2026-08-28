---
description: "Schnuere einen Release durch: Version, Changelog, Pruefungen, Commit, Tag, Push, veroeffentlichte GitHub-Release."
argument-hint: "[patch|minor|major|X.Y.Z]"
---

# Release (vX.Y.Z)

**Beschreibung:** Schnuere einen Release durch: Version, Changelog, Pruefungen,
Commit, Tag, Push, veroeffentlichte GitHub-Release.

---

# EXECUTION DIRECTIVE

**Der Aufruf dieses Slash Commands IST die explizite User-Beauftragung -- fuer den
gesamten Weg bis zur veroeffentlichten Release.** Beginne SOFORT. KEINE
Rueckfragen, ob du starten sollst, ob du pushen darfst, ob du veroeffentlichen
sollst. Das ist mit dem Aufruf beauftragt.

`$ARGUMENTS` (falls vorhanden) gibt die Stufe oder die Zielversion vor:
`patch`, `minor`, `major` oder eine vollstaendige Nummer wie `0.2.0`. Fehlt das
Argument, leite die Stufe aus den Aenderungen ab und **sage sie im Bericht mit
Begruendung an**, statt zu fragen.

**Angehalten wird nur, wenn Weitermachen Schaden anrichtet:**

1. **Verbotene-Strings-Scan meldet einen echten Treffer** (Schritt 5) -- ein
   privater Pfad oder Klarname ist nach dem Push dauerhaft oeffentlich.
2. **Eine lokale Pruefung ist rot** (Schritt 6).
3. **Verdacht auf brechende Aenderung**, ohne dass `$ARGUMENTS` das bestaetigt.
4. **Eine Aenderung im Baum, die erkennbar nicht dahin gehoert** (Schritt 1).

Alles andere wird gemacht, nicht gefragt.

---

## Ausgabesprache

**Der Bericht an den Betreiber ist auf Deutsch.** Technische Begriffe bleiben
Englisch.

**Alle Artefakte im Repository sind Englisch** -- Changelog, Release-Notes,
Commit-Message, Code-Kommentare, README.

---

## Was hier passiert

Oeffentliches Repository auf GitHub (`fidpa/claude-magic-link`), reines Python
3.14+, keine Dependencies, Semantic Versioning.

**`lint.yml` laeuft auf Push nach `main` und auf Pull Requests** mit fuenf Jobs:
Syntax-Check (py_compile + Import + CLI), Version-Konsistenz, Markdown-Links,
Changelog-Links und gitleaks. **Es gibt keine Testsuite** -- kein Job prueft
Verhalten. Die lokalen Pruefungen laufen trotzdem vollstaendig und vor dem
Commit, damit ein Fehler vor dem Push auffaellt.

Die Version lebt an **genau zwei Stellen**: `pyproject.toml` (Zeile `version`)
und `src/claude_magic_link/__init__.py` (`__version__`). Beide muessen
uebereinstimmen.

Dieser Command endet an der veroeffentlichten Release. Das Ausrollen (z.B.
`pipx upgrade`) ist manuell und nicht Teil dieses Commands.

---

## Workflow

### 1. Umfang aufnehmen und Version bestimmen

```bash
git status --short
git log --oneline -5
grep -m1 'version' pyproject.toml
grep '__version__' src/claude_magic_link/__init__.py
git diff HEAD --stat
```

Aus den Aenderungen die Stufe ableiten und **benennen**:

- **PATCH** (0.1.0 -> 0.1.1): Fehlerbehebung, korrigierte Doku, Kommentare.
- **MINOR** (0.1.x -> 0.2.0): neues Feature, neue CLI-Option, neue
  Config-Option, geaendertes Sicherheitsmodell.
- **MAJOR** (0.x -> 1.0.0): brechende Aenderung -- Config-Format aendert sich,
  CLI-Optionen verschwinden oder aendern ihre Semantik.

### 2. Version bumpen -- genau zwei Stellen

```bash
grep -n 'version' pyproject.toml
grep -n '__version__' src/claude_magic_link/__init__.py
```

Beide von Hand ersetzen (Edit-Werkzeug). Gegenprobe:

```bash
grep -m1 'version' pyproject.toml
grep '__version__' src/claude_magic_link/__init__.py
# Beide muessen exakt X.Y.Z zeigen
```

Keine zweite Versionsstelle im Code:

```bash
rg -n '[0-9]+\.[0-9]+\.[0-9]+' src/claude_magic_link/ \
  | grep -v __pycache__ \
  | grep -v '__init__.py' \
  || echo "OK: keine zweite Versionsstelle"
```

### 3. Changelog-Abschnitt schreiben (Englisch)

Existiert `CHANGELOG.md` noch nicht, anlegen mit Keep a Changelog Format:

```markdown
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [X.Y.Z] - YYYY-MM-DD

### Added / Changed / Fixed / Security
- ...

[Unreleased]: https://github.com/fidpa/claude-magic-link/compare/vX.Y.Z...HEAD
[X.Y.Z]: https://github.com/fidpa/claude-magic-link/releases/tag/vX.Y.Z
```

Existiert er bereits, den Inhalt von `## [Unreleased]` in den neuen Abschnitt
ueberführen. `## [Unreleased]` bleibt stehen, **leer**.

Link-Definitionen am Dateiende mitpflegen. Gate:

```bash
for v in $(grep -oE '^## \[[0-9]+\.[0-9]+\.[0-9]+\]' CHANGELOG.md | tr -d '#[] '); do
  grep -q "^\[$v\]:" CHANGELOG.md && echo "OK  $v" || echo "FEHLT Link-Definition: $v"
done
```

### 4. Doku gegen den Code pruefen

| Geaendert | Zieht nach |
|---|---|
| Neue/geaenderte CLI-Option | `README.md` (CLI Reference), `parse_args()` in `cli.py` |
| Neue/geaenderte Config-Option | `README.md` (Configuration), `config.example.toml`, `config.py` |
| Security-Modell | `SECURITY.md`, `README.md` (Security-Abschnitt) |
| Neue/entfernte Datei unter `src/` | Kein Architekturbaum in README, aber ggf. Imports pruefen |
| LaunchAgent/systemd-Beispiele | `README.md` (Running as a Service) |

Gates:

```bash
# CLI-Optionen: argparse gegen README
diff <(grep -oE "'--[a-z-]+'" src/claude_magic_link/cli.py | tr -d "'" | sort -u) \
     <(grep -oE '\-\-[a-z-]+' README.md | sort -u | grep -v '\-\-config') \
  | grep -E '^[<>]' || echo "OK: CLI-Optionen deckungsgleich"

# Config-Optionen: config.py Defaults gegen config.example.toml
# (manuell pruefen -- Formate zu unterschiedlich fuer diff)

# Relative Links in Markdown
python3 -c "
import re, os, glob
bad = []
for f in glob.glob('*.md'):
    base = os.path.dirname(f)
    for m in re.finditer(r'\[[^\]]*\]\(([^)#\s]+)\)', open(f).read()):
        t = m.group(1)
        if t.startswith(('http', 'mailto:')):
            continue
        if not os.path.exists(os.path.normpath(os.path.join(base, t))):
            bad.append((f, t))
print('BROKEN:', *bad, sep='\n  ') if bad else print('alle relativen Links OK')
"
```

### 5. Verbotene-Strings-Scan (Pflicht vor jedem Commit)

```bash
FILES=($(git ls-files))
[ ${#FILES[@]} -gt 0 ] || echo "ABBRUCH: Dateiliste leer"

# Private Pfade und Klarnamen
rg -in "/home/|/Users/|C:\\\\Users|\barni\b|\bmarc\b|\ballgeier\b|nextcloud" "${FILES[@]}" \
  | grep -vE "/Users/(yourname|unknown)" \
  | grep -vEi "(copyright|\(c\)|authors? *=).*marc allgeier" \
  | grep -vE "\*{0,2}Marc Allgeier\*{0,2} \(\[@fidpa\]" \
  || echo "OK: keine privaten Pfade oder Klarnamen"

# Credential-Muster (erwartet: keine Treffer)
rg -n "sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|-----BEGIN [A-Z ]*PRIVATE KEY-----" "${FILES[@]}" \
  || echo "OK: keine Credential-Muster"

# IP-Adressen (erwartet: keine echten)
rg -n "([0-9]{1,3}\.){3}[0-9]{1,3}" "${FILES[@]}" \
  | grep -vE "192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1|0\.0\.0\.0" \
  || echo "OK: keine echten IPs"
```

Ein echter Treffer **stoppt den Release**.

### 6. Pruefen

```bash
# 1. Syntax aller Module
python3 -m py_compile src/claude_magic_link/__init__.py
python3 -m py_compile src/claude_magic_link/__main__.py
python3 -m py_compile src/claude_magic_link/cli.py
python3 -m py_compile src/claude_magic_link/config.py
python3 -m py_compile src/claude_magic_link/imap.py
python3 -m py_compile src/claude_magic_link/opener.py
python3 -m py_compile src/claude_magic_link/security.py
python3 -m py_compile src/claude_magic_link/state.py
echo "Syntax OK"

# 2. Import-Check (alle Module laden sich gegenseitig korrekt)
python3 -c "import claude_magic_link; print(f'Version: {claude_magic_link.__version__}')"

# 3. CLI laeuft
python3 -m claude_magic_link --version
python3 -m claude_magic_link --help > /dev/null && echo "CLI OK"

# 4. Build-Test (Paket laesst sich bauen)
python3 -m build --sdist --no-isolation 2>&1 | tail -1
# Aufraumen:
rm -rf dist/ *.egg-info src/*.egg-info

# 5. Version konsistent
V_PYPROJECT=$(grep -m1 'version' pyproject.toml | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
V_INIT=$(grep '__version__' src/claude_magic_link/__init__.py | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
[ "$V_PYPROJECT" = "$V_INIT" ] && echo "OK: Versionen konsistent ($V_PYPROJECT)" \
  || echo "ABBRUCH: pyproject.toml ($V_PYPROJECT) != __init__.py ($V_INIT)"
```

### 7. Namentlich stagen und committen

```bash
git add <datei> <datei> ...      # jede Datei namentlich
                                 # NIEMALS git add -A / git add .
git status --short
git diff --cached --stat
git commit -m "vX.Y.Z"
```

- **Commit-Message ist ausschliesslich `vX.Y.Z`** -- eine Zeile, sonst nichts.
  Kein `Co-Authored-By`-Trailer, keine `Claude-Session`-Zeile.

### 8. Annotierten Tag anlegen

Konsistenzpruefung vorher:

```bash
V="X.Y.Z"
test "$(grep -m1 'version' pyproject.toml | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')" = "$V" \
  || echo "ABBRUCH: pyproject.toml != Tag"
grep -q "^## \[$V\]" CHANGELOG.md || echo "ABBRUCH: kein Changelog-Abschnitt"
```

```bash
git tag vX.Y.Z -a -m "vX.Y.Z"
git show vX.Y.Z --stat --no-patch | head -8
```

**Hinweis zur Argument-Reihenfolge:** Auf dieser Maschine blockiert ein Hook
`git tag -a` (das `-a` nach `tag` matcht ein Scan-Muster). `git tag vX.Y.Z -a
-m "vX.Y.Z"` umgeht das, erzeugt denselben annotierten Tag.

### 9. Push und CI abwarten

```bash
git remote -v
git branch --show-current
git log --oneline origin/main..HEAD
git push origin main
git push origin vX.Y.Z
```

Der Push nach `main` startet `lint.yml`. Dessen Ergebnis wird **abgewartet,
bevor** die Release angelegt wird.

```bash
SHA=$(git rev-parse HEAD)

until [ "$(gh run list --repo fidpa/claude-magic-link --limit 10 --json headSha,status \
             --jq "[.[] | select(.headSha==\"$SHA\" and .status==\"completed\")] | length")" -ge 1 ]; do
  gh run list --repo fidpa/claude-magic-link --limit 10 --json headSha,workflowName,status,conclusion \
    --jq ".[] | select(.headSha==\"$SHA\") | \"\(.workflowName) \(.status)/\(.conclusion)\""
  sleep 30
done

gh run list --repo fidpa/claude-magic-link --limit 10 --json headSha,workflowName,conclusion,url \
  --jq ".[] | select(.headSha==\"$SHA\") | \"\(.workflowName) \(.conclusion) \(.url)\""
```

**Ist die CI rot:** die Release **nicht** anlegen. Ursache melden.

### 10. Release veroeffentlichen

```bash
# Changelog-Abschnitt ausschneiden
awk '/^## \[X\.Y\.Z\]/{f=1; next} /^## \[/{f=0} f' CHANGELOG.md > /tmp/notes-X.Y.Z.md
wc -c /tmp/notes-X.Y.Z.md && head -5 /tmp/notes-X.Y.Z.md

gh release create vX.Y.Z \
  --repo fidpa/claude-magic-link \
  --title "vX.Y.Z" \
  --notes-file /tmp/notes-X.Y.Z.md \
  --latest
```

Anonym gegenpruefen:

```bash
env -u GH_TOKEN curl -s -o /dev/null -w "HTTP %{http_code}\n" \
  https://github.com/fidpa/claude-magic-link/releases/tag/vX.Y.Z
```

---

## Bericht

| Punkt | Wert |
|---|---|
| Version | alt -> neu, Stufe (PATCH/MINOR/MAJOR) mit Begruendung |
| Commit / Tag | Hashes und Tag-Name |
| Committete Dateien | vollstaendige Liste |
| Doku-Abgleich | welche Doku mitgezogen wurde, oder "nicht beruehrt" |
| Pruefungen | py_compile, Import, CLI, Build, Versions-Konsistenz |
| Strings-Scan | sauber, oder welche Treffer bewertet wurden |
| Push | gepusht (Commit-Bereich) |
| CI | `conclusion` + Run-URL von `lint.yml` |
| Release | URL, anonym gegengeprueft |

---

## Important

- **NIEMALS `git push --force`** ohne ausdrueckliche Zusage.
- **NIEMALS `git add -A` oder `git add .`** -- namentlich stagen.
- **NIEMALS nach dem Umfang fragen.** Der Aufruf beauftragt alles, was im
  Baum liegt.
- **NIEMALS Schritt 6 ueberspringen.**
- **NIEMALS die Version an einer dritten Stelle pflegen.** `pyproject.toml` und
  `__init__.py` sind die einzigen Quellen.
- **NIEMALS einen bestehenden Tag verschieben.** Neuer Patch-Tag statt
  `git tag -f`.
- **NIEMALS einen `Co-Authored-By`- oder `Claude-Session`-Trailer.**
- **NIEMALS eine echte IP oder einen echten Hostnamen** in Code oder Doku.
