---
description: "Lass einen fertigen Plan von zwei unabhaengigen Instanzen gegenlesen, miss die tragenden Behauptungen selbst nach und berichte in drei Klassen."
argument-hint: "[Pfad zur Plandatei, sonst der aktuelle Plan]"
---

# Plan-Review (zweite Instanz)

**Beschreibung:** Lass einen fertigen Plan von zwei unabhaengigen Instanzen
gegenlesen, miss die tragenden Behauptungen selbst nach und berichte in drei
Klassen.

---

# EXECUTION DIRECTIVE

**Ein fertiger Plan geht nicht ohne Review zum Betreiber.** Beginne SOFORT.
Keine Rueckfrage, ob ein Review noetig ist.

**Erst nach dem Review und der eigenen Nachmessung wird `ExitPlanMode`
aufgerufen.** Ein direkter Sprung dorthin ist der Fehler, den dieser Command
verhindert.

---

## Ausgabesprache

Deutsch. Technische Begriffe bleiben englisch (Agent, Review, Subagent, IMAP,
IDLE, DKIM).

---

## Workflow

### 1. Zwei Instanzen, ein Aufruf, verschiedene Blickwinkel

**Subagent-Typ `Plan`** (read-only). Beide in **einer** Nachricht starten
(laufen dann parallel).

| Instanz | Fokus |
|---|---|
| A | **Technische Korrektheit**: Stimmen die Annahmen ueber den Code? Wechselwirkungen zwischen `cli.py`, `imap.py`, `security.py`, `config.py`, `state.py` und `opener.py`. Zeilenangaben des Plans stichprobenhaft pruefen. Thread-Safety, IMAP-Protokoll-Korrektheit, Security-Model-Annahmen. |
| B | **Vollstaendigkeit und Betrieb**: Fehlt eine Doku-Stelle, die falsch wird? Haelt der Plan README.md, SECURITY.md und config.example.toml konsistent? Reihenfolge der Schritte, Rueckweg, Verifikation ausreichend? |

### 2. Was in jeden Prompt gehoert

- **Belegpflicht.** "Jeder Punkt MUSS mit Datei:Zeile belegt sein; unbelegte
  Vermutungen ausdruecklich als solche kennzeichnen."
- **Kritischer Auftrag.** "Nicht abnicken. Finde konkrete Fehler."
- **Schweregrade erzwingen** (blockierend / sollte korrigiert / kosmetisch) und
  am Ende "die EINE Sache, die am ehesten schiefgeht".
- **Nichts aendern**, ausdruecklich.

**Projektspezifische Fallen in den Prompt schreiben:**

- **Es gibt keine Testsuite.** Ein Plan, der "die Tests laufen lassen" als
  Verifikationsschritt fuehrt, ist falsch. `py_compile` und ein Dry-Run
  (`claude-magic-link --once --dry-run`) sind die einzigen Pruefungen.
- **Python 3.14+ ist Voraussetzung.** `IMAP4.idle()` existiert erst ab 3.14.
  Code, der gegen aeltere Versionen getestet werden soll, ist falsch.
- **Rekursive Scans sind blockiert.** Ein Hook weist `grep -r` und `find .`
  zurueck. Explizite Pfade oder `rg` verwenden.

### 3. Was "geprueft" hier heissen kann

**Es gibt keine Testsuite und keine CI.** Daraus folgt:

- Beruehrt der Plan das Verhalten, muss er den Pfad **real ausloesen**:
  `claude-magic-link --once --dry-run` mit einer echten Mailbox, oder ein
  Modul direkt ueber `python3 -c` importieren.
- Jede Zahl im Plan (Zeilenzahlen, Konstanten) ist entweder gemessen oder
  gehoert gestrichen.
- `python3 -m py_compile src/claude_magic_link/*.py` ist das einzige
  automatische Gate.

### 4. Jeden Punkt selbst nachmessen

**Das Review ist Evidenz, kein Urteil.** Fuer seine Behauptungen gilt dieselbe
Beweispflicht wie fuer den Plan.

Zuerst die Punkte pruefen, die eine **eigene** Kernbehauptung angreifen.

### 5. In drei Klassen berichten

Punkt fuer Punkt:

- **selbst nachgemessen und bestaetigt** (mit dem Beleg)
- **uebernommen mit Einschraenkung** (die Einschraenkung benennen)
- **verworfen** (mit Grund)

### 6. Plan ueberarbeiten, dann `ExitPlanMode`

Die Ueberarbeitung traegt oben einen Vermerk, was sich gegenueber der ersten
Fassung geaendert hat und warum. Im Begleittext eigene Fehler **benennen**.

---

## Important

- **NIEMALS `ExitPlanMode` vor dem Review.**
- **NIEMALS ein Review abnicken.** Auch nicht, wenn es ueberzeugend klingt.
- **NIEMALS ein Review verteidigen.** Weder Abnicken noch Rechtfertigen; messen.
- **Agents nur read-only** (`Plan` oder `Explore`), nie schreibende Typen.
- **NIEMALS "die Tests" als Verifikation planen.** Es gibt keine.
- Bei einem trivialen Plan (Tippfehler, eine Zeile) ist ein Review Verschwendung.
  Dann sagen, dass darauf verzichtet wurde, und warum.
