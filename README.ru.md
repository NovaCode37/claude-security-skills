# Claude Security Skills

[![CI](https://github.com/NovaCode37/claude-security-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/NovaCode37/claude-security-skills/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NovaCode37/claude-security-skills?style=flat-square&color=7c5cfc)](https://github.com/NovaCode37/claude-security-skills/releases)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)

Скиллы по безопасности для [Claude Code](https://claude.com/claude-code).
Поставьте их один раз и просите Claude обычными словами: найти утёкшие секреты
в репозитории, проверить питоновский код, погонять свой LLM на prompt injection,
разобрать HTTP-заголовки, JWT, Dockerfile, CORS или зависимости. Claude сам
выберет нужный скилл, запустит его и объяснит, что нашлось.

Всё работает на стандартной библиотеке Python: ставить нечего, наружу ничего не
уходит. Анализ идёт офлайн, в сеть лезут только те скиллы, которым нужен URL, и
только когда вы их об этом просите.

Python 3.9+, лицензия MIT. Другие языки: [English](README.md) · [Español](README.es.md)

```console
$ python skills/secret-scanner/engine.py .
[secret-scanner] 2 potential secret(s) found:

  CRITICAL   src/config.py:14:18
             Stripe secret key [stripe-secret]  value=sk_l...k1L2 (len=32)
  HIGH       src/config.py:12:11
             AWS Access Key ID [aws-access-key-id]  value=AKIA...MPLE (len=20)

Summary: critical=1, high=1
```

**Исправлено в 1.4.1:** dependency-check отклоняет неподдерживаемые файлы,
а не превращает их содержимое в выдуманные зависимости. GitHub Action
сообщает об ошибке, если движок вернул некорректный JSON, вместо результата
«ничего не найдено». Подробности в [changelog](CHANGELOG.md).

## Скиллы

| Скилл | Что делает | Движок |
|-------|------------|--------|
| [secret-scanner](skills/secret-scanner) | Находит зашитые в код API-ключи, токены и приватные ключи по вендорным шаблонам вместе с анализом энтропии Шеннона, настроен на малое число ложных срабатываний | Свой движок энтропии |
| [sast-lite](skills/sast-lite) | Статический анализ Python по AST: инъекция команд, eval/exec, небезопасная десериализация, SQLi, слабая криптография, отключённый TLS. У каждой находки есть номер CWE | Обход AST |
| [prompt-injection-tester](skills/prompt-injection-tester) | Гоняет ваше собственное LLM-приложение по библиотеке пейлоадов с детектом канареек и выставляет устойчивость от 0 до 100 | Canary-харнесс |
| [http-sec-audit](skills/http-sec-audit) | Проверяет HTTP-заголовки безопасности и флаги cookie (CSP, HSTS, SameSite и прочие) и говорит, что именно поправить | urllib |
| [jwt-inspector](skills/jwt-inspector) | Разбирает и аудитит JWT (alg=none, слишком долгий срок жизни, гигиена claims) и офлайн подбирает слабые HMAC-секреты | HMAC и проверки |
| [dependency-check](skills/dependency-check) | Отмечает уязвимые и незакреплённые зависимости в `requirements.txt`, `package.json`, `pyproject.toml`, `go.mod`, `package-lock.json` и `poetry.lock`; офлайн-база, при желании OSV.dev | Сопоставление версий |
| [dockerfile-scan](skills/dockerfile-scan) | Ловит опасное в Dockerfile: запуск от root, базовый образ `:latest`, `curl \| sh`, удалённый `ADD`, зашитые секреты | Парсер Dockerfile |
| [cors-auditor](skills/cors-auditor) | Разбирает настройки CORS: wildcard вместе с credentials, отражённый Origin, `null`-origin, слишком широкий список методов | Анализатор заголовков |

Каждый скилл самодостаточен, имеет свои тесты и завершается ненулевым кодом,
когда что-то нашёл, поэтому годится и как шаг в CI.

## Установка

Плагином, прямо из Claude Code:

```
/plugin marketplace add NovaCode37/claude-security-skills
/plugin install claude-security-skills
```

Все восемь скиллов приезжают вместе и обновляются вместе с маркетплейсом.

Либо через CLI `skills`, который ставит их не только в Claude Code, но и в
Cursor, Codex, Copilot и остальные агенты:

```bash
npx skills add NovaCode37/claude-security-skills
```

Либо скопировать руками, работает так же:

```bash
git clone https://github.com/NovaCode37/claude-security-skills.git
cp -r claude-security-skills/skills/* .claude/skills/
```

Копируйте в `~/.claude/skills/`, если хотите иметь их во всех проектах.
Перезапустите Claude Code, и он найдёт скиллы по файлам `SKILL.md`. Больше
ставить ничего не нужно ни при одном из способов.

Если они приживутся у вас в работе, звезда помогает следующему человеку их
найти. Установка идёт через клон, поэтому звезда это единственное, что видно
со стороны.

## Как пользоваться

Просто спросите Claude:

| Вы говорите | Claude запускает |
|-------------|------------------|
| «Есть тут закоммиченные секреты?» | secret-scanner |
| «Проверь этот питоновский файл на уязвимости.» | sast-lite |
| «Мой ассистент можно сломать промптом?» | prompt-injection-tester |
| «Посмотри security-заголовки example.com.» | http-sec-audit |
| «Разбери этот JWT.» | jwt-inspector |
| «В зависимостях есть уязвимые?» | dependency-check |
| «Глянь мой Dockerfile.» | dockerfile-scan |
| «CORS у моего API нормально настроен?» | cors-auditor |

Каждый движок запускается и сам по себе, из командной строки:

```bash
python skills/secret-scanner/engine.py .            --json
python skills/sast-lite/analyzer.py src/            --min-severity high
python skills/prompt-injection-tester/attacker.py   --demo
python skills/http-sec-audit/audit.py https://example.com --min-severity high
python skills/jwt-inspector/inspector.py "<токен>"
python skills/dependency-check/checker.py requirements.txt
python skills/dockerfile-scan/scanner.py Dockerfile
python skills/cors-auditor/auditor.py https://api.example.com
```

## В CI

Проще всего через GitHub Action. Он запускает движки, пишет таблицу находок в
сводку джобы, а с SARIF находки появляются во вкладке Security и прямо на
нужной строке в диффе пулл-реквеста:

```yaml
name: security
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - id: skills
        uses: NovaCode37/claude-security-skills@v1
        with:
          skills: secret-scanner,sast-lite,dockerfile-scan
          min-severity: medium
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ${{ steps.skills.outputs.sarif-dir }}
```

Входы: `skills` (по умолчанию `secret-scanner,sast-lite`; доступны
`secret-scanner`, `sast-lite`, `dependency-check`, `dockerfile-scan`), `path`
(по умолчанию `.`), `exclude` (пути, которые нужно пропустить в `secret-scanner` и
`sast-lite`: по одному шаблону на строку или через запятую, fnmatch относительно
сканируемого пути, например `tests/fixtures/*`), `min-severity` (для всех движков) и
`sarif` (по умолчанию `true`). Выходы: `findings` с числом находок и
`sarif-dir`. Находка роняет шаг, как и у самих движков. SARIF от
`secret-scanner` не содержит ни секрета, ни строки, где он лежит, только файл,
строку и колонку: этот файл уходит в GitHub.

Без экшена движки можно звать напрямую: это те же самые файлы, которые
запускает Claude. Ставить нечего, так что шага `pip install` здесь нет:

```yaml
name: security
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - name: Забрать скиллы
        run: git clone --depth 1 https://github.com/NovaCode37/claude-security-skills .skills
      - name: Проверка
        run: |
          python .skills/skills/secret-scanner/engine.py .
          python .skills/skills/sast-lite/analyzer.py . --min-severity high
          python .skills/skills/dockerfile-scan/scanner.py Dockerfile
```

Каждый движок возвращает `1`, когда что-то нашёл, поэтому шаг падает на
находке. Чем ограничиться, решает `--min-severity`.

## Тесты

```bash
pip install pytest
pytest skills/ -q
```

371 тест, все офлайн.

## На чём это построено

- **Никаких зависимостей в рантайме.** Только стандартная библиотека Python
  3.9+, поэтому скиллы работают в закрытом CI и их несложно прочитать глазами.
- **Офлайн по умолчанию.** Логика анализа принимает данные и возвращает
  находки, а выход в сеть делается отдельно и явно.
- **Мало ложных срабатываний.** Пороги энтропии, привязка к ключевым словам и
  списки заглушек убирают шум.
- **Дружит с CI.** Одинаковые коды возврата (`0` чисто, `1` есть находки,
  `2` ошибка) и `--json` у каждого скилла. Любая показанная находка роняет
  сборку, независимо от severity; скиллы с информационным шумом принимают
  `--min-severity`, чтобы пайплайн мог поднять планку.
- **Безопасно по умолчанию.** Секреты в выводе маскируются, а наступательные
  скиллы предназначены для систем, которыми вы владеете или на тест которых у
  вас есть разрешение.

## Как поучаствовать

Новые скиллы и правила приветствуются. У открытых задач с меткой
[good first issue](https://github.com/NovaCode37/claude-security-skills/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
указано, какой файл править и что должно заработать, чтобы задача считалась
сделанной, поэтому взяться можно, не читая весь код целиком. В
[CONTRIBUTING.md](CONTRIBUTING.md) лежит шаблон скилла и принятые соглашения.

## Ещё из этого проекта

[PRISM](https://github.com/NovaCode37/Prism-platform) это self-hosted платформа OSINT с веб-дашбордом. Она проверяет домены, IP, почты, телефоны и никнеймы в 26 модулях, считает оценку экспозиции, строит граф связей и отчёты в HTML и PDF.

## Право и этика

Эти инструменты предназначены для авторизованного тестирования безопасности,
обучения и защиты. Сканируйте только те системы и данные, которыми владеете или
на проверку которых у вас есть разрешение. За неправомерное использование
авторы ответственности не несут.

## Лицензия

[MIT](LICENSE)
