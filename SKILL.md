---
name: mimo-backup
description: Use when the user wants to back up, migrate, restore, or verify a MiMoCode environment (sessions, memory, settings, skills, projects) between Linux machines via an archive/USB disk. Trigger on 'mimo-backup', 'перенести mimocode на другой компьютер', 'бэкап mimocode', 'восстановить архив mimocode', 'migrate mimo data'.
---

# mimo-backup

CLI для полного бэкапа/восстановления среды MiMoCode. Бинарник: `mimo-backup`
(синонимы команд: `b`/`r`/`rb`/`v`/`l`/`h`/`c`/`fn`/`s`). Полная спека:
`SPEC.md` в корне проекта.

## Типовые операции

```bash
# Мастер без аргументов — сам определяет контекст и задаёт вопросы
mimo-backup

# Бэкап на USB (секреты с паролем — мастер спросит)
mimo-backup backup --dest /media/chubuk/USB

# Бэкап без секретов (на новой машине — /login)
mimo-backup backup --dest /media/chubuk/USB --no-secrets

# Весь архив в один зашифрованный контейнер (данные+опись+секреты)
mimo-backup backup --dest /media/chubuk/USB --encrypt

# Проверка архива после копирования
mimo-backup verify --src /media/chubuk/USB/mimo-backup-X.tar.gz

# Восстановление (данные + секреты автоматически найдутся рядом)
mimo-backup restore --src /media/chubuk/USB/mimo-backup-X.tar.gz

# Слияние с существующими данными (ничего не удаляется, всё откатываемо)
mimo-backup restore --src ... --merge --dry-run   # сначала план
mimo-backup restore --src ... --merge             # конфликты: --on-conflict newer|archive|target|ask
# БД mimocode.db сливается three-way по PRIMARY KEY; конфликты строк по
# умолчанию остаются на цели (report-only); --db-policy table=theirs-wins|ours-wins|report-only
# Журналы базы (db-wal/-shm) при слиянии НЕ восстанавливаются и НЕ спрашиваются:
# three-way merge подменяет трио db+wal+shm атомарно. Ответ «взять из архива»
# на вопрос про wal/shm (старые версии) ломал запуск mimo.

# Только данные, секреты потом
mimo-backup restore --src ... --skip-secrets

# Откат последнего восстановления (дерево вернётся байт-в-байт)
mimo-backup rollback --dry-run   # сначала посмотреть
mimo-backup rollback             # применить

# Что восстанавливалось и как менялись настройки
mimo-backup history

# Если машина восстанавливалась на v1.0.0 (данные в ~/home/)
mimo-backup fix-nested           # dry-run
mimo-backup fix-nested --apply   # починить
```

## Важные правила

- **Установка mimo не входит в архив.** `~/.mimocode` (бинарник + плагинные
  `node_modules`), `~/.cache/mimocode`, `~/.config/mimocode/node_modules` и
  **проектные** `~/projects/*/.mimocode/node_modules` — машинно-зависимые
  (нативные модули под платформу источника): на новой машине mimo ставится
  заново (до или после restore). Остальное в проектных `.mimocode/`
  (`package.json`, `plans/`, `skills/`, `mimocode.json`) переносится. Старые
  архивы эти пути содержат — restore их пропускает и пишет в лог
  `пропущено машинно-зависимое`.
- Лента прогресса 0–100% с ETA (байты в tar); без TTY / `--no-progress` / `--quiet` —
  обычные периодические строки лога.
- Имена архивов всегда содержат дату: `mimo-backup-<метка>-<ГГГГММДД-ЧЧММСС>…`;
  свой `--label` дописывается перед датой.
- При живой `mimo` backup/restore/rollback требуют остановки: мастер предложит
  «Остановить mimo и продолжить / Выйти»; из скриптов — `--stop-mimo` или
  `--hot` (только backup).
- Пароль секретов: `A–Z a–z 0–9`, мин. 5, при создании вводится дважды.
- `restore` без секретов не оставит проекты без конфигов — в основном архиве
  лежат обеззараженные копии (`***REDACTED***`), которые при распаковке
  секретов заменяются полными автоматически.
- `installation_id` по умолчанию не восстанавливается (у каждой машины свой).
- Откат работает только для последнего восстановления; его точка хранится в
  `~/.mimo-backup/generations/`. Перед откатом правки настроек сохраняются в
  git-историю (`mimo-backup history`). Прореженное поколение (`pruned`) откату
  не подлежит; restore/rollback/cleanup держат flock — параллельный запуск
  отклоняется. FAILED-поколение, displaced которого содержит старые
  `mimocode.db-wal/-shm` без самой БД, откатывать не следует — с 1.3.3
  rollback пропускает такие «осиротевшие» журналы с предупреждением.
- Коды выхода: 1 = usage/чтение --passphrase-file, 2 = ошибка/конфликт отката,
  3 = mimo запущена, 4 = контрольные суммы, 5 = пароль/повреждённый контейнер,
  7 = нет поколения для отката. EOF в мастере = чистая отмена (exit 0).
