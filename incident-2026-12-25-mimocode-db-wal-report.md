# Инцидент: отказ запуска mimo после merge-восстановления из бэкапа

- Дата инцидента: 25.12.2026
- Среда: ALT Workstation 11.1, пользователь chubuk
- ПО: mimo (mimocode) 0.1.16, бинарник /home/chubuk/.mimocode/bin/mimo; инструмент бэкапа — mimo-backup (исходники ~/projects/mimo-backup)
- Статус: устранено, без потери данных и без переустановки
- Архив бэкапа: /run/media/chubuk/Ventoy/mimo-backup-MackBoot-20261225-165809.tar.gz (+ -secrets.tar.gz + .manifest.json)

## 1. Симптомы

При запуске `mimo` в любом проекте (в том числе в ~/projects/mimo и ~/projects/mimo-backup) процесс завершался ошибкой:

```json
{
  "name": "UnknownError",
  "data": {
    "message": "Failed to run the query 'PRAGMA journal_mode = WAL'"
  }
}
```

В логе mimo (~/.local/share/mimocode/log/<новейший>.log) сопутствующая строка:

```
WARN ... service=server-proxy error=DrizzleError: Failed to run the query 'PRAGMA journal_mode = WAL' checkpoint drain failed during shutdown
```

Внешне это выглядело как поломка самого mimo, из-за чего и возник запрос на «переустановить mimo, не трогая настройки».

## 2. Первопричина

Инцидент вызван не установкой mimo, а последовательностью ответов в интерактивном merge-восстановлении (mimo-backup, пункт 2, режим «Слить (merge)») из архива MackBoot-20261225-165809.

Хронология восстановления (из терминального лога пользователя и ~/.mimo-backup/journal.jsonl):

1. Запущен merge-режим восстановления, ~181944 файлов, 5.4 ГиБ.
2. На конфликтах пользователь последовательно отвечал «взять версию из архива» (вариант 1), затем для остальных конфликтов — «для всех остальных — из архива» (вариант 3).
3. Среди файлов, взятых из архива, оказались:
   - .local/share/mimocode/mimocode.db-shm
   - .local/share/mimocode/mimocode.db-wal
4. Ключевой момент: политика merge в исходниках (~/projects/mimo-backup/internal/restore/merge.go, строки 91 и 161: «БД пропускается: mimocode.db не перезаписывается при слиянии») сознательно НЕ перезаписывает основной mimocode.db. В результате поверх локальной базы (её собственное состояние страниц) оказался приложен WAL-файл из архива — то есть журнал от ДРУГОГО состояния базы с другой солью и другой последовательностью страниц.
5. При следующем запуске mimo SQLite попытался применить чужой WAL к локальной базе и ответил «malformed database schema»; попытка переключения журнала в WAL-режим падала с «checkpoint drain failed».
6. Затем слияние прервалось ошибкой проверки самого архива:

```
2026/12/25 17:32:23 ERROR checksum mismatch: home/projects/mimo-backup/.git/COMMIT_EDITMSG
  (ожидался d86220cb44f700d0786a0cc9bc58f61acb1db6973f79e1ed37bae38255d3723e,
   получен   95007c0a1c519b249ed45157587be54a367044dc1562f3eb4926237889ccfc67)
```

Это ошибка сверки записей архива с манифестом (не БД). Она зафиксирована в ~/.mimo-backup/journal.jsonl:

```json
{"event":"restore","gen":"20261225-142153","at":"2026-12-25T14:32:23.433969294Z",
 "note":"failed: checksum mismatch: home/projects/mimo-backup/.git/COMMIT_EDITMSG (...)"}
```

Статус generation 20261225-142153 в ~/.mimo-backup/generations/20261225-142153/meta.json — "failed". Важно: к моменту этой ошибки основной mimocode.db уже был цел (merge его не трогал), а битым был именно чужой WAL сверху.

## 3. Диагностика (что и как проверялось)

Шаг 1. Подтверждено, что бинарник цел и при чём тут БД:

- `which mimo` -> /home/chubuk/.mimocode/bin/mimo; `mimo --version` -> 0.1.16.
- Ошибка возникает не при старте бинарника, а при открытии mimocode.db (это видно и по логу: сначала `service=db ... opening database`, потом WARN).

Шаг 2. Прямая проверка базы через python-sqlite3 (ещё с чужим WAL на месте):

```
PRAGMA integrity_check -> ERR malformed database schema
```

Шаг 3. Проверены размеры и права: mimocode.db 654753792 байт (655 МБ), -wal 6089392 байт, -shm 32768 байт; владелец chubuk, права корректные. Заголовок файла — корректный «SQLite format 3» (база не обнулённая).

Шаг 4. Сопоставление с журналом восстановления: journal.jsonl показал прерванный merge и точный файл-конфликт; терминальный лог пользователя показал, что WAL/SHM были взяты «из архива». Это дало диагноз: основной db цел, поверх него чужой WAL.

Шаг 5. Найден нетронутый полный бэкап на Ventoy и стейджинг прерванного restore в ~/.mimo-backup/generations/20261225-142153/ — как страховка на случай, если бы основной db оказался бит.

## 4. Восстановление (выполненные действия по шагам)

Шаг 1. Страховочные копии (до любых изменений):

```
cp -a ~/.local/share/mimocode/mimocode.db{,-wal,-shm} /tmp/mimo-db-backup-1798209648/
cp ~/.config/mimocode/mimocode.jsonc /tmp/mimo-db-backup-1798209648/
tar czf ~/mimo-data-safety-20261225-174050.tar.gz -C ~/.local/share mimocode   # 188 МБ
```

Шаг 2. Проверка, что mimo не запущен (pgrep -af mimo).

Шаг 3. Изоляция («карантин») чужих sidecar-файлов — не удаление, а перенос:

```
mkdir -p /tmp/mimo-wal-quarantine
mv ~/.local/share/mimocode/mimocode.db-wal /tmp/mimo-wal-quarantine/
mv ~/.local/share/mimocode/mimocode.db-shm /tmp/mimo-wal-quarantine/
```

Шаг 4. Проверка базы без sidecar:

```
sqlite3 ~/.local/share/mimocode/mimocode.db "PRAGMA integrity_check;"
-> ok
```

База цела — значит, достаточно было убрать чужой WAL, без .recover и без restore.

Шаг 5. Проверочные запуски (TUI без tty сам не завершается, поэтому под timeout; критерий — отсутствие ошибок в логе):

- `cd ~/projects/mimo && timeout 20 mimo` — TUI открылся, в логе нет PRAGMA/UnknownError.
- `cd ~/projects/mimo-backup && timeout 15 mimo` — то же, 0 вхождений PRAGMA/UnknownError в логе запуска.
- После запусков mimo штатно пересоздал собственные mimocode.db-wal (4.1 МБ) и -shm.

Шаг 6. Уборка: удалён временный mimocode.db.broken (не создавался, т.к. .recover не понадобился); карантин и /tmp-копии оставлены до перезагрузки на случай сомнений.

## 5. Итог

- Работа восстановлена без переустановки mimo, без удаления настроек и проектов.
- Основной mimocode.db не пострадал; потеря данных: ни одной транзакции (чужой WAL был удалён, а не применён; локальный WAL до вмешательства содержал только пост-инцидентные записи).
- Что осталось не проверенным: целостность архива на Ventoy. Известная ошибка — checksum mismatch на единственной записи home/projects/mimo-backup/.git/COMMIT_EDITMSG; причина может быть как порчей архива на съёмном носителе, так и некорректной записью в манифесте. Рекомендуется прогнать пункт 3 мастера mimo-backup («Проверить архив») для полной сверки.

## 6. Выводы и предложения для проекта mimo-backup (запросы на улучшение)

1. Merge-режим не должен позволять «взять из архива» для mimocode.db-wal и mimocode.db-shm, когда основной mimocode.db не перезаписывается. Это математически гарантирует рассинхрон WAL с базой. Предложение: жёстко пропускать (skip) или удалять sidecar-файлы БД в merge-режиме, а на попытку перезаписи выводить предупреждение «основная БД не восстанавливается, WAL останется чужим — рекомендуем отмена».
2. После прерванного restore/merge (status=failed) имеет смысл при следующем запуске mimo автоматически детектировать «осиротевший» WAL (несовпадение salt-1/salt-2 с заголовком БД) и предлагать карантин sidecar вместо падения с UnknownError.
3. Ошибка checksum mismatch останавливает весь merge на середине; список конфликтных/битых записей стоит собирать и показывать сводкой (продолжить, пропуская битые файлы, или отмена) — сейчас пользователь получает одну ошибку без вариантов.
4. Документировать в README/SKILL.md mimo-backup: в merge-режиме на вопросы о mimocode.db-wal/-shm отвечать «оставить локальную версию» (вариант 2 / 4).

## 7. Артефакты (сохранены на момент отчёта)

- /tmp/mimo-db-backup-1798209648/ — копия db, wal, shm, конфига до вмешательства
- /tmp/mimo-wal-quarantine/ — изолированные чужие mimocode.db-wal и -shm из архива
- /home/chubuk/mimo-data-safety-20261225-174050.tar.gz — полный слепок ~/.local/share/mimocode (188 МБ)
- ~/.mimo-backup/journal.jsonl, ~/.mimo-backup/generations/20261225-142153/meta.json — журнал неудавшегося restore
- /home/chubuk/.hermes/plans/2026-12-25_173800-fix-mimo-db.md — план восстановления
