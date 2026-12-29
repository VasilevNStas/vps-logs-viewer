# Fixtures

Синтетические обезличенные примеры вывода read-only probes и эталонный снимок
для golden-теста. Реальные логи, снимки, ключи, IP и имена серверов сюда не
добавляются.

## Состав

- `probes/*.txt` — ожидаемый stdout каждого probe (12 файлов, формат маркеров
  из `core/internal/probes/probes.go` и `core/internal/parsers/`).
- `golden/snapshot.json` — результат `scan.Run` по этим файлам с
  фиксированным временем `2026-12-20T12:00:00Z` и `duration_ms: 0`.
- В примерах используются только документационные IP из RFC 5737
  (`203.0.113.0/24`), вымышленные имена (`demo-vps`, `deploy`, `backdoor`) и
  синтетический отпечаток ключа `SHA256:demo`.
- `auth.txt` использует `SOURCE journalctl` и ISO-время с фиксированным
  смещением `+0300`, чтобы golden не зависел от локальной таймзоны машины.
  Формат syslog проверяется отдельными unit-тестами парсера.

## Golden

Тест `TestRunFixtureGolden` в `core/internal/scan/scan_test.go`:

1. подаёт файлы `probes/*.txt` через mock `Transport` (граница SSH);
2. запускает реальные парсеры, правила и `scan.Run`;
3. сравнивает нормализованный снимок с `golden/snapshot.json` (поле
   `duration_ms` в эталоне всегда `0`, реальное время проверяется отдельно).

Обновлять golden вручную только при осознанном изменении парсеров/модели/
правил, затем просматривать дифф:

```bash
cd core
VPSLV_UPDATE_GOLDEN=1 go test ./internal/scan -run TestRunFixtureGolden -v
go test ./...
```

В CI автообновление запрещено: переменная не задаётся, тест только сравнивает.
