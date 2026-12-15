# kata-probe

Консольная утилита, чтобы «прощупать» API KATA 5.1 (внешняя система, `/kata/scanner/v1/sensors/...`) до проектирования сервиса.
Только BCL, без NuGet-пакетов. .NET 10.

## Сборка и запуск

```bash
dotnet build -c Release
dotnet run -c Release -- help
# или самодостаточный бинарник:
dotnet publish -c Release -r linux-x64 --self-contained -o out   # win-x64 для Windows
```

## Подключение

Опции или переменные окружения (удобнее для повторных запусков):

```bash
export KATA_BASE_URL=https://<central-node>:443
export KATA_SENSOR_ID=<uuid внешней системы>
export KATA_INSTANCE_ID=probe-1          # необязательно
export KATA_CERT=client.pem KATA_KEY=client.key     # или KATA_PFX + KATA_PFX_PASSWORD
export KATA_CA=central-node-ca.pem       # корневой сертификат Central Node
# KATA_INSECURE=1 — только для диагностики (отключает проверку серверного сертификата)
```

В начале каждого запуска утилита печатает клиентский и серверный сертификаты (издатель, срок, отпечаток): это ответ на вопросы про ротацию и доверие.

## Команды

| Команда | Что делает |
|---|---|
| `submit --file F [--scan-id ID]` | один POST, сырой ответ |
| `results [--state ...]` | GET списка результатов, сырое тело и разобранные элементы |
| `scan --file F [--keep]` | полный путь: POST → опрос → вердикт и тайминги → DELETE |
| `dup --file F` | два POST с одним `scanId`, GET, два DELETE |
| `burst --file F --count 20 --parallel 4 --yes` | параллельные POST для поиска `429` и `Retry-After` |
| `delete --scan-id ID` | удалить результат (`--all --yes-delete-all` стирает всё по sensorId!) |
| `raw GET <path>` | любой запрос без тела (например, запрос лимитов; `{sensorId}` подставляется) |
| `eicar --out F` | записать стандартный тестовый файл EICAR |

Общие опции: `--log run.log` (дублировать вывод в файл), `--full` (не обрезать тела), `--results-path scans` (если в вашей версии путь без `/state`).

## Какой вопрос чем проверяется

| Вопрос | Как проверить |
|---|---|
| Что означает `200` на POST: принято или проверено? | `submit`, затем сразу `results` |
| Как KATA реагирует на повторный `scanId`? | `dup` |
| Реальный формат ответа GET, что при пустом списке (`204`/`[]`), бывает ли `404`? | `results`, `results --state processing` |
| Верный ли путь `scans/state` для вашей версии? | `results`, затем `results --results-path scans` |
| Идемпотентность DELETE (`404` на повторе?) | `dup` |
| Сколько занимает проверка на разных файлах | `scan` на txt, docx, exe, zip, файл побольше |
| Лимиты, `429`, `Retry-After` | `burst` (согласовать с владельцами KATA) |
| Ограничения приложения (размер файла) | страница «Запрос на вывод ограничений» (ID 176834), вызвать через `raw` |
| Видит ли другой `sensorInstanceId` чужие результаты (важно для нескольких реплик) | `results --instance-id other`, повторить без `--instance-id` |
| Как долго KATA хранит результаты без DELETE | `scan --keep`, через несколько часов `results` |
| Архив с паролем, битый или неподдерживаемый файл | `scan` с такими файлами |

## Меры предосторожности

- KATA общий для компании. Перед `burst` и перед отправкой EICAR предупредите владельцев и безопасников: срабатывания могут завести инциденты.
- Не используйте имена файлов как `scanId`; по умолчанию используется GUID в формате `N`.
- `--insecure` оставляйте только для диагностики. С `--ca` несовпадение имени хоста с сертификатом (если подключаетесь по IP) пишется в лог и не блокирует соединение.

## Dry run без стенда

В `tools/` лежит заглушка KATA (`fake_kata.py`, Python 3, mTLS) и скрипт тестовых сертификатов:

```bash
bash tools/make-test-certs.sh ./certs
python3 tools/fake_kata.py --cert certs/server.pem --key certs/server.key --ca certs/ca.pem --delay 5 --max-rps 5 &
export KATA_BASE_URL=https://127.0.0.1:8443 KATA_SENSOR_ID=test KATA_CERT=certs/client.pem KATA_KEY=certs/client.key KATA_CA=certs/ca.pem
dotnet run -c Release -- scan --file somefile.txt
```

Заглушка отвечает так, как мы *предполагаем* по документации (формат списка взят из документации другой версии KATA), и не доказывает поведение настоящего KATA.
