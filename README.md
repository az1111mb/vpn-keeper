# VPN Keeper · 1.0.0

Служба для Linux поддерживает соединение через официальный Cisco AnyConnect CLI. Проверяет состояние каждые 20 секунд, после разрыва повторяет подключение с увеличением интервала до 5 минут. Команда `down` ставит автоподключение на паузу даже после перезагрузки. Команда `up` снимает паузу.

## Что понадобится

- Linux с systemd, правами sudo и Python 3.9+ по пути `/usr/bin/python3`. Зависимостей из pip нет. Проверено на Python 3.11 и systemd 253.
- Установленный отдельно официальный Cisco AnyConnect с `vpnagentd.service` и CLI по пути `/opt/cisco/anyconnect/bin/vpn`. Закройте графический клиент перед запуском. Бинарные файлы Cisco в архив не входят.
- Доверенный сертификат шлюза, синхронизированное время и разрешённый автоматический вход по паролю и TOTP (Base32, SHA-1, 6 цифр, период 30 секунд). Шлюз должен запрашивать логин, пароль и код именно в этом порядке. Последняя строка сценария — `y` для подтверждения баннера. Проверьте порядок диалога и политику проверки сертификатов до включения. SSO, push и выбор группы в меню не поддерживаются.

## Установка на новой машине

Скачайте из релиза `vpn-keeper-1.0.0.tar.gz` и `SHA256SUMS` в один каталог. Проверьте архив и окружение.

```bash
sha256sum -c SHA256SUMS
tar -xzf vpn-keeper-1.0.0.tar.gz
cd vpn-keeper-1.0.0
/usr/bin/python3 --version
test -x /opt/cisco/anyconnect/bin/vpn
sudo systemctl start vpnagentd.service
systemctl is-active vpnagentd.service
timedatectl show -p NTPSynchronized
/usr/bin/python3 -B -m unittest -q
/usr/bin/python3 -I vpn_keeper.py self-test
```

Ожидаются активный агент, синхронизированные часы, успешные тесты и `TOTP self-test OK`. Самопроверка использует открытый тестовый вектор и не подключается к шлюзу.

Установите файлы и создайте каталог конфигурации. При обновлении заранее сохраните предыдущие программу и unit, остановите службу и сохраните действующую конфигурацию. Не перезаписывайте её пустыми файлами.

```bash
sudo install -D -o root -g root -m 0755 vpn_keeper.py /usr/local/sbin/vpn-keeper
sudo install -o root -g root -m 0644 vpn-keeper.service /etc/systemd/system/vpn-keeper.service
sudo install -d -o root -g root -m 0700 /etc/vpn-keeper /var/lib/vpn-keeper
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/vpn-keeper.service
```

Создайте четыре файла **только на целевой машине**. В каждом нужна одна строка без кавычек, имён переменных и комментариев. Не передавайте значения в командной строке. Следующий блок создаёт только отсутствующие файлы и открывает редактор без swap, истории и резервных копий. Для него нужен Vim.

```bash
for name in host username password totp_secret; do
    file="/etc/vpn-keeper/$name"
    sudo test -e "$file" || sudo install -o root -g root -m 0600 /dev/null "$file"
done
sudo vim -Nu NONE -i NONE -n -c 'set nobackup nowritebackup noundofile' /etc/vpn-keeper/{host,username,password,totp_secret}
```

| Файл | Содержимое |
| --- | --- |
| `host` | Имя VPN-шлюза для команды Cisco connect |
| `username` | Логин VPN |
| `password` | Основной пароль, пробелы сохраняются |
| `totp_secret` | Ключ Base32, из которого генерируется одноразовый код |

Редактор открывает файлы по очереди. Сохраните каждый через `:wnext`, последний через `:wq`. Каталог должен принадлежать root с режимом 0700, файлы — root с режимом 0600. Символические ссылки запрещены.

## Первый запуск и управление

Сначала проверьте одно подключение. На шлюзе с одной разрешённой сессией вход может отключить другую машину.

```bash
sudo /usr/local/sbin/vpn-keeper up
sudo /usr/local/sbin/vpn-keeper status
```

Если показаны `state=подключён` и `mode=авто`, включите службу.

```bash
sudo systemctl enable --now vpn-keeper.service
systemctl is-active vpn-keeper.service
sudo journalctl -u vpn-keeper.service -n 25 --no-pager
```

| Команда после `sudo /usr/local/sbin/vpn-keeper` | Действие |
| --- | --- |
| `status` | Показать состояние и режим без адресов |
| `down` | Сохранить паузу в `/var/lib/vpn-keeper/hold` и отключиться |
| `up` | Снять паузу и подключиться |
| `self-test` | Проверить расчёт TOTP без чтения конфигурации |

Если состояние неизвестно, проверьте агент, доступность CLI и отсутствие открытого VPN UI. При отказе входа поставьте службу на паузу, затем проверьте часы, права, порядок запросов и актуальность параметров. После смены настроек выполните `up`. Остановка systemd-службы сама по себе не закрывает VPN. Для полного отключения выполните `down`, затем `sudo systemctl disable --now vpn-keeper.service`. Для отката восстановите предыдущие файлы, выполните `sudo systemctl daemon-reload` и верните прежний режим работы.

[Результаты аудита и ограничения](AUDIT.md) · [RFC 6238, тестовые векторы](https://www.rfc-editor.org/rfc/rfc6238#appendix-B)
