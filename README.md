# Veilcord

Неофициальный форк [Illegalcord](https://github.com/ImHisako/Illegalcord) (основан на Equicord и Vencord) для Discord на Windows. Взят коммит `fdbddb4b`. Лицензия GPL-3.0-or-later, как у исходного проекта.

## Что изменено

- Нет фоновых запросов к серверам значков (Vencord, Equicord, GitHub, Nightcord). Раньше они шли каждые 30 минут.
- Автообновление мода выключено при сборке.
- Sentry самого Discord и `dc-telemetry.net` заблокированы в окне и в главном процессе. Аварийные дампы не отправляются.
- NoTrack больше не пропускает события для значков, сетевой фильтр DiscordHardened включён по умолчанию.
- Убраны плагины IllegalcordAnnouncements, IllegalcordTutorial, IllegalcordEasterEgg, NightcordPort и GhostSelfbot. Последний скачивал стороннюю программу и передавал ей токен.
- Данные лежат в `%APPDATA%\Veilcord`.
- Добавлен плагин VeilTunnel.

Система плагинов не изменена. Свои плагины кладутся в `src/userplugins`.

## VeilTunnel

| Что | Куда идёт |
| --- | --- |
| Чат, картинки, вход, апдейтер Discord | Tor или WireGuard |
| Голос и демонстрация экрана (UDP) | WireGuard через TUN, иначе заблокированы |
| WebRTC в окне | UDP запрещён, адреса не выдаются |

Если туннель падает, сеть Discord закрывается, а не переключается на прямую.

Tor не передаёт UDP, поэтому для голоса нужен файл WireGuard. AmneziaWG не поддерживается.

В режиме голоса через VPN помощник с правами администратора поднимает адаптер `VeilTun` и правило брандмауэра `Veilcord kill switch`. Оба исчезают при выходе из Discord. Если помощника завершили силой и Discord остался без сети, выполни в PowerShell от администратора:

```powershell
Get-NetFirewallRule -DisplayName 'Veilcord kill switch' | Remove-NetFirewallRule
```

Без режима голоса через VPN не закрыта сеть отдельных программ, которые запускают другие плагины.

## Сборка

`build.ps1` собирает, `install.ps1` ставит, `install.ps1 -Uninstall` возвращает прежний мод. Скрипты лежат на уровень выше этой папки.

Тесты: `node --test src/illegalcordplugins/VeilTunnel.desktop/tests/config.test.mjs`