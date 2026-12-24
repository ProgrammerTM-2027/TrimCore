<img width="1920" height="1040" alt="trimcore" src="https://github.com/user-attachments/assets/c6d2f010-74d7-49f4-9db0-d7a4c31e1173" />
# TrimCore

A lightweight RAM, CPU and disk I/O optimizer for Windows, written in Go with no external dependencies. It runs in the system tray and has a local web panel (EN, RU, TR, TK).

## Build

Requires Go 1.23 or newer.

```
go build -ldflags="-H windowsgui -s -w" -o trimcore.exe .
```

## Run

Start `trimcore.exe`. The panel opens at http://127.0.0.1:8090. `config.json` and `arac.log` are created next to the executable.

## Before you use it

- The default mode is **enforce**: it changes process priority, CPU affinity, I/O priority, working sets and the power plan. Switch to **observe** to monitor only.
- "Clean Temp" deletes files older than 24 hours from the user and Windows Temp folders.
- Watchdog auto-kill is off by default. If you enable it, unsaved work in a killed process is lost.
- The panel listens on 127.0.0.1 only, but any program or user on the same PC can open it. Be careful when running as administrator on a shared computer.
- Some features (standby list trim, temperatures, processes of other users) need administrator rights.

## License

GPL-3.0. See the LICENSE file.

## Donate

If TrimCore is useful to you, you can support it with crypto. Send only the listed coin on the listed network, otherwise the funds may be lost.

**Litecoin (LTC)**

```
LdyZFibRH9gQUKG2GpehJex4QGc3WS131h
```

**USDT, Tron network (TRC20)**

```
TEpYmjFVciUVnh4BvSfCXSHb9V17ax4JWW
```

**USDT, BNB Smart Chain (BEP20)**

```
0x63e0db356d2effd01c733f90096641b6203469d0
```
