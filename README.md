# GTA VI Trainer for PS5 firmware 14.42

A small homebrew payload for a jailbroken PlayStation 5 on firmware **14.42** that serves a
phone-friendly web remote for **Grand Theft Auto VI** (title `PPSA01547`, game version `01.003.001`).
Open `http://<PS5-IP>:9099/` in a phone or computer browser on the same network.

## Features

- **Live status** (read-only), refreshed every 2 seconds: whether GTA VI is running, PID, app ID,
  title ID, live ASLR base, current hour and minute, pause flag, timer, and a code signature check
  that confirms the running game matches version 01.003.001.
- **Set time of day**: buttons for hours 00 through 23.
- **Freeze time**: keeps the chosen hour locked until you turn it off, or until the game exits or restarts.
- **Safety guards** before any write: the game must be running, the PID and base must be stable across
  two checks, the version signature must match, and the current hour must be a sane value (0 to 23).
  After writing, the value is read back and verified. The only value this payload writes is the clock hour.
- **Staged script-native cheats** (Never Wanted, Infinite Ammo, Refill Ammo) are shown disabled in the
  page and are not active. They stay off until they are verified on a live 14.42 console.
- **Shut down trainer** button to stop the payload cleanly.
- Logs to stdout and appends to `/data/gta6-trainer-1442.txt` on the PS5.

## Requirements

- A jailbroken PS5 on firmware 14.42 with an ELF loader listening on port 9021 (for example ElNino).
- GTA VI `PPSA01547` version `01.003.001`. Other game versions will fail the signature check, and
  the trainer will refuse to write.
- To build: [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) and `make`. For the host tests: `gcc`.

## Build

```bash
git clone https://github.com/bam9412/ps5-gta6-trainer-1442.git
cd ps5-gta6-trainer-1442
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk/install ./build.sh
```

This produces `gta6-trainer-1442.elf`.

Run the host-side unit tests (no PS5 needed) plus the SDK build:

```bash
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk/install ./check.sh
```

## Usage

1. Run the jailbreak on the PS5 so the ELF loader is listening on port 9021.
2. Send the payload, for example with the SDK's deploy tool:

   ```bash
   nc <PS5-IP> 9021 < gta6-trainer-1442.elf
   ```

3. Start GTA VI.
4. On your phone, open `http://<PS5-IP>:9099/`.
5. Use **Shut down trainer** when you are done.

If you also use another GTA VI patch payload in the same session, use one or the other, not both,
since more than one payload changing the game clock can conflict.

## HTTP API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Web remote page |
| GET | `/api/status` | JSON status |
| POST | `/api/time?hour=N` | Set the clock hour (0 to 23) |
| POST | `/api/freeze?on=1` / `on=0` | Turn freeze on or off |
| POST | `/api/shutdown` | Stop the payload |

The web remote has no authentication. Use it only on a trusted home network.

## Project layout

```
src/main.c           payload: process discovery, guarded writes, HTTP server, embedded web page
src/trainer_logic.h  portable helpers (addresses, parsing, signature check), no PS5 headers
tests/test_host.c    host unit tests for trainer_logic.h
Makefile, build.sh   ps5-payload-sdk build
check.sh             host tests + SDK build
```

## Disclaimer

This is an independent homebrew project. It is not affiliated with, endorsed by, or supported by
Sony Interactive Entertainment or Rockstar Games. Grand Theft Auto is a trademark of its respective
owner. No game files, firmware files, or Sony libraries are included in this repository.
Use it only with a console and game you own, offline. Changing game memory can crash the game or
affect saves; use it at your own risk.

## Credits

Thanks to **ViceFX** for the GTA VI offset and address map that this trainer's memory addresses are based on.

## Support

This project is free and open source. If it helped you and you feel like supporting development:

- [Ko-fi](https://ko-fi.com/bam9412)

## License

[MIT](LICENSE) © 2026 Brandon Maier
