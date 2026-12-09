# Skype 3.5.454 — offline "boot to menu" patcher

**By mUxa (u/Motor-Statement-8615)**

> ⚠️ **Not affiliated with Microsoft or Skype.** This is an unofficial,
> fan-made research tool. Skype and Microsoft are trademarks of Microsoft
> Corporation. Use at your own risk.

Patches the **original** iOS **Skype 3.5.454** IPA so it starts and opens its
main menu **without any Skype server**. Skype's servers were shut down (May
2025), so offline you get the app itself — not the network.

---

## What works offline

| Feature | Offline |
|---|---|
| App starts, main menu (Contacts / Messages / Call / My Info) | ✅ |
| View phone contacts from the iPhone address book | ✅ |
| Real Skype contacts | ❌ needs the (dead) Skype server |
| Chats / messages / calls | ❌ needs the (dead) Skype server |

The client stores no chats locally, so there is nothing to fake — contacts,
messages and calls genuinely cannot work offline.

---

## Requirements

- Python **3.8+** (standard library only).
- The original `Skype 3.5.454.ipa` (not included — you must own it).
- To install: jailbreak + AppSync (or `ldid` re-sign).

---

## Quick start

### Windows — just double-click

1. Double-click **`run_patcher.cmd`**.
2. Drag `Skype 3.5.454.ipa` into the window (or paste its path), press Enter.
3. A `...-OFFLINE.ipa` is created next to the original. The window stays open.

You can also **drag the IPA onto `run_patcher.cmd`**. PowerShell users:
`powershell -ExecutionPolicy Bypass -File .\run_patcher.ps1`.

### Command line (offline, recommended)

```bash
python skype_patch.py -i "Skype 3.5.454.ipa" -o "Skype 3.5.454-OFFLINE.ipa"
```

No network or PC needed — all servers point to `127.0.0.1`.

### LAN mode (optional, through a PC)

```bash
python skype_patch.py -i "Skype 3.5.454.ipa" -o "Skype 3.5.454-LAN.ipa" \
    --mode lan --ip 192.168.1.50
python server/fake_skype_server.py
```

`--ip` must be ≤ 12 characters (length limit of `ui.skype.com`).

### Install on the device

```bash
py -m pymobiledevice3 apps install "Skype 3.5.454-OFFLINE.ipa"
```

If it complains about the signature, enable AppSync or re-sign
`Payload/Skype.app/Skype` with `ldid -S`.

---

## What gets patched

1. All hard-coded **server addresses** and the **HTTP hosts**
   (`ui.skype.com`, `secure.skype.com`) → `127.0.0.1` (or your LAN IP).
2. The anti-tamper **guard** paths → equal-length decoys (no "software error"
   alert).
3. Every **login-failure** handler → its **success** twin (fail = success).
4. A known **crash** in a block function (armv7) is skipped.

Works on armv6 + armv7; crash-skip is armv7 only. Details:
[`docs/how-it-works.md`](docs/how-it-works.md).

---

## Repo layout

```
skype_patch.py                 # patcher (offline / lan), interactive with no args
run_patcher.cmd / .ps1         # Windows double-click launchers
server/fake_skype_server.py    # tiny RST server for LAN mode
docs/                          # technical notes + troubleshooting
```

---

## Verify

The patcher checks the finished IPA and prints:

```
Check servers: OK   Check guard: OK   Check HTTP hosts: OK
Check alert:   OK   Check crash-skip: OK
Check login:   OK, fail = success (12 points)
```

Any `FAILED` means the IPA is not valid.

---

## Legal

- This repo contains **no** Skype binary, IPA, or keys. You must supply your
  own original IPA.
- Patching may violate the Skype license and local law. **Educational /
  research use only, at your own risk.**
- Not affiliated with or endorsed by Microsoft or Skype.

## License

Code: MIT (see [`LICENSE`](LICENSE)). Covers only this code, not Skype.
