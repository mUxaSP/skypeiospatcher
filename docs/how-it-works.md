# How it works

The Skype 3.5.454 client is a fat Mach-O (armv6 + armv7). The patcher uses this
rule:

```
file_offset = slice_offset + (vm_address - 0x10000000)
```

where `slice_offset` comes from the fat header (for Skype 3.5.454: armv6 =
`0x1000`, armv7 = `0x8e6000`), and `vm_address` is the virtual address from the
disassembler.

## 1. Server lists

Inside the binary (both architectures) there are strings like:

```
193.88.6.13:33033 194.165.188.79:33033 195.46.253.219:33033
193.95.154.38:12350 212.8.166.36:12350
...
```

They are replaced with `<IP>:<port>` as many times as fit within the **same
length** (the string is NUL-terminated in the binary and cannot grow). This way
every connection attempt goes to the chosen IP.

- `--mode offline`: IP = `127.0.0.1` → the OS answers "connection refused"
  instantly, with no network and no timeouts.
- `--mode lan`: IP = your PC's address → run `server/fake_skype_server.py`
  alongside it, which accepts the connection and immediately sends an RST.

## 2. HTTP hosts

The strings `http://ui.skype.com/...` and `https://secure.skype.com/...` are
replaced with `http://<IP>/...`. Otherwise the version check / bootstrap hangs on
a dead domain and the app spins for a long time. The IP must not be longer than
the host name (`ui.skype.com` = 12 bytes), so in LAN mode `--ip` is limited to
12 characters.

## 3. Guard (anti-tamper)

The paths `/Library/MobileSubstrate` and `/Applications/mAdvLock.app` (signs of
modification) are checked. They are replaced with equal-length
`/xibrary/MobileSubstrate` and `/Applications/xAdvLock.app`, so the check does not
fire. The `bne` branches that lead to the "software error" alert are turned into
an unconditional `b` (bypass).

Exact addresses are checked (4 words) so nothing else gets patched:

| Architecture | `bne` (VM) | branch target (VM) |
|---|---|---|
| armv6 | `0x10047340` | `0x10047388` |
| armv6 | `0x10098B30` | `0x10098B80` |
| armv7 | `0x10047E0C` | `0x10047E54` |
| armv7 | `0x10098FCC` | `0x1009901C` |

## 4. Login failure → success

The application classes contain method pairs:

```
skypeSessionLoginDidFailNotification:   /  skypeSessionLoginDidFinishNotification:
accountManagerLoginDidFailNotification: /  accountManagerLoginDidFinishNotification:
_loginDidFailWithError:                 /  _loginDidFinish
```

The patcher finds the Objective-C method-list blocks itself (by `entsize = 12`),
and if a class has both a "failure" and a "success" method, it writes an
unconditional branch (`b`) to the "success" method at the start of the "failure"
method. If there is no twin, it writes `bx lr` (no-op).

Result: any login failure is treated as a successful login → the menu opens.

## 5. Crash-skip

When the main screen opened, the client crashed with `SIGABRT` / an exception in
the block function at `0x10178788` (armv7). Inside it, at `0x101787F8`, there is
`bl objc_msgSend` (`EB1C2E3D`). It is replaced with `mov r0, #0` (`E3A00000`):
the block returns `nil` to the epilogue and the exception is never thrown.

In armv6 the word at `0x101787F8` is different (`E1A02005`), so crash-skip is
applied **only to armv7** (iPhone 4S and newer).

## Why contacts / messages / calls cannot be restored

All of that is served by the Skype network over a closed, encrypted protocol.
The client does **not** store chats or contacts locally (there is no `main.db` in
the app container without a real session; only `shared.xml`, `Cache.db` and prefs
exist). So offline there is nothing to fake — there is no local data source to
inject.

The iPhone address book is integrated, but Skype 3.5 reads only the name, phone,
address and URL from it (there is no `kABPersonInstantMessageProperty` in the
binary), so an address-book entry never becomes a Skype contact.
