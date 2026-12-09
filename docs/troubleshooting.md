# Troubleshooting

## "server list not found" / "HTTP host not found"

You did not supply the original IPA (it is already patched, or a different
version). You must patch the **source** `Skype 3.5.454.ipa`. Make sure the version
is `3.5.454` and the file has not been modified.

## Installation fails with a signature error

The binary was modified, so the signature is invalid. On a jailbroken device:

- enable **AppSync** (allows installing unsigned IPAs), or
- re-sign on the device: `ldid -S Payload/Skype.app/Skype` and rebuild the IPA.

## After installing, the splash screen appears again and it crashes

Check that the build has crash-skip (in the patcher log, the line
`CRASH sub=9 101787F8: EB1C2E3D -> E3A00000`; in the checks, `Check crash-skip: OK`).
If you patched an old binary manually, crash-skip may not have been applied.

## Long spinner at startup

- Offline mode (`127.0.0.1`) should open the menu quickly.
- In LAN mode, make sure `server/fake_skype_server.py` is running and that ports
  `33033, 12350, 23456, 13392, 443, 80` are not blocked by a firewall. If the
  server is not listening, the phone may wait for TCP timeouts.

## Port 80 / 443 is busy

On a PC these ports may be taken by other services. The server prints
`cannot bind ... - skipped` and continues on the remaining ports. For the version
check, what matters is that `ui.skype.com` is redirected to the IP (the patcher
does this), not port 80 itself.

## Contacts are empty, messages/calls do not work

This is expected. Offline, only the main screen is available. Contacts, chats,
messages and calls are served by the Skype server, which no longer exists. See
`README.md`.

## LAN IP longer than 12 characters

The `ui.skype.com` replacement must not lengthen the string. Use a shorter IP
(for example `10.0.0.5`) or offline mode.

## "NoDeviceConnectedError" during installation

The phone is disconnected from USB / locked. Reconnect the cable, unlock the
screen and confirm "Trust".
