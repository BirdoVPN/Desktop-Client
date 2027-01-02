# Uninstalling BirdoVPN and deleting its data

Removing the app does not, by itself, remove what BirdoVPN kept for your
account on this computer. This page says how to remove that too, on every
platform. (MR-654.)

## What "the app data" is

| What | Where (macOS) | Where (Linux, BirdoVPN run as root) |
|---|---|---|
| Sign-in tokens, the settings key, the biometric flag | Keychain, service `BirdoVPN` | Secret Service keyring, service `BirdoVPN` |
| The sign-in, while the keyring does not answer BirdoVPN | (not used) | `/var/lib/birdovpn-session` |
| The post-quantum (ML-KEM) key and the device id | `~/Library/Application Support/BirdoVPN` | `/root/.config/BirdoVPN` |
| Settings, their key file, the consent record | `~/Library/Application Support/uk.birdo.vpn.desktop` | `/root/.config/uk.birdo.vpn.desktop` |
| The diagnostic log | `~/Library/Application Support/BirdoVPN/logs` | `/root/.local/share/BirdoVPN/logs` |
| Crash reports | `~/Library/Application Support/Birdo VPN/crashes` | `/root/.local/share/Birdo VPN/crashes` |
| The app window's storage and cache | `~/Library/WebKit/uk.birdo.vpn.desktop`, `~/Library/Caches/uk.birdo.vpn.desktop` | `/root/.local/share/uk.birdo.vpn.desktop`, `/root/.cache/uk.birdo.vpn.desktop` |

On macOS, `~` is the home folder BirdoVPN was started with (with `sudo`,
usually yours). On Linux the folders are root's. If you started BirdoVPN with
`sudo -E`, for example on Ubuntu 24.04, they are in your own home folder instead
(`~/.config/BirdoVPN` and so on). Ubuntu 26.04 ignores `-E`: after an upgrade
from 24.04, BirdoVPN uses root's folders, and the old ones stay in yours.

On Linux, BirdoVPN runs as root, and some systems do not let root use your
keyring. BirdoVPN then keeps your sign-in in `/var/lib/birdovpn-session`, in a
file that only root can read, so that you stay signed in. The file is not
encrypted. It holds a token that renews your sign-in and our internal ID for
your account, but no password, no e-mail address and no 24-digit account
number. Signing out deletes it, and so does the first start on which the
keyring answers. An empty file, `keyring-is-old`, can stay in that folder: it
tells BirdoVPN to delete an old sign-in from the keyring before it reads
anything there.

**Kept on purpose:** `/var/lib/birdovpn` (Linux) and `/var/db/birdovpn`
(macOS). They hold the record of the network settings a session changed (DNS,
routes), which a reinstall uses to put back what a session that was killed
could not. Nothing in them is secret; delete them by hand if you do not plan
to reinstall.

The cleanup never follows a link: a link in one of these folders is removed
as a link, and what it points to is left alone.

## Before you start

Disconnect and quit BirdoVPN. Signing out first also deletes the sign-in
tokens from the keychain, wherever the cleanup below cannot reach them.

On Linux, closing the window does not quit BirdoVPN. Choose **Quit BirdoVPN** in
the menu of its tray icon. If there is no tray icon, press Ctrl+C in the terminal
that BirdoVPN was started from, or run this in any terminal (`pkill` knows a
program by the first 15 characters of its name):

```sh
sudo pkill -x birdo-vpn-deskt
```

Since version 1.4.57 both end BirdoVPN the way Quit does: it disconnects, removes
its block and puts the name server settings back before it ends. That can take up
to half a minute. If the computer is offline after that, follow the next section.

## No internet after BirdoVPN was ended by force (macOS, Linux)

If BirdoVPN is ended by force while its kill switch is on (Force Quit on a Mac,
`kill -9`), its block and its name server settings stay. The computer is then
offline until they are removed. Do this before you remove the app:

1. Start BirdoVPN again as an administrator, with `sudo`. At its start it puts
   the name server settings back. On Linux it also removes the block. On a Mac
   the block stays, and the window asks: choose **Turn the internet back on**.
   You do not need to sign in for that.
2. Quit BirdoVPN.

The Mac app asks once for each time it was ended by force. If BirdoVPN closes
again before you could answer, start it once more: that start removes the block
without asking. If the window opens but stays empty, wait one minute: BirdoVPN
then removes the block by itself.

Without the window, on a Mac:

```sh
sudo /Applications/BirdoVPN.app/Contents/MacOS/birdo-vpn-desktop --reconcile-and-exit
```

It removes the block and puts the name server settings back. Quit BirdoVPN
first: while it runs, this command changes nothing and says so. If BirdoVPN
does not react, or if the command says that it could not remove or check the
block, restart your Mac.

Restarting the computer removes the block as well. If websites still do not open
after a restart, start BirdoVPN once as above: that puts the name server
settings back.

On a Mac without the app, `sudo /sbin/pfctl -f /etc/pf.conf` removes the block.
It does not put the name server settings back. If websites do not open after
that, open System Settings > Network > your network > Details > DNS, remove the
servers in the list, and enter your own again if you had any.

With the kill switch off, a Mac stays online after BirdoVPN was ended by force,
but websites may not open over a network that it joins later, for example by
cable. Start BirdoVPN once as an administrator, or restart the Mac.

With the kill switch off, websites may not open on Linux either after BirdoVPN
was ended by force during a connection. Start BirdoVPN once with `sudo`, or
restart the computer. Without the window:

```sh
sudo birdo-vpn-desktop --reconcile-and-exit
```

It lets websites open again and puts the name server settings back. It does not
remove the kill switch's block: start BirdoVPN for that. While BirdoVPN runs,
this command changes nothing and says so.

## Windows

Uninstall from Settings > Apps and tick **Delete this user's app data** in the
uninstaller. It deletes the data of the Windows account that runs the
uninstaller: its sign-in tokens, its folders under `%APPDATA%` and
`%LOCALAPPDATA%`, and its settings key in `%ProgramData%\BirdoVPN`. It also
deletes every account's post-quantum (ML-KEM) key there, which the app makes
again when it needs one.

The other Windows accounts on the PC keep their own BirdoVPN data: their
tokens, folders and settings keys. To remove an account's data as well, sign
out of BirdoVPN in that account before you uninstall (which deletes its
sign-in tokens), then delete its `%APPDATA%\BirdoVPN`,
`%APPDATA%\uk.birdo.vpn.desktop`, `%LOCALAPPDATA%\BirdoVPN`,
`%LOCALAPPDATA%\Birdo VPN` and `%LOCALAPPDATA%\uk.birdo.vpn.desktop` folders.
That account's settings key stays in `%ProgramData%\BirdoVPN`
(`settings-hmac-<that account's SID>.key`). It is harmless to leave, since the
settings it signed are gone. To delete it too, use an administrator prompt
(`whoami /user` in that account shows its SID).

## Linux (.deb)

```sh
sudo apt purge birdo-vpn
```

`apt purge` deletes the folders above for root. A plain `apt remove` keeps
them, as Debian keeps a removed package's configuration; an upgrade keeps them
too. One exception: `apt remove` already deletes the sign-in in
`/var/lib/birdovpn-session`.

Two things the purge cannot reach: what BirdoVPN keeps in your keyring, and the
folders in your own home, if you have ever started it with `sudo -E`. To remove
those as well, run both lines **before** `apt purge`:

```sh
sudo env HOME="$HOME" birdo-vpn-desktop --remove-leftovers-and-exit --with-app-data
birdo-vpn-desktop --remove-leftovers-and-exit --with-app-data
```

The first line deletes the folders. It may say that it could not delete the
keystore entries, because root often cannot reach your keyring. The second line,
without `sudo`, deletes those.

## Linux (an AppImage from 1.4.50 or earlier)

BirdoVPN no longer ships an AppImage (owner decision 2026-10-28; 1.4.50 was the
last): Linux ships the .deb only. An AppImage you still have has no
uninstaller. Run it once with the cleanup flags, the same way you start it,
then delete the file:

```sh
sudo ./BirdoVPN_*.AppImage --remove-leftovers-and-exit --with-app-data
rm ./BirdoVPN_*.AppImage
```

## macOS

Run the app's cleanup the same way you start BirdoVPN (with `sudo`), then move
the app to the Bin:

```sh
sudo /Applications/BirdoVPN.app/Contents/MacOS/birdo-vpn-desktop --remove-leftovers-and-exit --with-app-data
```

Quit BirdoVPN first: while it runs, this command changes nothing and says so.

## What the cleanup prints

```
--remove-leftovers-and-exit --with-app-data: removed 4 folder(s) and 2 keystore entr(ies); 0 failed
```

Anything it could not remove is listed above that line, with the reason (for
example a keychain it could not reach). It deletes nothing else, and it does
not start the app. If that line is missing on a Mac, no app data was deleted:
do what the message says, then run the command again.
