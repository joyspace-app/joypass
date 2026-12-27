# Changelog

Changes of the JoyPass package.

## 0.2.2

- Fixed: files that only root can read, including a copy of `/etc/shadow`, could stay in `/run` until a restart if the connection was lost during `sudo joypass`.

## 0.2.1

- Added: after you confirm a new passkey, `sudo joypass` prints a command for your other servers. It keeps their accounts and server name.

## 0.2.0

- Added: a new passkey opens a server only after you confirm it there with `sudo joypass`.
- Added: when a new JoyPass ID connects, `sudo joypass` shows who else can sign in to the server and removes access that is no longer used.
- Added: `joypass --remove-owner` removes a JoyPass ID in scripts.
- Fixed: the setup closes when the SSH connection is lost and does not block the next setup.
- Fixed: the passkey list is saved again after the disk was full.

## 0.1.0

- First release.
