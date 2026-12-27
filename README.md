<p align="center">
  <a href="https://pass.joyspace.app"><img src=".github/banner.svg" alt="JoyPass: open your servers with a passkey" width="100%"></a>
</p>

<p align="center">
  <img src="page/how-it-works.svg" alt="Connect a server once with a passkey, then sign in with ssh and approve it on the phone" width="100%">
</p>

Sign in to your servers with your fingerprint, face, or screen lock. No SSH keys to copy, no passwords to remember, and nothing to install or configure on your computer.

## Install

On the server. Tested on Debian 12 and Ubuntu 20.04, 24.04, and 26.04:

```sh
curl -fLo joypass.deb "https://github.com/joyspace-app/joypass/releases/latest/download/joypass_$(dpkg --print-architecture).deb" &&
sudo apt install ./joypass.deb &&
sudo joypass
```

The last command shows what will change and asks before it touches SSH. Then it shows a link: open it, create a passkey, and choose who can sign in.

Your SSH keys keep working.

## Sign in

```sh
ssh you@your-server
```

Connect as usual. The sign-in appears on [pass.joyspace.app](https://pass.joyspace.app), and in Telegram or MAX if you turned on alerts. Approve it with your passkey, and the session opens.

## More servers

After setup, JoyPass prints a command for your other servers. Copy it from the terminal, your JoyPass ID is already in it. The command asks no questions, so it also works in Ansible or cloud-init:

```sh
sudo joypass --owner JOYPASS_ID --users capybara --yes
```

Your JoyPass ID starts with `joypass-`. It is the same on all your servers and covers all your passkeys. It is not a secret: nobody can sign in with it alone.

| Command | What it does |
|---|---|
| `sudo joypass --dry-run` | Shows the changes and changes nothing |
| `sudo joypass --owner JOYPASS_ID --passkey CODE --yes` | Confirms a new passkey on a server that is already connected, for Ansible |
| `sudo joypass --remove-owner OLD_ID` with the options above | Removes the access of a lost passkey, for Ansible |
| `sudo joypass remove` | Brings the previous SSH settings back |
| `sudo apt remove joypass` | Does the same and removes the package |

## Your passkeys

Open [pass.joyspace.app](https://pass.joyspace.app) and choose **My JoyPass**, then **Passkeys** at the top to add or remove one.

- **A new passkey** opens a server only after you confirm it there. Sign in with your old passkey and run `sudo joypass`. If the code is the same as on the page, press `y`. It then prints one command for your other servers.
- **Lost a phone?** Remove its passkey with another one. A server learns about it the next time you sign in to it with JoyPass.
- **Lost your only passkey?** Get in with an SSH key or the console of your hosting provider and run `sudo joypass`. Create a new passkey, then clear the mark of the old JoyPass ID and press Enter.

Keep at least two passkeys, for example on a phone and on a computer.

## Why it is safe

- **Your server decides.** It checks every passkey signature itself. The JoyPass service only delivers the request and cannot approve it.
- **A new passkey needs you on the server.** Nobody can add one to your servers from the page alone.
- **Each approval is for one sign-in.** The signature covers the server, the user, the address, and a one-time value, so it cannot be used again.
- **No key files to look after.** Your passkey is kept by your device or password manager, so protect them well. If a passkey is stolen, remove it with another one.
- **It does not lock you out.** SSH keys work even when the JoyPass service is down.
- **It is ready for post-quantum passkeys.** JoyPass accepts ML-DSA-44, ML-DSA-65, and ES256.

Found a problem? See [SECURITY.md](SECURITY.md).

## Development

You need Docker.

```sh
docker compose run --rm --build test
sh tests/package/run.sh debian:12
docker build --target package --output . .
```

The first command runs the unit tests, the second one installs and removes the package on a real system, and the third one builds `joypass.deb`. Tests with real `sshd` are in `tests/sign-in` and `tests/setup`:

```sh
docker compose --profile build build
docker compose --profile build up --exit-code-from check --attach check check
```

<details>
<summary>What is in each folder</summary>

| Folder | What it is |
|---|---|
| `crates/core` | Signature checks, passkey list, message format |
| `crates/pam` | Module that `sshd` loads |
| `crates/agent` | Service on the server |
| `crates/setup` | `sudo joypass`: setup and removal |
| `crates/client` | Connection to the JoyPass service |
| `crates/state` | Files that the server keeps |
| `crates/local` | Messages between the module and the agent |
| `crates/page`, `page` | The page at pass.joyspace.app |
| `crates/stand` | Test signer, not part of the package |
| `package` | Files installed on the server |
| `tests` | Tests with real `sshd` in containers |

The code of the hosted JoyPass service is not in this repository.

</details>

## License

[Apache 2.0](LICENSE). The test vectors in `crates/core/tests/w3c.rs` come from the W3C Web Authentication specification.
