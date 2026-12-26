# JoyPass

Sign in to your servers over SSH with a passkey: your fingerprint, face, or screen lock.

You run plain `ssh`. Your phone or browser asks you to approve the sign-in. No SSH key, certificate, or password on your computer, and nothing to install or configure there.

**Status: in development. There is no release yet, and no independent security review. Do not use it on a server you cannot reach another way.**

## How it works

1. You run `ssh capybara@server`. JoyPass on the server holds the connection.
2. You choose Continue in a messenger, or open pass.joyspace.app and choose the sign-in.
3. You use your passkey. The server itself checks the signature and opens the shell.

The JoyPass service only carries messages. It cannot approve a sign-in, because the server checks a signature over the server, the user, the address, and a one-time value.

Your SSH keys keep working, and they do not depend on the JoyPass service.

## Post-quantum passkeys

JoyPass accepts ES256, ML-DSA-44, and ML-DSA-65 passkeys. It asks for ML-DSA first; most devices still create ES256.

## What is here

| Folder | What it is |
|---|---|
| `crates/core` | Signature checks, passkey list, message format |
| `crates/pam` | Module that `sshd` loads |
| `crates/agent` | Service on the server |
| `crates/setup` | `sudo joypass`: setup and removal |
| `crates/client` | Connection to the JoyPass service |
| `crates/local` | Messages between the module and the agent |
| `crates/page`, `page` | The page at pass.joyspace.app |
| `crates/stand` | Test signer, not part of the package |
| `package` | Files installed on the server |
| `tests` | Tests with real `sshd` in containers |

The code of the hosted JoyPass service is not in this repository.

## Tests

You need Docker.

```sh
docker compose run --rm --build test
```

Sign-in and setup on Ubuntu 20.04, 24.04, 26.04, Debian 12, and Rocky Linux 9. Run it in `tests/sign-in` or `tests/setup`:

```sh
docker compose --profile build build
docker compose --profile build up --exit-code-from check --attach check check
docker compose down -v
```

## License

[Apache 2.0](LICENSE)

The test vectors in `crates/core/tests/w3c.rs` come from the W3C Web Authentication specification.
