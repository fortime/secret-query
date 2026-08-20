# secret-query
A session-aware Secret Service query cli. It provides a persistent session across multiple invocations of secret-query, allowing Secret Service implementations to retain per-D-Bus-connection authorization. In the meantime, it uses client-server architecture to provide remote secret query.

## Usage

Start the daemon in your desktop session:

```sh
secret-queryd
```

Look up a secret using the same key/value attribute style as `secret-tool lookup`:

```sh
secret-query lookup service github username alice
```

The first lookup opens a daemon-backed session, stores the session id, client private key, and server public key in the current Linux session keyring, and then queries the daemon over a Unix socket. Later lookups reuse the cached session material when the process is running inside the same keyring session and the daemon still has the session.

To create a keyring session that survives across multiple CLI invocations, start a shell with:

```sh
secret-query open-session
```

By default this runs `$SHELL`, falling back to `/bin/sh`. You can also run a specific command inside the session:

```sh
secret-query open-session -- sh -c 'secret-query lookup service github'
```

While the command is running, the CLI sends an authenticated keep-alive every
30 seconds so the daemon does not expire the session due to inactivity.

Useful session commands:

```sh
secret-query open-session
secret-query status
secret-query close-session
secret-query clear-session
```

The Unix socket is created at `$XDG_RUNTIME_DIR/secret-query.sock`, or `/tmp/secret-query-$UID.sock` if `XDG_RUNTIME_DIR` is unset.

## Build and install

The CMake wrapper builds the Rust binaries in release mode and installs them
along with a systemd user unit:

```sh
cmake -S . -B build"
cmake --build build
cmake --install build
systemctl --user daemon-reload
systemctl --user enable --now secret-queryd.service
```

The daemon is installed as a user service because it needs access to the
desktop Secret Service D-Bus session and the user's runtime directory.
