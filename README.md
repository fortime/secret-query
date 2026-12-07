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

It will open a transient session if there is no opened session. To create a session that survives across multiple CLI invocations, start a shell with:

```sh
secret-query open-session
```

When a session is opened, `secret-queryd` emits an `OpenSessionRequested` signal on the session D-Bus. The desktop UI shows the SHA-256 fingerprint of the client public key, then calls the daemon's `ConfirmOpenSession` D-Bus method with the user decision. The daemon refuses requests that are denied or not confirmed within five minutes. The GUI is a separate `secret-queryd-gui` executable, leaving it ready to grow into a session-management UI.

By default this runs `$SHELL`, falling back to `/bin/sh`. You can also run a specific command inside the session:

```sh
secret-query open-session -- sh -c 'secret-query lookup service github'
```

While the command is running, the CLI sends an authenticated keep-alive every 30 seconds so the daemon does not expire the session due to inactivity.

The Unix socket is created at `$XDG_RUNTIME_DIR/secret-query.sock`, or `/tmp/secret-query-$UID.sock` if `XDG_RUNTIME_DIR` is unset. You can also specify the socket with `SECRET_QUERY_SOCK`.

## Build and install

The CMake wrapper builds the Rust binaries in release mode and installs them along with a systemd user unit:

```sh
cmake -S . -B build"
cmake --build build
cmake --install build
systemctl --user daemon-reload
systemctl --user enable --now secret-queryd.service
```

`secret-queryd.service` starts `secret-queryd-gui.service` automatically. To run
the programs manually, start `secret-queryd-gui` before `secret-queryd`.
