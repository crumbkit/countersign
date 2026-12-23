# countersign

countersign lets a person approve, with a passkey, each request that an
agent makes for a secret. The agent receives the secret encrypted to a key
that only the agent's own process holds.

This first version runs on one Mac and releases one dummy credential,
`COUNTERSIGN_DUMMY`, whose value is 32 random bytes that the server makes
at start. It holds no real secret, and it has had no independent security
review yet. Do not put a real secret in it.

## How it works

1. The owner starts the server. It listens on `127.0.0.1` and `[::1]` on
   one port, and refuses to start when either address is taken.
2. The owner opens the enrolment page, enters the setup code that the server
   printed and creates a passkey for `localhost`.
3. An agent runs `countersign request`. The command makes a key pair in its
   own memory, sends the request with the public key and prints a link.
4. The owner opens the link on the same Mac, reads the request and approves
   it with Touch ID, or refuses it.
5. The server encrypts the dummy value to the request's key. The command
   decrypts it, prints it and tells the server that it arrived.

Every request, the passkey's registration and the dummy value live in the
server's memory, so stopping the server forgets them all.

## Run it

```sh
cargo run -p countersign-server --example local
```

The server prints a setup code, which works once within 10 minutes, and the
link of the enrolment page. It writes a requester key to
`$XDG_STATE_HOME/countersign/requester-key`, or
`~/.local/state/countersign/requester-key`, readable only by the owner.
`--port <port>` picks another port than 8471, and `--key-file <path>` another
key file.

In another terminal:

```sh
cargo run -p countersign-cli -- request --credential COUNTERSIGN_DUMMY \
  --purpose 'Try the approval flow' --for 2h
```

The link prints on standard error, and the value prints on standard output
once the owner approves. `countersign wait <id>` prints a request's state,
and `countersign withdraw <id>` ends a pending request. `countersign
commands list` lists every command.

## Known limits

- The value prints on standard output for the dummy credential only,
  because an agent's transcript keeps whatever the agent reads there.
- The passkey for `localhost` stays in the owner's iCloud Keychain, and
  appears in Passwords on every Apple device, until the owner deletes it.
  To delete it, open Passwords, search for `localhost`, select the passkey
  and choose Delete.
- Whether macOS lets the Mac's login password stand in for Touch ID at the
  passkey prompt has not been tried yet. Until it has, assume that a person
  at the unlocked Mac who knows its login password can approve a request.
- The server forgets its passkey registration when it stops, so each start
  needs a new setup code and a new passkey. Creating the new passkey
  replaces the old one in Passwords, or adds a second one, depending on the
  browser; this has not been checked yet.
- Anyone who has a request's link can read the request's names and refuse
  it. Approving needs the passkey.

## License

countersign is licensed under either the Apache License 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option.
