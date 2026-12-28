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

The command never sends the requester key. Each call carries the key's
name, a random nonce, the time and an HMAC-SHA256 of the call under the
key, and the server refuses a call whose MAC is wrong, whose time is more
than 60 seconds from its own clock, or whose nonce it has seen. Each answer
carries the MAC of the answer under the same key, and the command reads
nothing from an answer without it. When the MAC is missing or wrong, the
command prints no value and says that the server on that port did not
write the key file. The command also refuses an approval link other than
`http://localhost:<port>/r/<id>`.

In another terminal:

```sh
cargo run -p countersign-cli -- request --credential COUNTERSIGN_DUMMY \
  --purpose 'Try the approval flow' --for 2h
```

The link prints on standard error, and the value prints on standard output
once the owner approves. `countersign wait <id>` prints a request's state,
and `countersign withdraw <id>` ends a pending request. `countersign
commands list` lists each top-level group with the number of commands in
it, and `countersign commands list --all` lists every command.

## Limits on requests

- Each session of a requester may have three pending requests, and each
  requester twenty. A requester's pending requests never take another
  requester's places.
- After the owner refuses a credential, no session of the same requester
  can ask for it again for 30 minutes. The refusal says when the block
  ends.
- The purpose and the session may not hold format characters, which a page
  shows as nothing or uses to reorder text, such as U+200B or U+202E. The
  refusal names the character.
- A request's public key must be able to receive a release; the server
  refuses 32 zero bytes and keys of low order.
- The server keeps each nonce until the call's timestamp is 62 seconds old,
  and at most 4,096 nonces for each requester. While a requester has
  4,096, the server refuses that requester's further calls with
  `countersign::requests::too_many_calls` until the oldest expire. Other
  requesters' calls are still answered.
- The server refuses a configuration in which two requesters share a key
  or an ID.
- A setup code works only while no passkey is enrolled. To enrol another
  passkey, restart the server.
- Every release and every resend of a release is written to the audit
  record in the same step as the release.

## Known limits

- A command built before calls were signed is refused with
  `countersign::requesters::refused`.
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
- The countersign command appends one line for each run to a usage log,
  `$XDG_STATE_HOME/countersign/usage.jsonl` or
  `~/.local/state/countersign/usage.jsonl`, which outlasts a restart of the
  server. A line holds the command's name and version, the names of the
  flags typed, the exit code and failure code, timings, which coding agent
  ran the command, and keyed hashes of the session and of the command
  line. It never holds the value of an argument. `countersign self usage`
  reads the log back.
  `COUNTERSIGN_USAGE_LOG=off` turns the log off.

## License

countersign is licensed under either the Apache License 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option.
