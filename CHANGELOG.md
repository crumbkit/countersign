# Changelog

## Unreleased

- The countersign server runs on localhost with one dummy credential held in
  memory. The owner enrols a passkey with a single-use setup code and
  approves or refuses each request on a page at `http://localhost:<port>`.
- `countersign request` asks for the dummy credential, prints the approval
  link and prints the value once the owner approves, after decrypting it
  with a key that only the command holds. `countersign wait` prints a
  request's state, and `countersign withdraw` ends a pending request.
- The command signs each call with HMAC-SHA256 under the requester key,
  with a nonce and the time, and never sends the key. The server refuses a
  call with a wrong MAC, a time more than 60 seconds off or a nonce it has
  seen, and signs every answer to a signed call. The command reads nothing
  from an answer without the right MAC and reports that the server on the
  port did not write the key file. It also refuses an approval link other
  than `http://localhost:<port>/r/<id>`. A command built before this change
  is refused with `countersign::requesters::refused`.
- The server keeps each call's nonce until the call's timestamp is 62
  seconds old, and at most 4,096 nonces for each requester. While a
  requester has 4,096, the server answers that requester's calls with
  `countersign::requests::too_many_calls`; other requesters are answered as
  usual. The refusal of a replayed call carries its MAC.
- `App::new` refuses a configuration in which two requesters share a key
  or an ID.
- The hash and HMAC state derived from the requester key is cleared from
  memory when it is dropped.
- A refusal blocks the credential for every session of the requester for
  30 minutes, and the refusal says when the block ends.
- The limit of twenty pending requests counts each requester separately,
  with the code `countersign::requests::requester_full`.
- The purpose and the session refuse format characters with
  `countersign::requests::hidden_text`, whose sentence names the character.
- The server refuses a request whose public key cannot receive a release.
- A setup code works only while no passkey is enrolled, and is otherwise
  refused with `countersign::passkeys::already_enrolled`.
- Each release and each resend writes an audit entry in the same step.
- When the store cannot tell whether it kept an approval or a release, the
  server reads again and answers from what the store kept, or answers
  `countersign::store::unknown`, which the command treats as still waiting.
  A release is sent after such a write only when the request is still
  approved and the audit holds the send's entry.
- The approval page shows the session that the agent claims, and keeps the
  whole request on screen when an approval is refused while the request
  still waits, or when its result is not known yet, which offers only
  Reload. A refusal because the request no longer waits reloads the page to
  show its state, and any other refusal shows the server's reason under the
  Approve button.
- At a terminal that allows colour, a failure other than a usage error
  prints its `error:` label in bold red, and each command under `Next:` is
  bold. Text through a pipe and `--json` output stay the same.
