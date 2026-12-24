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
  than `http://localhost:<port>/r/<id>`.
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
