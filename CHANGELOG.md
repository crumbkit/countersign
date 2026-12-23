# Changelog

## Unreleased

- The countersign server runs on localhost with one dummy credential held in
  memory. The owner enrols a passkey with a single-use setup code and
  approves or refuses each request on a page at `http://localhost:<port>`.
- `countersign request` asks for the dummy credential, prints the approval
  link and prints the value once the owner approves, after decrypting it
  with a key that only the command holds. `countersign wait` prints a
  request's state, and `countersign withdraw` ends a pending request.
