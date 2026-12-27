# Commands of `countersign`

This reference is generated from the help of `countersign`. Edit the help in the tool's code, and not this file.

## `countersign`

Ask the owner to approve a credential with a passkey, and receive it

### Commands

- [`countersign request`](#countersign-request): Ask the owner for a credential, wait for the answer and print it
- [`countersign wait`](#countersign-wait): Wait until a request is no longer pending and print its state
- [`countersign withdraw`](#countersign-withdraw): End a request that is still pending
- [`countersign commands`](#countersign-commands): List countersign's commands
- [`countersign schemas`](#countersign-schemas): Show the schemas of the documents that countersign prints
- [`countersign self`](#countersign-self): Report how countersign has been used on this machine

### Arguments

- `--json`: Print the result as a JSON document. The default prints text. Works after every subcommand.
- `--fields <FIELD>`: Print only these comma-separated fields, in this order. The default prints the compact columns. Takes more than one value. Works after every subcommand.
- `--long`: Add the long columns after the compact ones. The default prints only the compact columns. Works after every subcommand.
- `--full`: With --json, print every field of every row. The default prints only the fields of the columns. Works after every subcommand.
- `--no-input`: Fail instead of asking a question. Works after every subcommand.

## `countersign request`

Ask the owner for a credential, wait for the answer and print it

### Arguments

- `--credential <NAME>`: The name of the credential to ask for. Required.
- `--purpose <WORDS>`: Why you ask, in words the owner reads on the approval page. Required.
- `--for <DURATION>`: How long the approval lasts once given, such as 30m or 2h, at most 8h. Required.
- `--session <NAME>`: The agent session that asks, which may hold three pending requests. Default: `default`.
- `--port <PORT>`: The port of the countersign server on localhost. Default: `8471`.
- `--key-file <FILE>`: The requester key file \[default: $XDG\_STATE\_HOME/countersign/requester-key\]

### Examples

Ask for the dummy credential for 2 hours and print it once approved.

```sh
countersign request --credential COUNTERSIGN_DUMMY --purpose 'Try the approval flow' --for 2h
```

### Columns

- `id`: The request's ID.
- `credential`: The credential's name.
- `value`: The credential's value. countersign prints it for the dummy credential only.

Effects: additive, not idempotent, closed-world.

## `countersign wait`

Wait until a request is no longer pending and print its state

### Arguments

- `<ID>`: The request's ID, which `request` prints in its link. Required.
- `--port <PORT>`: The port of the countersign server on localhost. Default: `8471`.
- `--key-file <FILE>`: The requester key file \[default: $XDG\_STATE\_HOME/countersign/requester-key\]

### Examples

Wait until request Hk3x9QmZt2bW7cVnR4pLsA is answered and print its state.

```sh
countersign wait Hk3x9QmZt2bW7cVnR4pLsA
```

### Columns

- `id`: The request's ID.
- `credential`: The credential's name.
- `state`: The request's state: pending, approved, denied, expired, withdrawn or completed.

Effects: read-only, closed-world.

## `countersign withdraw`

End a request that is still pending

### Arguments

- `<ID>`: The request's ID, which `request` prints in its link. Required.
- `--port <PORT>`: The port of the countersign server on localhost. Default: `8471`.
- `--key-file <FILE>`: The requester key file \[default: $XDG\_STATE\_HOME/countersign/requester-key\]

### Examples

End pending request Hk3x9QmZt2bW7cVnR4pLsA.

```sh
countersign withdraw Hk3x9QmZt2bW7cVnR4pLsA
```

### Columns

- `id`: The request's ID.
- `credential`: The credential's name.
- `state`: The request's state: pending, approved, denied, expired, withdrawn or completed.

Effects: destructive, not idempotent, closed-world.

## `countersign commands`

List countersign's commands

### Commands

- [`countersign commands list`](#countersign-commands-list): List the commands, with their arguments and examples

## `countersign commands list`

List the commands, with their arguments and examples

### Arguments

- `<PATH>`: The names of the commands below the root that lead to the branch, such as `books list`. Takes more than one value.
- `--limit <N>`: Print at most this many rows; without it, text prints at most 20. Default: `25`.
- `--all`: Print every row

### Examples

List every command.

```sh
countersign commands list
```

Print request with its arguments and examples as JSON.

```sh
countersign commands list request --json --full
```

### Columns

- `path`: The command line that runs the command, such as `shelf books list`.
- `about`: The command's one-line description, or its full description when it has no one-line description.

Effects: read-only, closed-world.

## `countersign schemas`

Show the schemas of the documents that countersign prints

### Commands

- [`countersign schemas list`](#countersign-schemas-list): List the documents that countersign prints
- [`countersign schemas show`](#countersign-schemas-show): Print the JSON Schema of one document

## `countersign schemas list`

List the documents that countersign prints

### Arguments

- `--limit <N>`: Print at most this many rows; without it, text prints at most 20. Default: `25`.
- `--all`: Print every row

### Examples

List every document that countersign prints.

```sh
countersign schemas list
```

### Columns

- `id`: The document's id, such as `shelf/books-list/v1`, which `schemas show` takes.
- `kind`: output when a command prints the document with its schema id, unwrapped when a command prints it without the envelope that holds its schema id, and file when it is a file format that users write and no command prints.
- `form`: stream when a command prints the document as a stream, one document on each line as each row arrives, and document when a command prints it once or it is a file format.
- `description`: What the document holds, in one line.

### Columns that `--long` adds

- `commands`: The command lines that print the document. It is empty for the failure document, which every command prints when it fails with --json, and for a file format.

Effects: read-only, closed-world.

Text: one line per row, `<ID>`; --fields and --long print a table.

## `countersign schemas show`

Print the JSON Schema of one document

### Arguments

- `<ID>`: The ids of the documents that `schemas list` lists, separated by spaces. Required. Takes more than one value.

### Examples

Print the JSON Schema of the document that request prints.

```sh
countersign schemas show countersign/request/v1
```

### Columns

- `id`: The document's id, such as `shelf/books-list/v1`.
- `schema`: The document's 2020-12 JSON Schema.

Effects: read-only, closed-world.

## `countersign self`

Report how countersign has been used on this machine

### Commands

- [`countersign self usage`](#countersign-self-usage): Report what the usage log shows about how countersign is used
- [`countersign self figures`](#countersign-self-figures): The figures of each command
- [`countersign self runs`](#countersign-self-runs): The runs in the usage log

## `countersign self usage`

Report what the usage log shows about how countersign is used

### Arguments

- `--since <DURATION>`: How far back to read the usage log, such as 12h, 7d or 2w. Default: `7d`.
- `--log <FILE>`: Read this usage log instead of the tool's own
- `--exclude-program <NAME>`: Leave out the runs that a program with this name marked, such as a test runner. Takes more than one value.
- `--limit <N>`: Print at most this many rows; without it, text prints at most 20. Default: `25`.
- `--all`: Print every row

### Examples

Report the findings of the last 7 days.

```sh
countersign self usage
```

Report the findings of the last day.

```sh
countersign self usage --since 1d
```

### Columns

- `finding`: What the pattern is.
- `runs`: The runs that show the pattern.
- `command`: The command path below the tool's name, such as `books show`, or the tool's name for its root command.
- `suggestion`: What the pattern suggests, or the figure that raised it.

Effects: read-only, closed-world.

## `countersign self figures`

The figures of each command

### Commands

- [`countersign self figures list`](#countersign-self-figures-list): Print the figures of each command

## `countersign self figures list`

Print the figures of each command

### Arguments

- `--since <DURATION>`: How far back to read the usage log, such as 12h, 7d or 2w. Default: `7d`.
- `--log <FILE>`: Read this usage log instead of the tool's own
- `--exclude-program <NAME>`: Leave out the runs that a program with this name marked, such as a test runner. Takes more than one value.
- `--context <LABEL>`: Keep only the runs that reported this context, such as project. Takes more than one value.
- `--limit <N>`: Print at most this many rows; without it, text prints at most 20. Default: `25`.
- `--all`: Print every row

### Examples

Print the figures of each command over the last 7 days.

```sh
countersign self figures list
```

### Columns

- `command`: The command path below the tool's name, such as `books show`, or the tool's name for its root command.
- `runs`: The runs that did not print a help page.
- `help_pages`: The runs that printed the command's help page.
- `help_before`: The help pages that each run's session read since its last run that printed no help page, summed over the runs.
- `failed`: The runs that failed.
- `p50_out_bytes`: The median of the bytes that the runs wrote to standard output, by the nearest-rank method, or null when no run printed a result.
- `p95_out_bytes`: The 95th percentile of the bytes that the runs wrote to standard output, or null when no run printed a result.

### Columns that `--long` adds

- `refused`: The runs whose command line was refused.
- `p50_ms`: The median of the runs' wall time in milliseconds, by the nearest-rank method, or null when every run printed help.
- `p95_ms`: The 95th percentile of the runs' wall time in milliseconds, or null when every run printed help.
- `cut_short`: The runs whose output a listing or stream cut short, because it showed fewer rows than its total or the output budget stopped it.
- `typed_full`: The runs that typed `--full`.
- `typed_all`: The runs that typed `--all`.
- `typed_long`: The runs that typed `--long`.

Effects: read-only, closed-world.

## `countersign self runs`

The runs in the usage log

### Commands

- [`countersign self runs list`](#countersign-self-runs-list): Print the runs, grouped by session
- [`countersign self runs export`](#countersign-self-runs-export): Print every line of the usage log

## `countersign self runs list`

Print the runs, grouped by session

### Arguments

- `--since <DURATION>`: How far back to read the usage log, such as 12h, 7d or 2w. Default: `7d`.
- `--log <FILE>`: Read this usage log instead of the tool's own
- `--exclude-program <NAME>`: Leave out the runs that a program with this name marked, such as a test runner. Takes more than one value.
- `--context <LABEL>`: Keep only the runs that reported this context, such as project. Takes more than one value.
- `--limit <N>`: Print at most this many rows; without it, text prints at most 20. Default: `25`.
- `--all`: Print every row

### Examples

Print each run of the last 7 days, grouped by session.

```sh
countersign self runs list
```

### Columns

- `session`: The run's session, numbered from 1 in the order of each session's first run in the listing's window.
- `step`: The run's place in its session, from 1.
- `command`: The command path below the tool's name, such as `books show`, or the tool's name for its root command.
- `exit`: The run's exit code, or null when the run ended before it exited.
- `code`: The code of the run's failure or refusal, such as `shelf::books::not_found`, or null when the run recorded none.
- `ms`: The run's wall time in milliseconds.
- `out_bytes`: The bytes that the run wrote to standard output, or null when the run did not reach `finish`.

### Columns that `--long` adds

- `at`: When the run ended, in RFC 3339 to the second in UTC, such as `2026-10-11T11:56:40Z`.
- `caller`: The coding agent's id, such as claude-code, person or unknown.
- `flags`: The names of the flags that the caller typed, never their values.
- `help`: Whether the run printed a help page.
- `truncated`: Whether a listing or stream cut the run's output short.
- `trace`: The id of the W3C trace that the run belongs to, as 32 lowercase hex digits.
- `run`: The run's own span id, as 16 lowercase hex digits, which its child runs name as their parent.
- `parent`: The span id of the run's caller, as 16 lowercase hex digits, or null when the run started a new trace.
- `lock_ms`: The milliseconds that the run spent waiting to take locks, or 0 when the tool reported none.
- `context`: The label of the place where the run took place, or null when the tool reported none.

Effects: read-only, closed-world.

## `countersign self runs export`

Print every line of the usage log

### Arguments

- `--after <RUN>`: Print only the records after the run with this span id, the `run` of the last record an earlier export printed
- `--log <FILE>`: Read this usage log instead of the tool's own

### Examples

Print every line of the usage log as JSON.

```sh
countersign self runs export --json
```

### Columns

- `gap`: Whether records may be missing before this one, because the run that `--after` named is no longer in the log, so the export printed every record the log holds. Only the first line of an export can be true.
- `record`: The record with every field and value that the usage log stores, including the run's span id under `run`, which `--after` takes, and the keyed hashes of the run's session and command line.

Effects: read-only, closed-world.

Output: one row per line as each arrives, and --json prints one JSON document per line.

Text: one line per row, `<RUN>  <COMMAND>  <EXIT>  [after a gap]`; --fields prints a table.
