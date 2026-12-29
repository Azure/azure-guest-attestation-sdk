# azure-tpm

Platform-agnostic TPM 2.0 command interface for Azure guest virtual machines.

This crate provides a platform-agnostic TPM 2.0 interface including:

- **Device access** (`device`): Platform-agnostic TPM device communication (Linux `/dev/tpmrm0`, Windows TBS, in-process reference TPM)
- **Commands** (`commands`): High-level TPM command implementations via `TpmCommandExt`
- **PCRs** (`pcr`): PCR indices, banks and selections
- **Wire messages** (`wire`): Command framing, PCR reads, session policies, quotes and primary object creation
- **Types** (`types`): TPM 2.0 data structures and marshaling/unmarshaling
- **Errors** (`error`): TPM errors and response-code classification
- **Helpers** (`helpers`): Compatibility error extraction and diagnostic formatting
- **Event log** (`event_log`): TCG event log parsing

## Crypto backend

`rustcrypto` is the default. `native` retains the existing platform backend;
`symcrypt` selects SymCrypt for event-log hashes, PCR-policy hashing, and
session entropy. Select SymCrypt with `--no-default-features --features symcrypt`;
combining it with another backend is a compile error.
See [native library setup and deployment](../../doc/symcrypt.md).

## Architecture

```text
┌─────────────────────────────────────────┐
│         TpmCommandExt Trait             │
│  (create_primary, sign, quote, etc.)    │
└─────────────────┬───────────────────────┘
                  │
┌─────────────────▼───────────────────────┐
│           RawTpm Trait                  │
│        (transmit_raw bytes)             │
└─────────────────┬───────────────────────┘
                  │
┌─────────────────▼───────────────────────┐
│    Platform TPM Driver / vTPM / Ref     │
└─────────────────────────────────────────┘
```

## Usage

```rust,no_run
use azure_tpm::{Tpm, TpmCommandExt};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tpm = Tpm::open()?;
    let pcrs = tpm.read_pcrs_sha256(&[0, 1, 2, 7])?;
    for (index, digest) in &pcrs {
        println!("PCR{index}: {}", hex::encode(digest));
    }
    Ok(())
}
```

### Working with TPM bytes

Use `TpmCommandExt` for device operations. To encode just one PCR read
without opening a device, pass a `pcr::SelectionList` to `wire::pcr`:

```rust
use azure_tpm::{pcr, wire};

let selection = pcr::SelectionList::from_pcrs(&[0, 7]);
let request = wire::pcr::ReadCommand::new(selection).to_bytes();
```

`wire::pcr::ReadResponse::from_bytes` decodes a single response, which may
contain only part of the selection. Use `read_pcrs_sha256` for the full read.

For one typed request/response exchange, use `TpmCommandExt::execute`:

```rust
use azure_tpm::{pcr, wire, RawTpm, TpmCommandExt};

fn read_once(tpm: &impl RawTpm) -> std::io::Result<wire::pcr::ReadResponse> {
    let selection = pcr::SelectionList::from_pcrs(&[0, 7]);
    tpm.execute(&wire::pcr::ReadCommand::new(selection))
}
```

`wire::Command` associates the command code and response type with a request.
`execute` sends its bytes through `RawTpm`, checks the outer response once, then
decodes the owned response. All supported commands use this path, including
the request types still defined in `types`.
`wire::frame::Response` checks the declared length and TPM success status, not
response tags, session authentication or command-specific fields. Standalone
`from_bytes` decoders keep their existing errors and length tolerance.

Requests that use authorization store it directly as borrowed data:

```rust
use azure_tpm::{types, wire::frame, RawTpm, TpmCommandExt};

fn unseal_once(tpm: &impl RawTpm, handle: u32, auth: &[u8]) -> std::io::Result<Vec<u8>> {
    let passwords = [auth];
    let command = types::UnsealCommand::new(handle)
        .with_authorization(frame::Authorization::Passwords(&passwords));
    Ok(tpm.execute(&command)?.parameters.out_data.0)
}
```

Constructors omit authorization; even an empty password must be supplied
explicitly with `Passwords(&[&[]])`. Use `Sessions(entries)` for existing
sessions. The consuming builder returns the same request type, not an adapter,
and does not own or manage the underlying TPM session. Keep borrowed password
and session-entry arrays alive until execution finishes.

`wire::session::PolicyPcrCommand`, `wire::attestation::QuoteCommand` and
`wire::object::CreatePrimaryCommand` use the same selection type for different
purposes. See the [migration table](../../CHANGELOG.md#unreleased) for old imports.

For other low-level commands, `wire::frame::Command` encodes the common TPM
framing. Handles and authorization are separate inputs:

```rust
use azure_tpm::{types::TpmCommandCode, wire::frame};

let command = frame::Command::new(TpmCommandCode::ReadPublic, &[0x8100_0003], None)
    .to_bytes(|_| {});
```

Use `Some(frame::Authorization::Passwords(&[&[]]))` for one empty password,
or `Some(frame::Authorization::Sessions(entries))` for existing sessions.
`None` omits the authorization area, even when a command operand is itself
a policy-session handle. The encoder does not manage sessions and only supports
empty nonces in existing-session entries.

## License

MIT
