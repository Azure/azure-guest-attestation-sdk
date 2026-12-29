# azure-tpm

Platform-agnostic TPM 2.0 command interface for Azure guest virtual machines.

This crate provides a platform-agnostic TPM 2.0 interface including:

- **Device access** (`device`): Platform-agnostic TPM device communication (Linux `/dev/tpmrm0`, Windows TBS, in-process reference TPM)
- **Commands** (`commands`): High-level TPM command implementations via `TpmCommandExt`
- **PCRs** (`pcr`): PCR indices, banks and selections
- **Wire messages** (`wire`): PCR reads, session policies, quotes and primary object creation
- **Types** (`types`): TPM 2.0 data structures and marshaling/unmarshaling
- **Helpers** (`helpers`): Internal utilities for command building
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
`wire::session::PolicyPcrCommand`, `wire::attestation::QuoteCommand` and
`wire::object::CreatePrimaryCommand` use the same selection type for different
purposes. See the [migration table](../../CHANGELOG.md#unreleased) for old imports.

## License

MIT
