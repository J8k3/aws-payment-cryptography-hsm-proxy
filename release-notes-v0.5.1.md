# apc-hsm-proxy v0.5.1

A maintenance release. No proxy behaviour changes; the binary is now signed.

## Signed release binary

The `apc-proxy` binary attached to this release carries a GitHub artifact attestation: signed SLSA build provenance, issued through Sigstore by the release workflow that built it, and recorded in Sigstore's public transparency log. Check a download before running it:

```bash
gh attestation verify apc-proxy -R J8k3/aws-payment-cryptography-hsm-proxy
```

It succeeds only if the file's digest matches a binary built by this repository's release workflow.

## Dependencies

The minor-and-patch dependency group, including the AWS SDK crates (`aws-sdk-paymentcryptography` 1.119.0, `aws-sdk-paymentcryptographydata` 1.117.0, `aws-config` 1.11.0), `aws-lc-rs` 1.19.0, `rustls` 0.23.46, `tokio` 1.54.1 and `clap` 4.6.7.

## CI and workflows

- Newer clippy (`map_unwrap_or`) rejected two test expressions in `tests/proptest_live.rs`; rewritten with the same result. This was what blocked the dependency update.
- Workflow tokens are read-only by default. Only the job that publishes a release gets `contents: write`, plus the three permissions artifact attestation needs.
- `Cargo.toml` drops the `homepage` key that only repeated `repository`.

## Documentation

The README no longer describes the extension work behind the `VendorModule` seam as a separately licensed add-on. The seam itself is unchanged and fully documented.
