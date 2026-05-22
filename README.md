# piverify: CLI tool to verify Yubikey PIV attestations

Verifies that a Yubikey PIV attestation certificate is valid (chains up to the Yubikey signing root) and extracts the public key in OpenSSH format.

```
Verify Yubikey PIV attestation certificates

Usage: piverify --attestation <ATTESTATION> --piv-intermediate <PIV_INTERMEDIATE> --intermediates <INTERMEDIATES>

Options:
      --attestation <ATTESTATION>
          Path to the leaf (attested) certificate PEM file
      --piv-intermediate <PIV_INTERMEDIATE>
          Path to the device attestation CA certificate PEM file
      --intermediates <INTERMEDIATES>
          Path to a file containing Yubico intermediate certificates, in PEM format
  -h, --help
          Print help
```
