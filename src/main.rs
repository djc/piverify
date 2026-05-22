use std::{error::Error, path::PathBuf};

use anstyle::{AnsiColor, Style};
use base64::{Engine, prelude::BASE64_STANDARD};
use clap::Parser;
use rustls_pki_types::{CertificateDer, UnixTime, pem::PemObject};
use webpki::{
    ALL_VERIFICATION_ALGS, EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter,
    anchor_from_trusted_cert,
};
use x509_parser::asn1_rs::FromDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser;

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();

    let mut intermediates =
        CertificateDer::pem_file_iter(&args.intermediates)?.collect::<Result<Vec<_>, _>>()?;
    intermediates.push(CertificateDer::from_pem_file(&args.piv_intermediate)?);

    let ca = CertificateDer::from(YUBICO_ROOT_CA);
    let attestation = CertificateDer::from_pem_file(&args.attestation)?;
    EndEntityCert::try_from(&attestation)?.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        &[anchor_from_trusted_cert(&ca)?],
        &intermediates,
        UnixTime::now(),
        AnyEku,
        None,
        None,
    )?;

    let success = Style::new().fg_color(Some(AnsiColor::Green.into()));
    println!("{success}Certificate chain verified successfully.{success:#}");

    let (_, cert) = X509Certificate::from_der(attestation.as_ref())?;
    for ext in cert.extensions() {
        let oid = ext.oid.to_id_string();
        match oid.as_str() {
            "1.3.6.1.4.1.41482.3.3" => match ext.value.len() {
                3 => {
                    let v = format!("{}.{}.{}", ext.value[0], ext.value[1], ext.value[2]);
                    println!("\n  {:>16}: {v:>26}", "Firmware version");
                }
                other => return Err(format!("unexpected firmware version length: {other}").into()),
            },
            "1.3.6.1.4.1.41482.3.7" => {
                let (_, serial) = der_parser::der::parse_der_integer(ext.value)?;
                let serial = serial
                    .as_u64()
                    .map_err(|e| format!("invalid serial number: {e}"))?;
                println!("  {:>16}: {serial:>26}", "Serial number");
            }
            "1.3.6.1.4.1.41482.3.8" => print_pin_touch_policy(ext.value)?,
            "1.3.6.1.4.1.41482.3.9" => print_form_factor(ext.value)?,
            _ => {}
        }
    }

    print_ssh_public_key(&cert)?;
    Ok(())
}

#[derive(Parser)]
#[command(about = "Verify Yubikey PIV attestation certificates")]
struct Args {
    /// Path to the leaf (attested) certificate PEM file
    #[arg(long)]
    attestation: PathBuf,
    /// Path to the device attestation CA certificate PEM file
    #[arg(long)]
    piv_intermediate: PathBuf,
    /// Path to a file containing Yubico intermediate certificates, in PEM format
    #[arg(long)]
    intermediates: PathBuf,
}

struct AnyEku;

impl ExtendedKeyUsageValidator for AnyEku {
    fn validate(&self, _iter: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

fn print_pin_touch_policy(value: &[u8]) -> Result<(), Box<dyn Error>> {
    if value.len() != 2 {
        return Err(format!("unexpected pin/touch policy length: {}", value.len()).into());
    }

    let pin_policy = match value[0] {
        0x00 => "never",
        0x01 => "once",
        0x02 => "always",
        other => return Err(format!("unknown pin policy: {other:#x}").into()),
    };
    let touch_policy = match value[1] {
        0x00 => "never",
        0x01 => "always",
        0x02 => "cached",
        other => return Err(format!("unknown touch policy: {other:#x}").into()),
    };

    println!("  {:>16}: {pin_policy:>26}", "PIN policy");
    println!("  {:>16}: {touch_policy:>26}", "Touch policy");
    Ok(())
}

fn print_form_factor(value: &[u8]) -> Result<(), Box<dyn Error>> {
    if value.len() != 1 {
        return Err(format!("unexpected form factor length: {}", value.len()).into());
    }

    let (base, fips) = if value[0] >= 0x80 {
        (value[0] - 0x80, true)
    } else {
        (value[0], false)
    };

    let form_factor = match base {
        0x00 => "unknown",
        0x01 => "USB-A keychain",
        0x02 => "USB-A nano",
        0x03 => "USB-C keychain",
        0x04 => "USB-C nano",
        0x05 => "USB-C/Lightning keychain",
        other => return Err(format!("unknown form factor: {other:#x}").into()),
    };

    if fips {
        let v = format!("{form_factor} (FIPS series)");
        println!("  {:>16}: {v:>26}", "Form factor");
    } else {
        println!("  {:>16}: {form_factor:>26}", "Form factor");
    }
    Ok(())
}

fn print_ssh_public_key(cert: &X509Certificate<'_>) -> Result<(), Box<dyn Error>> {
    let spki = cert.public_key();
    let algo_oid = spki.algorithm.algorithm.to_id_string();

    let (key_type, blob) = match algo_oid.as_str() {
        // RSA
        "1.2.840.113549.1.1.1" => {
            let (_, seq) = der_parser::der::parse_der_sequence(spki.subject_public_key.as_ref())?;
            let items = seq.as_sequence().map_err(|e| format!("RSA key: {e}"))?;
            if items.len() != 2 {
                return Err("expected 2 items in RSA public key".into());
            }

            let n = items[0].as_bigint()?.to_bytes_be().1;
            let e = items[1].as_bigint()?.to_bytes_be().1;
            let mut blob = Vec::new();
            ssh_encode_string(&mut blob, b"ssh-rsa");
            ssh_encode_mpint(&mut blob, &e);
            ssh_encode_mpint(&mut blob, &n);
            ("ssh-rsa", blob)
        }
        // EC public key -- check curve from parameters
        "1.2.840.10045.2.1" => {
            let params = spki
                .algorithm
                .parameters
                .as_ref()
                .ok_or("missing EC parameters")?;
            let curve_oid = params.as_oid().map_err(|e| format!("EC curve OID: {e}"))?;
            let (key_type, curve_name) = match curve_oid.to_id_string().as_str() {
                "1.2.840.10045.3.1.7" => ("ecdsa-sha2-nistp256", "nistp256"),
                "1.3.132.0.34" => ("ecdsa-sha2-nistp384", "nistp384"),
                other => return Err(format!("unsupported EC curve: {other}").into()),
            };

            let mut blob = Vec::new();
            ssh_encode_string(&mut blob, key_type.as_bytes());
            ssh_encode_string(&mut blob, curve_name.as_bytes());
            ssh_encode_string(&mut blob, spki.subject_public_key.as_ref());
            (key_type, blob)
        }
        // Ed25519
        "1.3.101.112" => {
            let mut blob = Vec::new();
            ssh_encode_string(&mut blob, b"ssh-ed25519");
            ssh_encode_string(&mut blob, spki.subject_public_key.as_ref());
            ("ssh-ed25519", blob)
        }
        other => return Err(format!("unsupported key algorithm: {other}").into()),
    };

    let encoded = BASE64_STANDARD.encode(&blob);
    println!("\nSSH public key:\n\n{key_type} {encoded}");
    Ok(())
}

fn ssh_encode_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn ssh_encode_mpint(buf: &mut Vec<u8>, value: &[u8]) {
    // Strip leading zeros
    let stripped = match value.iter().position(|&b| b != 0) {
        Some(pos) => &value[pos..],
        None => &value[..0],
    };

    if stripped.is_empty() {
        buf.extend_from_slice(&0u32.to_be_bytes());
    } else if stripped[0] & 0x80 != 0 {
        buf.extend_from_slice(&(stripped.len() as u32 + 1).to_be_bytes());
        buf.push(0x00);
        buf.extend_from_slice(stripped);
    } else {
        buf.extend_from_slice(&(stripped.len() as u32).to_be_bytes());
        buf.extend_from_slice(stripped);
    }
}

const YUBICO_ROOT_CA: &[u8] = include_bytes!("../yubico-ca-1.der");
