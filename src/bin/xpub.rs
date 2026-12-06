use std::io::{self, BufRead};
use std::process::ExitCode;

use bitcoin::base58;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{Address, CompressedPublicKey, Network};

/// Length of a serialized BIP-32 extended key, without the base58 checksum.
const EXTENDED_KEY_LEN: usize = 78;

/// Extracts the public key from a base58 extended key. As in the Go original,
/// the version bytes are not checked, so xpub/ypub/zpub (and the private
/// xprv/yprv/zprv forms) are all accepted.
fn public_key_from_extended_key(extended_key: &str) -> Result<CompressedPublicKey, String> {
    let data = base58::decode_check(extended_key).map_err(|err| err.to_string())?;
    if data.len() != EXTENDED_KEY_LEN {
        return Err("the provided serialized extended key length is invalid".into());
    }

    // version (4) || depth (1) || parent fingerprint (4) || child number (4)
    // || chain code (32) || key data (33)
    let key_data = &data[45..];
    let public_key = if key_data[0] == 0x00 {
        let secret_key = SecretKey::from_slice(&key_data[1..]).map_err(|err| err.to_string())?;
        PublicKey::from_secret_key(&Secp256k1::new(), &secret_key)
    } else {
        PublicKey::from_slice(key_data).map_err(|err| err.to_string())?
    };
    Ok(CompressedPublicKey(public_key))
}

fn main() -> ExitCode {
    println!("Enter the xpub value followed by newline:");
    let mut xpub = String::new();
    let _ = io::stdin().lock().read_line(&mut xpub);
    let xpub = xpub.trim();

    eprintln!("len(xpub): {}", xpub.len());
    println!("xpub:[{xpub}]");

    let key = match public_key_from_extended_key(xpub) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("Error parsing extended key: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Generate the legacy address
    println!("Legacy Address: {}", Address::p2pkh(key, Network::Bitcoin));

    // Generate the SegWit address
    println!("SegWit Address: {}", Address::p2wpkh(&key, Network::Bitcoin));

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP-32 test vector 1, chain m.
    const XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

    #[test]
    fn public_and_private_forms_give_the_same_key() {
        let from_xpub = public_key_from_extended_key(XPUB).unwrap();
        let from_xprv = public_key_from_extended_key(XPRV).unwrap();
        assert_eq!(from_xpub, from_xprv);
        assert_eq!(
            from_xpub.to_string(),
            "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"
        );
        assert_eq!(
            Address::p2pkh(from_xpub, Network::Bitcoin).to_string(),
            "15mKKb2eos1hWa6tisdPwwDC1a5J1y9nma"
        );
    }

    #[test]
    fn rejects_bad_checksum_and_garbage() {
        let mut corrupted = XPUB.to_string();
        corrupted.pop();
        corrupted.push('9');
        assert!(public_key_from_extended_key(&corrupted).is_err());
        assert!(public_key_from_extended_key("").is_err());
        assert!(public_key_from_extended_key("not an xpub").is_err());
    }
}
