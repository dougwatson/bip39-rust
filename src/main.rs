use std::io::{self, BufRead};
use std::process::ExitCode;

use bip39::{Language, Mnemonic};
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, CompressedPublicKey, Network};

/// Expands a word prefix (at least 3 characters) to the single BIP-39 word it
/// identifies. A prefix that is itself a word wins over longer matches.
fn complete_word(partial_word: &str) -> Result<&'static str, String> {
    let partial_word = partial_word.to_lowercase();
    if partial_word.len() < 3 {
        return Err("partial word must be at least 3 characters".into());
    }

    let matching_words: Vec<&'static str> = Language::English
        .word_list()
        .iter()
        .copied()
        .filter(|word| word.starts_with(&partial_word))
        .collect();

    match matching_words.as_slice() {
        [] => Err("partial word not found".into()),
        [word] => Ok(word),
        words => {
            if let Some(word) = words.iter().find(|word| **word == partial_word) {
                return Ok(word);
            }
            println!(
                "Ambiguous partial word: {:?}. Possible matches: [{}]",
                partial_word,
                words.join(" ")
            );
            Err("ambiguous partial word".into())
        }
    }
}

struct Addresses {
    legacy: Address,
    nested_segwit: Address,
    native_segwit: Address,
}

/// Derives the key at m/44'/0'/0'/0/0 and encodes it in the three address formats.
fn derive_addresses(mnemonic: &Mnemonic, passphrase: &str) -> Result<Addresses, String> {
    // Like the Go original, the passphrase is used as typed (no NFKD normalization).
    let seed = mnemonic.to_seed_normalized(passphrase);

    let secp = Secp256k1::new();
    let master_key = Xpriv::new_master(Network::Bitcoin, &seed)
        .map_err(|err| format!("Error generating master key: {err}"))?;

    // BIP-44 derivation path levels
    let levels = [
        ChildNumber::Hardened { index: 44 },
        ChildNumber::Hardened { index: 0 },
        ChildNumber::Hardened { index: 0 },
        ChildNumber::Normal { index: 0 },
        ChildNumber::Normal { index: 0 },
    ];
    let key = master_key
        .derive_priv(&secp, &levels)
        .map_err(|err| format!("Error deriving child key: {err}"))?;

    let pub_key = CompressedPublicKey(key.private_key.public_key(&secp));

    Ok(Addresses {
        legacy: Address::p2pkh(pub_key, Network::Bitcoin),
        nested_segwit: Address::p2shwpkh(&pub_key, Network::Bitcoin),
        native_segwit: Address::p2wpkh(&pub_key, Network::Bitcoin),
    })
}

fn read_line(input: &mut impl BufRead) -> String {
    let mut line = String::new();
    // A read error or EOF is treated as an empty line, as in the Go original.
    let _ = input.read_line(&mut line);
    line.trim().to_string()
}

fn run() -> Result<(), String> {
    let mut reader = io::stdin().lock();

    println!("Enter the first 4 letters of each of your 24 BIP-39 recovery words (separated by spaces):");
    let partial_mnemonic = read_line(&mut reader);

    let partial_words: Vec<&str> = partial_mnemonic.split(' ').collect();
    if partial_words.len() != 24 {
        return Err("Invalid input. Please enter exactly 24 sets of 4 characters.".into());
    }

    let full_words = partial_words
        .iter()
        .map(|partial_word| complete_word(partial_word))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("Error completing word: {err}"))?;

    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &full_words.join(" "))
        .map_err(|_| "Invalid mnemonic. Please enter a valid set of 24 BIP-39 word prefixes.")?;

    println!("Enter your passphrase (leave empty for none):");
    let passphrase = read_line(&mut reader);

    let addresses = derive_addresses(&mnemonic, &passphrase)?;
    println!("Bitcoin public wallet legacy address: {}", addresses.legacy);
    println!(
        "Bitcoin public wallet SegWit (P2SH nested SegWit) address: {}",
        addresses.nested_segwit
    );
    println!(
        "Bitcoin public wallet segwit native (P2WPKH) address: {}",
        addresses.native_segwit
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_unique_prefix() {
        assert_eq!(complete_word("aban"), Ok("abandon"));
        assert_eq!(complete_word("ZOO"), Ok("zoo"));
    }

    #[test]
    fn exact_word_wins_over_longer_matches() {
        // "art" is also a prefix of "artefact", "artist", "artwork".
        assert_eq!(complete_word("art"), Ok("art"));
    }

    #[test]
    fn rejects_short_unknown_and_ambiguous_prefixes() {
        assert_eq!(
            complete_word("ab"),
            Err("partial word must be at least 3 characters".to_string())
        );
        assert_eq!(complete_word("zzzz"), Err("partial word not found".to_string()));
        assert_eq!(complete_word("aba"), Ok("abandon"));
        assert_eq!(complete_word("abs"), Err("ambiguous partial word".to_string()));
    }

    #[test]
    fn derives_known_addresses() {
        let phrase = format!("{}art", "abandon ".repeat(23));
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &phrase).unwrap();
        let addresses = derive_addresses(&mnemonic, "").unwrap();
        assert_eq!(addresses.legacy.to_string(), "1KBdbBJRVYffWHWWZ1moECfdVBSEnDpLHi");
        assert_eq!(addresses.nested_segwit.to_string(), "3EeAWLnFaWxTupS1ePVbCgwmYkR6yZTCr8");
        assert_eq!(addresses.native_segwit.to_string(), "bc1qca600p6lwp84dzvrwxmyyjmwda3j34l6dk2t4z");
    }
}
