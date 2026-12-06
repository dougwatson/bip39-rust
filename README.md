# bip39

Rust port of [dougwatson/bip39](https://github.com/dougwatson/bip39).

Disclaimer: Not recommended for long term cold wallet accounts, and must be run on a secure computer. If you do need to use this software on a device that will be connected to the internet, you should move to a new wallet later for cold storage.

## What it does

Two command line tools:

- `bip39` — enter the first 3–4 letters of each word of a 24 word recovery phrase, plus an optional passphrase, and get back the Bitcoin address at `m/44'/0'/0'/0/0` in three formats:
  - legacy (P2PKH)
  - SegWit (P2SH nested SegWit)
  - native SegWit (P2WPKH)
- `xpub` — enter an extended key (xpub, ypub, zpub, or the private forms) and get back the legacy and native SegWit addresses of that key. See [docs/README_LEDGER.md](docs/README_LEDGER.md) for background on how Ledger maps address types to xpubs.

All three addresses from `bip39` are encodings of the same BIP-44 key. Wallets such as Ledger derive SegWit accounts from other paths (`m/49'/...`, `m/84'/...`), so only the legacy address will match what those wallets show.

## Usage

```
cargo run --release --bin bip39
cargo run --release --bin xpub
cargo test
```

Both tools read from standard input and never write the recovery phrase to disk. The process exits with a non-zero status when the input is rejected.

## Security points to consider

The ideal way to run this is on a computer that will never be connected to the internet. Build it first (`cargo build --release` needs the network to fetch dependencies), then take the machine offline before running it.

Keep in mind:
Once a file has been written to disk even one time, it could possibly be recovered again with specialized software.
So avoid writing the recovery phrase to disk. That includes shell history: type the phrase at the prompt instead of piping it in from a command.

Also be aware that if screen capturing software is running on the computer, it could read these values. Know the history of the device you are working on.
