# vsencrypt

[![Build Status](https://github.com/vsencrypt/vsencrypt/actions/workflows/CI.yml/badge.svg)](https://github.com/vsencrypt/vsencrypt/actions/workflows/CI.yml)

A very strong encryption command line app to keep your file securely.

Supported ciphers:

- **chacha20**          256bits.
- **salsa20**           256bits.
- **aes256**            AES 256bits in CTR mode.
- **chacha20_aes256**
- **aes256_chacha20**   default cipher.
- **salsa20_aes256**
- **aes256_salsa20**

New files use the **version 2** format. The tool also decrypts **version 1**
files for backward compatibility.

## Support Platforms

- Mac OS
- Linux
- Windows

## Build

```sh
make
make test
```

## Usage

    vsencrypt [-h] [-v] [-q] [-f] [-D] -e|-d [-c cipher] -i infile [-o outfile] [-p password]

    DESCRIPTION
    Use very strong cipher to encrypt/decrypt file.

    New files use the version 2 format. The tool also decrypts version 1
    files for backward compatibility.

    The following options are available:

    -h Help.

    -v Show version.

    -q Quiet. No error output.

    -f Force override output file if already exist.

    -D Delete input file if encrypt/decrypt success.

    -e Encryption.

    -d Decryption.

    -c Encryption cipher, used in encryption mode(-e) only.
       -a is an alias for -c.

        Available ciphers:

        chacha20         256bit, faster than AES 256.
        salsa20          256bit, faster than AES 256.
        aes256           AES 256bit in CTR mode.
        aes256_chacha20  aes256 then chacha20 (default cipher).
        aes256_salsa20   aes256 then salsa20.
        chacha20_aes256  chacha20 then aes256.
        salsa20_aes256   salsa20 then aes256.

    -i <infile|infolder>  Input file or folder for encrypt/decrypt.
                          When a folder is given, all non-empty regular files are
                          processed recursively.

    -o <outfile|outfolder>  Output file (single-file mode) or output folder
                            (folder mode). In folder mode the directory tree is
                            mirrored; the folder is created if it does not exist.
                            Omit to process files in-place.

    -p Password. This is convenient but unsafe: other users can see the
       password in the process list. Omit -p and type the password at the
       prompt for normal use.

    EXAMPLES
    Encryption:
    vsencrypt -e -i foo.jpg -o foo.jpg.vse -p secret123
    vsencrypt -e -i foo.jpg      # will output as foo.jpg.vse and ask password
    vsencrypt -e -i src/ -o enc/ -p secret123  # encrypt tree src/ into enc/
    vsencrypt -e -i src/ -p secret123          # encrypt in-place inside src/

    Decryption:
    vsencrypt -d -i foo.jpg.vse -o foo.jpg -p secret123
    vsencrypt -d -i foo.jpg.vse  # will output as foo.jpg and ask password
    vsencrypt -d -i enc/ -o dec/ -p secret123  # decrypt tree enc/ into dec/
    vsencrypt -d -i enc/ -p secret123          # decrypt in-place inside enc/

## Design

### File Format

    +++++++++++++++++++++++++++++++++++++++++++++++++++++
    | version | header | encrypted data...              |
    +++++++++++++++++++++++++++++++++++++++++++++++++++++

### Version

1 byte. File format version. Current version is 0x2.
Version 0x1 is decrypt-only.

### Version 2 Header

     ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
     | version(1) | cipher(1) | kdf(1) | reserved(1) | time_cost(4)         |
     ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
     | memory_cost(4) | parallelism(4) | salt(32)                         |
     ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
     | nonce(32)                                                          |
     ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
     | tag(32)                                                            |
     ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++

- 1 byte `version` = 0x2.
- 1 byte `cipher` algorithm.
- 1 byte `kdf` = 0x1 (Argon2id).
- 1 byte `reserved` = 0x0.
- 4 bytes `time_cost` in little-endian.
- 4 bytes `memory_cost` in KiB, little-endian.
- 4 bytes `parallelism` in little-endian.
- 32 bytes `salt` for the password KDF.
- 32 bytes `nonce` for subkey and stream nonce derivation.
- 32 bytes `tag`, a keyed BLAKE2b-256 MAC.

Version 2 header total size is 112 bytes.

The tag covers the first 80 header bytes (all fields except the tag) and
the whole ciphertext. The tag field is not part of the MAC input.

### Version 1 Header (legacy)

     ++++++++++++++++++++++++++++++++++++++++++++++++++++++
     | cipher(1) |  salt(16)  |   iv(16)   |    mac(16)   |
     ++++++++++++++++++++++++++++++++++++++++++++++++++++++

- 1 byte `cipher` algorithm.
- 16 bytes `salt` for password.
- 16 bytes `iv` for encryption/decryption.
- 16 bytes `mac` (Message Authentication Code) of poly1305.

Version 1 header total size is 1(version) + 1(cipher) + 16(salt) + 16(iv) + 16(mac) = 50 bytes.

### Crypto

#### Version 2

1. **Password KDF:** Argon2id with `t=3`, `m=64 MiB`, `p=4`. The parameters
   are stored in the header. The reader checks the parameters before use.
2. **Key separation:** The Argon2id output is a 32-byte master key. The tool
   derives 32-byte subkeys with keyed BLAKE2b and a domain label:
   `vsencrypt-v2/aes-key`, `vsencrypt-v2/aes-iv`,
   `vsencrypt-v2/chacha20-key`, `vsencrypt-v2/chacha20-nonce`,
   `vsencrypt-v2/salsa20-key`, `vsencrypt-v2/salsa20-nonce`, and
   `vsencrypt-v2/mac-key`.
3. **Stream ciphers:** Each layer uses its own key and nonce. A cascade does
   not reuse a key across layers.
4. **Integrity:** Keyed BLAKE2b-256 with a 256-bit tag over the full header
   and the ciphertext. This is an encrypt-then-MAC construction.
5. **Tag check:** Constant-time compare. A modified header or ciphertext is
   rejected before decryption.
6. **Randomness:** The tool uses the operating system CSPRNG. It stops on
   failure. There is no silent zero-fill.
7. **Secrets:** Key material is zeroed after use. The tool also zeroes its
   copy of the password and overwrites the command-line argument in place.
   `ps` may already have seen the argument, so omit `-p` for normal use.

The salt and nonce are random for each file. The Argon2id salt makes the
master key unique. The stream keys are therefore unique. A 64-bit stream
nonce is safe because the key is also unique.

#### Version 1 (legacy)

Key derivation is Argon2i. Poly1305 is the MAC. The file is decrypted for
backward compatibility only.

## Security Properties

Version 2 gives these properties:

- **Confidentiality:** AES-256-CTR, ChaCha20, or Salsa20 with unique keys.
- **Integrity and authenticity:** A 256-bit keyed BLAKE2b-256 tag over the
  full header and the ciphertext.
- **Header protection:** Changes to the version, cipher, KDF parameters,
  salt, or nonce are detected.
- **Key separation:** The cipher layers and the MAC use different subkeys.
- **Password check:** A wrong password fails the tag check. The file reveals
  only pass or fail for each guess.
- **Staged output:** The tool writes to a temporary file, flushes and syncs
  it, then renames it after success. On POSIX the rename replaces the target
  atomically.

Known limitations:

- The password is the main limit. A weak password gives weak protection.
- `-p` puts the password in the process list and shell history.
- The cascade modes are for defense-in-depth. They do not raise the security
  level above one 256-bit cipher.
- Version 2 rejects Argon2 settings above 256 MiB or 16 passes. This bounds
  the resources that an untrusted file can request.

## Post-Quantum Resistance Analysis

A quantum computer threatens cryptography in two ways.

1. **Shor's algorithm** breaks RSA, ECDSA, ECDH, and finite-field DH. It needs
   public-key cryptography.
2. **Grover's algorithm** gives a quadratic speedup for key search and
   preimage search. It halves the effective key size.

### Shor: no target in this design

`vsencrypt` uses no public-key cryptography. There is no key exchange and no
signature. Shor's algorithm has no target. The tool needs no migration to
ML-KEM or ML-DSA for its current password-based file format.

If a future version adds encryption to a recipient public key, use a hybrid
scheme. Combine X25519 with ML-KEM-768 (FIPS 203) for key establishment, and
use ML-DSA (FIPS 204) for signatures. A hybrid scheme keeps classical security
if one component fails.

### Grover: effective security levels

| Component | Key or tag size | Classical level | Post-quantum level |
|---|---|---|---|
| AES-256-CTR | 256-bit key | 256-bit | about 128-bit |
| ChaCha20 (20 rounds) | 256-bit key | 256-bit | about 128-bit |
| Salsa20 (20 rounds) | 256-bit key | 256-bit | about 128-bit |
| BLAKE2b-256 MAC (version 2) | 256-bit key, 256-bit tag | 256-bit | about 128-bit |
| Poly1305 MAC (version 1) | 128-bit tag | about 106-bit | about 106-bit (no local Grover speedup) |
| Argon2id | password based | password entropy | password entropy, with a square-root speedup |

**Confidentiality:** Version 2 keeps about 128-bit post-quantum security. This
meets the common 128-bit target. Grover needs about 2^128 sequential
evaluations to search a 256-bit key. A real quantum computer also needs deep
and error-corrected circuits. The practical advantage is smaller than the
formula suggests.

**Integrity:** The version 2 tag is 256 bits and keyed with a 256-bit subkey.
This gives about 128-bit post-quantum integrity. Version 1 uses a 128-bit
Poly1305 tag. The Poly1305 `r` value is clamped to 106 bits, so its forgery
bound is about 2^106, not 2^128. This is a classical bound. An attacker cannot
evaluate the tag without the key, so Grover does not give a local forgery
speedup. Forgery needs the victim to verify a modified file. Do not use
version 1 for new files.

**Cascade modes:** `aes256_chacha20` and the other cascades do not raise the
post-quantum level. The strongest layer sets the level. A cascade gives
defense-in-depth if one cipher breaks completely. It also costs speed.

**Password:** The password is the practical limit. A 256-bit key derived from
a password gives at most the entropy of the password. Grover turns an `H`-bit
password into about `2^(H/2)` iterations. Each iteration must run the
memory-hard Argon2id function. The memory cost limits parallel quantum search
in practice. For a conservative margin, use a passphrase with about 128 bits
of entropy, such as 10 Diceware words.

**Harvest now, decrypt later:** An attacker can record encrypted files today and
attack the password later. This risk applies to weak passwords. It does not
apply to the symmetric primitives, because 256-bit keys keep their margin.
Use a strong passphrase for long-term secrecy.

### Summary

| Question | Answer |
|---|---|
| Is version 2 post-quantum safe for confidentiality? | Yes, about 128-bit. |
| Is version 2 post-quantum safe for integrity? | Yes, about 128-bit. |
| Does it need a post-quantum public-key algorithm? | No. It uses no public-key cryptography. |
| What is the weakest part? | The password and the Argon2id passphrase entropy. |
| Are the cascade modes stronger against a quantum computer? | No. They add defense-in-depth only. |

## Static Check

clang setup for static analysis

```sh
export C_INCLUDE_PATH=`pwd`/src:`pwd`/src/argon2/include:`pwd`/src/argon2/src/blake2
```

## License

MIT. see [LICENSE.txt](LICENSE.txt)

## References

* [serpent](https://www.cl.cam.ac.uk/~rja14/serpent.html)
* [salsa20](https://cr.yp.to/salsa20.html)
* [chacha20](https://cr.yp.to/chacha.html)
* [argon2](https://github.com/P-H-C/phc-winner-argon2)
* [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106)
* [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
* [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
