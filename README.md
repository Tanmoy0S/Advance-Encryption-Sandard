# AES Resume Project

This project is a pure Python implementation of the **Advanced Encryption Standard (AES)** that you can include in a resume, GitHub portfolio, or academic submission.

## Highlights

- Implements **AES-128, AES-192, and AES-256**
- Supports **ECB** and **CBC** modes
- Uses **PKCS#7 padding** for variable-length messages
- Provides a clean **command-line interface**
- Includes a built-in **self-test** using a standard AES-128 test vector
- Uses only Python's standard library

## Project Skills Demonstrated

- Cryptography fundamentals
- Secure data transformation workflows
- Object-oriented Python design
- CLI application development with `argparse`
- Binary data handling and Base64 encoding
- Testing against known-good cryptographic vectors

## Files

- `aes_cipher.py`: core AES implementation and CLI entry point

## Usage

Run the self-test:

```bash
python aes_cipher.py self-test
```

Encrypt text with AES-128 in CBC mode:

```bash
python aes_cipher.py encrypt --key "ThatsMySecretKey" --key-format utf8 --mode cbc --text "Confidential portfolio project"
```

Decrypt Base64 ciphertext:

```bash
python aes_cipher.py decrypt --key "ThatsMySecretKey" --key-format utf8 --mode cbc --text "<paste-base64-output-here>"
```

Encrypt a file and save the Base64 output:

```bash
python aes_cipher.py encrypt --key "00112233445566778899aabbccddeeff" --key-format hex --input-file input.txt --output-file encrypted.txt
```

Decrypt a saved Base64 file:

```bash
python aes_cipher.py decrypt --key "00112233445566778899aabbccddeeff" --key-format hex --input-file encrypted.txt --output-file decrypted.txt
```

## Resume Description

You can describe this project on your resume like this:

> Built a pure Python implementation of AES supporting 128/192/256-bit keys, ECB/CBC modes, PKCS#7 padding, Base64 serialization, and CLI-based file/text encryption workflows.

## Note

This project is strong for learning and showcasing algorithm knowledge. For production systems, established and reviewed libraries such as `cryptography` are still the safer choice.
