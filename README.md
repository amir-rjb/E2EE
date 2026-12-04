# Secure Messenger Lab

A small, local-only learning project demonstrating TCP sockets and basic public-key message encryption with PyNaCl `SealedBox`.

## Important safety note

This is an educational prototype, **not a production-ready secure messenger**. It has no real user authentication, no verification of public-key ownership, no sender authentication/signatures, no replay protection, and no TLS. Do not expose it to the internet or use it for sensitive messages.

## Requirements

- Python 3.8+
- PyNaCl

## Setup (Ubuntu)

```bash
cd secure_messenger_lab
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Run

Terminal 1 - start the server:

```bash
python server.py
```

Terminal 2 - start the first client:

```bash
python client.py
```

Choose username `amir`.

Terminal 3 - start another client:

```bash
python client.py
```

Choose username `ali`.

From either client:

```text
/users
/msg ali Hello Ali, this is a secret message.
```

Use `/quit` to exit.

## How it works

1. Each client creates or loads its own private key and derives a public key.
2. The client registers its username and public key with the server.
3. The sender encrypts the message locally with the recipient's public key using `SealedBox`.
4. The server forwards the ciphertext without decrypting it.
5. The recipient decrypts it locally with their private key.

`SealedBox` provides recipient confidentiality and ciphertext integrity, but it does not prove who sent a message. The server also trusts the public keys clients provide, so this prototype does not protect against a malicious server substituting keys.

Private keys are stored in the local `keys/` directory. Protect these files.
