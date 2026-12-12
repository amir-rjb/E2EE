# Secure Messenger Lab — Public E2EE Chat

Educational Python TCP messenger using PyNaCl `SealedBox`.

## Features
- Private E2EE messages: sender encrypts for the recipient's public key.
- Public-room E2EE messages: client encrypts the same plaintext separately for every online user's public key. The relay forwards only the ciphertext intended for each recipient.
- Server-side public-chat rate limit: 5 messages per 10 seconds per connected username.
- Public message maximum: 500 characters.
- Duplicate active usernames are rejected.

## Install
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
Terminal 1:
```bash
python server.py
```
Terminal 2 and 3 (one per user):
```bash
python client.py
```

Commands:
- `/users`
- `/msg USERNAME private message`
- `/public message for everyone`
- `/quit`

## Public E2EE flow
1. Each client obtains the current online users' public keys from the server.
2. The sender encrypts the public message locally once per online recipient, including itself.
3. The client sends a map of recipient -> ciphertext to the server.
4. The server forwards each recipient only their own ciphertext.
5. Each client decrypts locally using its private key.

The plaintext is never sent to the server. The server sees usernames, public keys, ciphertext, message lengths, timing, and delivery metadata.

## Rate limit
The server allows at most 5 public messages in a rolling 10-second window per connected username. This is a server-side limit, not just a client-side UI check.

## Important security limitations
This is a learning prototype, not a production messenger:
- The server does not authenticate users or verify that a public key belongs to a username.
- Sender names are not cryptographically signed; a malicious client can spoof them.
- The public-key directory is not authenticated, so a malicious server could substitute keys.
- `SealedBox` provides recipient confidentiality but not sender authentication.
- No forward secrecy, replay protection, TLS, persistence, or offline delivery.
- The server can omit recipients or selectively drop messages.
- The public room includes users who are online when the sender's directory snapshot is taken. A user joining later cannot decrypt old messages.

Do not use this prototype for sensitive messages or expose it directly to the public internet.
