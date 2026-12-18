# E2EE — Secure Messenger Learning Project

Python TCP messenger using PyNaCl SealedBox. The relay forwards ciphertext and does not decrypt message content.

## Features
- Stable local user ID (UUID), saved with the user's private key.
- Private E2EE messages addressed by user ID.
- Encrypted public-room messages, encrypted separately for each online user.
- Create groups by selecting online user IDs.
- Encrypted group messages, separately encrypted for each online group member.
- Rate limit: 5 public/group messages per 10 seconds per connected username.
- Message length limit: 500 characters.

## Install
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run
Start the relay:
```bash
python server.py
```
Then run one client per user:
```bash
python client.py
```

For another computer on your LAN, change HOST in client.py to the laptop's LAN IP. The server binds to 0.0.0.0 (all IPv4 interfaces), so restrict access with your firewall and do not expose it directly to the internet.

## Commands
| Command | Purpose |
|---|---|
| /id | Show your stable user ID |
| /users | List online users and IDs |
| /msg USER_ID MESSAGE | Send a private encrypted message |
| /public MESSAGE | Send an encrypted public-room message |
| /group-create NAME @ID1,@ID2 | Create a group; you are added automatically |
| /groups | List your groups |
| /group-send GROUP_ID MESSAGE | Send an encrypted group message |
| /quit | Disconnect |

Example:
1. Each person starts client.py.
2. Run /users and copy the other members' IDs.
3. Create a group: /group-create study @FRIEND_ID.
4. Run /groups to see the group ID.
5. Send: /group-send GROUP_ID hello everyone.

## Group encryption
Each sender encrypts the plaintext separately for every online group member using that member's public key. The relay receives a map of user ID to ciphertext and forwards each member only their own ciphertext. This is per-recipient encryption, not a shared group-key protocol.

## Current limitations
- The UUID and private key are local files in keys/. Back up this directory securely to retain the identity.
- Connected users and groups are held in memory. Groups disappear when the server restarts, and all members must be online at group creation.
- There is no account authentication or proof that a public key belongs to a claimed ID. A client can impersonate an ID when that ID is not already connected.
- No invitations, roles, member removal, offline delivery, persistent group storage, or message history.
- SealedBox provides recipient confidentiality, not sender authentication. There are no signatures, forward secrecy, replay protection, authenticated public-key directory, or TLS.
- The relay can see IDs, usernames, public keys, ciphertext sizes, timing, and online state.

This is an educational prototype, not a production messenger. Do not use it for sensitive messages or expose it directly to the public internet.

## Android companion

The native Android client is maintained separately at [amir-rjb/E2EE-Android](https://github.com/amir-rjb/E2EE-Android). It uses the same libsodium SealedBox format and JSON-lines relay protocol.

### Connect Android to this laptop over Bluetooth (Linux)

1. Install BlueZ and PyBluez: `sudo apt install bluez python3-bluez`.
2. Pair the Android phone with the laptop in Bluetooth settings.
3. Stop any already-running `server.py` process, then from this repository folder run `sudo python3 bluetooth_server.py`. This starts both the TCP listener and the Bluetooth listener in one process; do not start a second `server.py` alongside it.
4. In the Android app, enter the laptop Bluetooth MAC address and choose **Connect to Linux laptop over Bluetooth**.
5. The phone then registers in this same relay directory; private, public-room, and group messages use the Bluetooth connection.

The RFCOMM bridge reuses `handle_client`, so Wi-Fi and Bluetooth clients share the same relay logic. The Android app also supports Wi-Fi TCP on port 5000. Bluetooth is only a transport: the message content is still encrypted by the sending client before it reaches the relay.

Physical-device testing is still required for Android Bluetooth compatibility.
