"""E2EE terminal client with private, public-room, and encrypted group chat."""
import base64
import json
import re
import socket
import threading
import uuid
from pathlib import Path
from nacl.public import PrivateKey, PublicKey, SealedBox

HOST = "127.0.0.1"
PORT = 5000
KEY_DIR = Path("keys")
MAX_MESSAGE_LENGTH = 500


def load_identity(username):
    KEY_DIR.mkdir(exist_ok=True)
    key_path = KEY_DIR / f"{username}_private.key"
    id_path = KEY_DIR / f"{username}_user_id.txt"
    if key_path.exists():
        private = PrivateKey(key_path.read_bytes())
    else:
        private = PrivateKey.generate()
        key_path.write_bytes(bytes(private))
        print(f"[+] Created private key: {key_path}")
    if id_path.exists():
        user_id = id_path.read_text(encoding="ascii").strip()
    else:
        user_id = str(uuid.uuid4())
        id_path.write_text(user_id, encoding="ascii")
        print(f"[+] Created your stable local ID: {user_id}")
    return private, user_id


def send_json(sock, message, send_lock):
    with send_lock:
        sock.sendall(json.dumps(message).encode("utf-8") + b"\n")


def decrypt(ciphertext, private):
    raw = base64.b64decode(ciphertext, validate=True)
    return SealedBox(private).decrypt(raw).decode("utf-8")


def encrypt_for_users(plaintext, users):
    packages = {}
    for uid, info in users.items():
        key = PublicKey(base64.b64decode(info["public_key"], validate=True))
        encrypted = SealedBox(key).encrypt(plaintext.encode("utf-8"))
        packages[uid] = base64.b64encode(encrypted).decode("ascii")
    return packages


def listen(reader, private, users, groups, state_lock):
    for line in reader:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            print("\n[!] Invalid JSON from server.")
            continue
        kind = msg.get("type")
        if kind in ("INFO", "ERROR"):
            print(f"\n[{kind.lower()}] {msg.get('message', '')}")
        elif kind == "YOUR_ID":
            print(f"\n[Your ID] {msg.get('user_id')}")
        elif kind == "USER_LIST":
            with state_lock:
                users.clear()
                users.update(msg.get("users", {}))
            print("\n[Online users]")
            for uid, info in msg.get("users", {}).items():
                print(f"  @{uid}  {info.get('username', '?')}")
        elif kind == "GROUP_CREATED":
            group = msg.get("group", {})
            with state_lock:
                groups[group.get("group_id")] = group
            print(f"\n[Group] {group.get('name')} — {group.get('group_id')}")
        elif kind == "GROUP_LIST":
            with state_lock:
                groups.clear()
                for group in msg.get("groups", []):
                    groups[group["group_id"]] = group
            print("\n[Your groups]")
            for gid, group in groups.items():
                print(f"  {gid} — {group.get('name')} ({len(group.get('members', []))} members)")
        elif kind in ("MESSAGE", "PUBLIC_MESSAGE", "GROUP_MESSAGE"):
            sender = msg.get("sender", "unknown")
            try:
                plaintext = decrypt(msg["ciphertext"], private)
                if kind == "GROUP_MESSAGE":
                    print(f"\n[GROUP {msg.get('group_name', msg.get('group_id'))}] {sender}: {plaintext}")
                elif kind == "PUBLIC_MESSAGE":
                    print(f"\n[PUBLIC] {sender}: {plaintext}")
                else:
                    print(f"\n[PRIVATE] {sender}: {plaintext}")
            except Exception:
                print(f"\n[!] Could not decrypt message from {sender}.")
        else:
            print(f"\n[server] Unknown event: {kind}")


def main():
    username = input("Choose username (letters, numbers, . _ -): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", username):
        print("Username must be 1-32 safe characters.")
        return
    private, user_id = load_identity(username)
    public_key = base64.b64encode(bytes(private.public_key)).decode("ascii")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    send_lock, state_lock = threading.Lock(), threading.Lock()
    users, groups = {}, {}
    try:
        sock.connect((HOST, PORT))
        reader = sock.makefile("r", encoding="utf-8")
        send_json(sock, {"type": "REGISTER", "username": username,
                         "user_id": user_id, "public_key": public_key}, send_lock)
        threading.Thread(target=listen, args=(reader, private, users, groups, state_lock),
                         daemon=True).start()
        print("\nCommands:")
        print("  /id")
        print("  /users")
        print("  /msg USER_ID MESSAGE")
        print("  /public MESSAGE")
        print("  /group-create NAME @ID1,@ID2")
        print("  /groups")
        print("  /group-send GROUP_ID MESSAGE")
        print("  /quit")
        while True:
            command = input("> ").strip()
            if command == "/quit":
                break
            if command == "/id":
                print(f"Your ID: {user_id}")
                continue
            if command == "/users":
                send_json(sock, {"type": "LIST"}, send_lock)
                continue
            if command == "/groups":
                send_json(sock, {"type": "GROUP_LIST"}, send_lock)
                continue
            if command.startswith("/msg "):
                parts = command.split(" ", 2)
                if len(parts) != 3 or not parts[2]:
                    print("Usage: /msg USER_ID MESSAGE")
                    continue
                uid, plaintext = parts[1].lstrip("@"), parts[2]
                with state_lock:
                    recipient = users.get(uid)
                if not recipient:
                    print("ID not online. Run /users.")
                    continue
                try:
                    key = PublicKey(base64.b64decode(recipient["public_key"], validate=True))
                    cipher = SealedBox(key).encrypt(plaintext.encode("utf-8"))
                    send_json(sock, {"type": "SEND", "recipient_id": uid,
                                     "ciphertext": base64.b64encode(cipher).decode("ascii")}, send_lock)
                except Exception as error:
                    print(f"Could not encrypt: {error}")
                continue
            if command.startswith("/public "):
                plaintext = command[len("/public "):].strip()
                if not plaintext or len(plaintext) > MAX_MESSAGE_LENGTH:
                    print(f"Message must contain 1-{MAX_MESSAGE_LENGTH} characters.")
                    continue
                with state_lock:
                    snapshot = dict(users)
                if not snapshot:
                    print("No online users. Run /users.")
                    continue
                try:
                    send_json(sock, {"type": "PUBLIC_SEND",
                        "encrypted_for": encrypt_for_users(plaintext, snapshot),
                        "message_length": len(plaintext)}, send_lock)
                except Exception as error:
                    print(f"Could not encrypt: {error}")
                continue
            if command.startswith("/group-create "):
                parts = command.split(" ", 2)
                if len(parts) != 3 or not parts[2]:
                    print("Usage: /group-create NAME @ID1,@ID2")
                    continue
                ids = [x.strip().lstrip("@") for x in parts[2].split(",") if x.strip()]
                send_json(sock, {"type": "GROUP_CREATE", "name": parts[1], "member_ids": ids}, send_lock)
                continue
            if command.startswith("/group-send "):
                parts = command.split(" ", 2)
                if len(parts) != 3 or not parts[2]:
                    print("Usage: /group-send GROUP_ID MESSAGE")
                    continue
                gid, plaintext = parts[1], parts[2]
                with state_lock:
                    group = groups.get(gid)
                    snapshot = {uid: users[uid] for uid in group.get("members", []) if uid in users} if group else {}
                if not group:
                    print("Group not found. Run /groups.")
                    continue
                if not snapshot:
                    print("No group members online.")
                    continue
                if len(plaintext) > MAX_MESSAGE_LENGTH:
                    print(f"Message must be at most {MAX_MESSAGE_LENGTH} characters.")
                    continue
                try:
                    send_json(sock, {"type": "GROUP_SEND", "group_id": gid,
                        "encrypted_for": encrypt_for_users(plaintext, snapshot),
                        "message_length": len(plaintext)}, send_lock)
                except Exception as error:
                    print(f"Could not encrypt: {error}")
                continue
            print("Unknown command. Use /id, /users, /groups, or /quit.")
    except ConnectionRefusedError:
        print("[!] Could not connect. Is server.py running?")
    except OSError as error:
        print(f"[!] Network error: {error}")
    finally:
        sock.close()
        print("Disconnected.")


if __name__ == "__main__":
    main()
