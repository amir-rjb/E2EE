"""
Secure Messenger Lab - client with private and public E2EE chat.
"""
import base64
import json
import socket
import threading
from pathlib import Path

from nacl.public import PrivateKey, PublicKey, SealedBox

HOST = "127.0.0.1"
PORT = 5000
KEY_DIR = Path("keys")
MAX_PUBLIC_MESSAGE_LENGTH = 500


def load_or_create_private_key(username):
    KEY_DIR.mkdir(exist_ok=True)
    key_path = KEY_DIR / f"{username}_private.key"
    if key_path.exists():
        return PrivateKey(key_path.read_bytes())

    private_key = PrivateKey.generate()
    key_path.write_bytes(bytes(private_key))
    print(f"[+] Created private key: {key_path}")
    print("[!] Keep this file secret. Do not upload your keys folder to GitHub.")
    return private_key


def send_json(client_socket, message, send_lock):
    data = json.dumps(message).encode("utf-8") + b"\n"
    with send_lock:
        client_socket.sendall(data)


def listen_for_messages(reader, private_key, user_directory, directory_lock):
    sealed_box = SealedBox(private_key)

    for line in reader:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            print("\n[!] Invalid JSON received from server.")
            continue

        message_type = message.get("type")
        if message_type == "INFO":
            print(f"\n[server] {message.get('message', '')}")
        elif message_type == "ERROR":
            print(f"\n[error] {message.get('message', '')}")
        elif message_type == "USER_LIST":
            users = message.get("users", {})
            with directory_lock:
                user_directory.clear()
                user_directory.update(users)
            print("\n[server] Online users: " + ", ".join(users.keys()))
        elif message_type in ("MESSAGE", "PUBLIC_MESSAGE"):
            sender = message.get("sender", "unknown")
            try:
                ciphertext = base64.b64decode(message["ciphertext"], validate=True)
                plaintext = sealed_box.decrypt(ciphertext).decode("utf-8")
                if message_type == "PUBLIC_MESSAGE":
                    print(f"\n[PUBLIC] {sender}: {plaintext}")
                else:
                    print(f"\n[PRIVATE] {sender}: {plaintext}")
            except Exception:
                print(f"\n[!] Could not decrypt message from {sender}.")
        else:
            print(f"\n[server] Unknown event: {message_type}")


def encrypt_for_online_users(plaintext, user_directory):
    """Encrypt separately for each online user's public key, including our own."""
    encrypted_for = {}
    for username, public_key_text in user_directory.items():
        public_key_bytes = base64.b64decode(public_key_text, validate=True)
        public_key = PublicKey(public_key_bytes)
        ciphertext = SealedBox(public_key).encrypt(plaintext.encode("utf-8"))
        encrypted_for[username] = base64.b64encode(ciphertext).decode("ascii")
    return encrypted_for


def main():
    username = input("Choose a username: ").strip()
    if not username or len(username) > 32:
        print("Username must contain 1 to 32 characters.")
        return

    private_key = load_or_create_private_key(username)
    public_key_text = base64.b64encode(bytes(private_key.public_key)).decode("ascii")

    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    send_lock = threading.Lock()
    directory_lock = threading.Lock()
    user_directory = {}

    try:
        client_socket.connect((HOST, PORT))
        reader = client_socket.makefile("r", encoding="utf-8")
        send_json(client_socket, {
            "type": "REGISTER",
            "username": username,
            "public_key": public_key_text
        }, send_lock)

        listener = threading.Thread(
            target=listen_for_messages,
            args=(reader, private_key, user_directory, directory_lock),
            daemon=True
        )
        listener.start()

        print("\nCommands:")
        print("  /users                 Show online users")
        print("  /msg USER MESSAGE      Send a private encrypted message")
        print("  /public MESSAGE        Send an E2EE public-room message")
        print("  /quit                  Exit")

        while True:
            command = input("> ").strip()
            if command == "/quit":
                break

            if command == "/users":
                send_json(client_socket, {"type": "LIST"}, send_lock)
                continue

            if command.startswith("/msg "):
                parts = command.split(" ", 2)
                if len(parts) != 3 or not parts[2]:
                    print("Usage: /msg USER MESSAGE")
                    continue
                recipient, plaintext = parts[1], parts[2]
                with directory_lock:
                    recipient_key_text = user_directory.get(recipient)
                if recipient_key_text is None:
                    print(f"{recipient} is not in the current online-user list.")
                    continue
                try:
                    recipient_key = PublicKey(base64.b64decode(recipient_key_text, validate=True))
                    ciphertext = SealedBox(recipient_key).encrypt(plaintext.encode("utf-8"))
                    send_json(client_socket, {
                        "type": "SEND",
                        "recipient": recipient,
                        "ciphertext": base64.b64encode(ciphertext).decode("ascii")
                    }, send_lock)
                except Exception as error:
                    print(f"Could not prepare private message: {error}")
                continue

            if command.startswith("/public "):
                plaintext = command[len("/public "):].strip()
                if not plaintext:
                    print("Public message cannot be empty.")
                    continue
                if len(plaintext) > MAX_PUBLIC_MESSAGE_LENGTH:
                    print(f"Public message must be at most {MAX_PUBLIC_MESSAGE_LENGTH} characters.")
                    continue

                with directory_lock:
                    directory_snapshot = dict(user_directory)
                if not directory_snapshot:
                    print("No online-user directory yet. Try /users.")
                    continue
                try:
                    encrypted_for = encrypt_for_online_users(plaintext, directory_snapshot)
                    send_json(client_socket, {
                        "type": "PUBLIC_SEND",
                        "encrypted_for": encrypted_for,
                        "message_length": len(plaintext)
                    }, send_lock)
                except Exception as error:
                    print(f"Could not encrypt public message: {error}")
                continue

            print("Unknown command. Use /users, /msg, /public, or /quit.")

    except ConnectionRefusedError:
        print("[!] Could not connect. Is server.py running?")
    except OSError as error:
        print(f"[!] Network error: {error}")
    finally:
        client_socket.close()
        print("Disconnected.")


if __name__ == "__main__":
    main()
