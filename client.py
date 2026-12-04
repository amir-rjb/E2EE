"""
Secure Messenger Lab - local learning client.

Educational prototype only. Keep it on your own computer.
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


def load_or_create_private_key(username):
    """Load this user's private key, or create it on first run."""
    KEY_DIR.mkdir(exist_ok=True)
    key_path = KEY_DIR / f"{username}_private.key"

    if key_path.exists():
        return PrivateKey(key_path.read_bytes())

    private_key = PrivateKey.generate()
    key_path.write_bytes(bytes(private_key))
    print(f"[+] Created a private key at {key_path}")
    print("[!] Keep this file secret. Anyone who obtains it may read messages for this key.")
    return private_key


def send_json(client_socket, message, send_lock):
    """Encode a dictionary as newline-delimited JSON and send it."""
    data = json.dumps(message).encode("utf-8") + b"\n"
    with send_lock:
        client_socket.sendall(data)


def listen_for_messages(reader, private_key, user_directory, directory_lock):
    """Receive server events and decrypt messages addressed to this client."""
    sealed_box = SealedBox(private_key)

    for line in reader:
        if not line.strip():
            continue

        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            print("\n[!] Received invalid JSON from server.")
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

        elif message_type == "MESSAGE":
            sender = message.get("sender", "unknown")
            try:
                ciphertext = base64.b64decode(message["ciphertext"], validate=True)
                plaintext = sealed_box.decrypt(ciphertext).decode("utf-8")
                print(f"\n[{sender}] {plaintext}")
            except Exception:
                print(f"\n[!] Could not decrypt message from {sender}.")

        else:
            print(f"\n[server] Unknown event: {message_type}")


def main():
    username = input("Choose a username: ").strip()
    if not username:
        print("Username cannot be empty.")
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
        print("  /msg USERNAME MESSAGE  Send an encrypted message")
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
                    print("Usage: /msg USERNAME MESSAGE")
                    continue

                recipient, plaintext = parts[1], parts[2]
                with directory_lock:
                    recipient_key_text = user_directory.get(recipient)

                if recipient_key_text is None:
                    print(f"{recipient} is not in the current online-user list.")
                    continue

                try:
                    recipient_key = PublicKey(base64.b64decode(
                        recipient_key_text, validate=True
                    ))
                    ciphertext = SealedBox(recipient_key).encrypt(
                        plaintext.encode("utf-8")
                    )
                    encrypted_text = base64.b64encode(ciphertext).decode("ascii")

                    send_json(client_socket, {
                        "type": "SEND",
                        "recipient": recipient,
                        "ciphertext": encrypted_text
                    }, send_lock)
                except Exception as error:
                    print(f"Could not prepare message: {error}")
                continue

            print("Unknown command. Use /users, /msg, or /quit.")

    except ConnectionRefusedError:
        print("[!] Could not connect. Is server.py running?")
    except OSError as error:
        print(f"[!] Network error: {error}")
    finally:
        client_socket.close()
        print("Disconnected.")


if __name__ == "__main__":
    main()
