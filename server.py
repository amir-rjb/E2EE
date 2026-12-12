"""
Secure Messenger Lab - TCP relay server.
Educational prototype: usernames/public keys are not authenticated.
"""
import json
import socket
import threading
import time
from collections import deque

HOST = "127.0.0.1"
PORT = 5000
MAX_LINE_BYTES = 100_000
MAX_PUBLIC_MESSAGE_LENGTH = 500
RATE_LIMIT_COUNT = 5
RATE_LIMIT_SECONDS = 10

connected_users = {}  # username -> {"socket": socket, "public_key": str}
users_lock = threading.Lock()
rate_history = {}     # username -> deque of monotonic timestamps


def send_json(client_socket, message):
    data = json.dumps(message).encode("utf-8") + b"\n"
    client_socket.sendall(data)


def online_directory():
    with users_lock:
        return {
            name: data["public_key"]
            for name, data in connected_users.items()
        }


def broadcast_user_list():
    with users_lock:
        directory = {
            name: data["public_key"]
            for name, data in connected_users.items()
        }
        sockets = [data["socket"] for data in connected_users.values()]

    for sock in sockets:
        try:
            send_json(sock, {"type": "USER_LIST", "users": directory})
        except OSError:
            pass


def allow_public_message(username):
    """Allow at most RATE_LIMIT_COUNT public messages per time window."""
    now = time.monotonic()
    with users_lock:
        timestamps = rate_history.setdefault(username, deque())
        while timestamps and now - timestamps[0] >= RATE_LIMIT_SECONDS:
            timestamps.popleft()

        if len(timestamps) >= RATE_LIMIT_COUNT:
            wait_seconds = RATE_LIMIT_SECONDS - (now - timestamps[0])
            return False, max(1, int(wait_seconds + 0.99))

        timestamps.append(now)
        return True, 0


def handle_public_message(sender, message, sender_socket):
    message_length = message.get("message_length")
    encrypted_for = message.get("encrypted_for")

    if not isinstance(message_length, int) or message_length < 1:
        send_json(sender_socket, {"type": "ERROR", "message": "Invalid public message length."})
        return
    if message_length > MAX_PUBLIC_MESSAGE_LENGTH:
        send_json(sender_socket, {
            "type": "ERROR",
            "message": f"Public message is too long (max {MAX_PUBLIC_MESSAGE_LENGTH} characters)."
        })
        return
    if not isinstance(encrypted_for, dict):
        send_json(sender_socket, {"type": "ERROR", "message": "Invalid encrypted message package."})
        return

    allowed, wait_seconds = allow_public_message(sender)
    if not allowed:
        send_json(sender_socket, {
            "type": "ERROR",
            "message": f"Rate limit reached. Try again in about {wait_seconds} second(s)."
        })
        return

    # Snapshot current users. The server only selects ciphertexts; it never decrypts them.
    with users_lock:
        recipients = dict(connected_users)

    delivered = 0
    for recipient, user_data in recipients.items():
        ciphertext = encrypted_for.get(recipient)
        if not isinstance(ciphertext, str):
            continue
        try:
            send_json(user_data["socket"], {
                "type": "PUBLIC_MESSAGE",
                "sender": sender,
                "ciphertext": ciphertext
            })
            delivered += 1
        except OSError:
            pass

    send_json(sender_socket, {
        "type": "INFO",
        "message": f"Public message relayed to {delivered} online user(s)."
    })


def handle_client(client_socket, client_address):
    username = None
    reader = None
    print(f"[+] Connection from {client_address}")

    try:
        reader = client_socket.makefile("r", encoding="utf-8")
        first_line = reader.readline(MAX_LINE_BYTES + 1)
        if not first_line:
            return
        if len(first_line.encode("utf-8")) > MAX_LINE_BYTES:
            send_json(client_socket, {"type": "ERROR", "message": "Request is too large."})
            return

        registration = json.loads(first_line)
        if registration.get("type") != "REGISTER":
            send_json(client_socket, {"type": "ERROR", "message": "First message must be REGISTER."})
            return

        username = registration.get("username", "").strip()
        public_key = registration.get("public_key", "")
        if not username or len(username) > 32 or not isinstance(public_key, str) or not public_key:
            send_json(client_socket, {"type": "ERROR", "message": "A valid username and public key are required."})
            return

        with users_lock:
            # Do not silently replace another active connection using the same username.
            if username in connected_users:
                send_json(client_socket, {"type": "ERROR", "message": "That username is already online."})
                return
            connected_users[username] = {"socket": client_socket, "public_key": public_key}
            rate_history.setdefault(username, deque())

        send_json(client_socket, {"type": "INFO", "message": f"Connected as {username}."})
        broadcast_user_list()
        print(f"[+] {username} registered")

        for line in reader:
            if not line.strip():
                continue
            if len(line.encode("utf-8")) > MAX_LINE_BYTES:
                send_json(client_socket, {"type": "ERROR", "message": "Request is too large."})
                continue

            message = json.loads(line)
            message_type = message.get("type")

            if message_type == "LIST":
                send_json(client_socket, {"type": "USER_LIST", "users": online_directory()})

            elif message_type == "SEND":
                recipient = message.get("recipient")
                ciphertext = message.get("ciphertext")
                with users_lock:
                    recipient_data = connected_users.get(recipient)
                if recipient_data is None:
                    send_json(client_socket, {"type": "ERROR", "message": f"{recipient} is not online."})
                    continue
                if not isinstance(ciphertext, str):
                    send_json(client_socket, {"type": "ERROR", "message": "Invalid ciphertext."})
                    continue
                send_json(recipient_data["socket"], {
                    "type": "MESSAGE", "sender": username, "ciphertext": ciphertext
                })
                send_json(client_socket, {"type": "INFO", "message": f"Encrypted message sent to {recipient}."})

            elif message_type == "PUBLIC_SEND":
                handle_public_message(username, message, client_socket)

            else:
                send_json(client_socket, {"type": "ERROR", "message": "Unknown message type."})

    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
        print(f"[!] Client error: {error}")
    finally:
        if username:
            with users_lock:
                current = connected_users.get(username)
                if current and current["socket"] is client_socket:
                    del connected_users[username]
                # Clear rate data when this session disconnects.
                rate_history.pop(username, None)
            broadcast_user_list()
            print(f"[-] {username} disconnected")
        try:
            if reader:
                reader.close()
        except OSError:
            pass
        client_socket.close()


def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((HOST, PORT))
    server_socket.listen()
    print(f"Secure Messenger Lab listening on {HOST}:{PORT}")
    print("Educational prototype only; not for sensitive or internet-facing use.")
    try:
        while True:
            client_socket, address = server_socket.accept()
            threading.Thread(
                target=handle_client,
                args=(client_socket, address),
                daemon=True
            ).start()
    except KeyboardInterrupt:
        print("\nServer shutting down.")
    finally:
        server_socket.close()


if __name__ == "__main__":
    start_server()
