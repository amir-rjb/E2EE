"""
Secure Messenger Lab - local learning server.

IMPORTANT:
- Binds only to 127.0.0.1.
- Educational prototype, NOT production software.
- Does not authenticate usernames or verify public-key ownership.
"""
import json
import socket
import threading

HOST = "127.0.0.1"
PORT = 5000

# username -> {"socket": client_socket, "public_key": public_key_text}
connected_users = {}
users_lock = threading.Lock()


def send_json(client_socket, message):
    """Send one JSON message, followed by a newline."""
    data = json.dumps(message).encode("utf-8") + b"\n"
    client_socket.sendall(data)


def broadcast_user_list():
    """Send the current public-key directory to every connected client."""
    with users_lock:
        directory = {
            username: user_data["public_key"]
            for username, user_data in connected_users.items()
        }
        sockets = [user_data["socket"] for user_data in connected_users.values()]

    message = {"type": "USER_LIST", "users": directory}
    for client_socket in sockets:
        try:
            send_json(client_socket, message)
        except OSError:
            # A disconnected client will be removed by its handler.
            pass


def handle_client(client_socket, client_address):
    """Handle one connected client until it disconnects."""
    username = None
    print(f"[+] Connection from {client_address}")

    try:
        reader = client_socket.makefile("r", encoding="utf-8")
        first_line = reader.readline()
        if not first_line:
            return

        registration = json.loads(first_line)
        if registration.get("type") != "REGISTER":
            send_json(client_socket, {
                "type": "ERROR",
                "message": "First message must be REGISTER."
            })
            return

        username = registration.get("username", "").strip()
        public_key = registration.get("public_key", "")
        if not username or not public_key:
            send_json(client_socket, {
                "type": "ERROR",
                "message": "Username and public key are required."
            })
            return

        # Learning weakness: the server trusts the supplied username/key.
        with users_lock:
            connected_users[username] = {
                "socket": client_socket,
                "public_key": public_key
            }

        send_json(client_socket, {
            "type": "INFO",
            "message": f"Connected as {username}."
        })
        broadcast_user_list()
        print(f"[+] {username} registered")

        for line in reader:
            if not line.strip():
                continue

            message = json.loads(line)
            message_type = message.get("type")

            if message_type == "LIST":
                with users_lock:
                    directory = {
                        name: data["public_key"]
                        for name, data in connected_users.items()
                    }
                send_json(client_socket, {
                    "type": "USER_LIST",
                    "users": directory
                })

            elif message_type == "SEND":
                recipient = message.get("recipient")
                encrypted_text = message.get("ciphertext")

                with users_lock:
                    recipient_data = connected_users.get(recipient)

                if recipient_data is None:
                    send_json(client_socket, {
                        "type": "ERROR",
                        "message": f"{recipient} is not online."
                    })
                    continue

                # The server forwards ciphertext without decrypting it.
                send_json(recipient_data["socket"], {
                    "type": "MESSAGE",
                    "sender": username,
                    "ciphertext": encrypted_text
                })
                send_json(client_socket, {
                    "type": "INFO",
                    "message": f"Encrypted message sent to {recipient}."
                })

            else:
                send_json(client_socket, {
                    "type": "ERROR",
                    "message": "Unknown message type."
                })

    except (OSError, json.JSONDecodeError) as error:
        print(f"[!] Client error: {error}")

    finally:
        if username:
            with users_lock:
                current_user = connected_users.get(username)
                # Avoid removing a newer connection with the same username.
                if current_user and current_user["socket"] is client_socket:
                    del connected_users[username]

            broadcast_user_list()
            print(f"[-] {username} disconnected")

        client_socket.close()


def start_server():
    """Start the TCP server on the local computer only."""
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((HOST, PORT))
    server_socket.listen()

    print(f"Secure Messenger Lab server listening on {HOST}:{PORT}")
    print("This is a local learning prototype, not production software.")

    try:
        while True:
            client_socket, client_address = server_socket.accept()
            client_thread = threading.Thread(
                target=handle_client,
                args=(client_socket, client_address),
                daemon=True
            )
            client_thread.start()

    except KeyboardInterrupt:
        print("\nServer is shutting down.")
    finally:
        server_socket.close()


if __name__ == "__main__":
    start_server()
