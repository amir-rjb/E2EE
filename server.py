"""E2EE learning relay: routes ciphertext only; never decrypts messages."""
import json, re, socket, threading, time, uuid
from collections import deque

HOST = "0.0.0.0"
PORT = 5000
MAX_LINE_BYTES = 100_000
MAX_MESSAGE_LENGTH = 500
MAX_GROUP_MEMBERS = 20
RATE_LIMIT_COUNT = 5
RATE_LIMIT_SECONDS = 10

connected_users = {}  # username -> socket, public_key, user_id
groups = {}           # group_id -> name, members, creator
lock = threading.RLock()
rate_history = {}


def send_json(sock, message):
    sock.sendall(json.dumps(message).encode("utf-8") + b"\n")


def directory():
    with lock:
        return {u["user_id"]: {"username": name, "public_key": u["public_key"]}
                for name, u in connected_users.items()}


def find_user(user_id):
    with lock:
        for name, data in connected_users.items():
            if data["user_id"] == user_id:
                return name, data
    return None, None


def broadcast_users():
    users = directory()
    with lock:
        sockets = [u["socket"] for u in connected_users.values()]
    for sock in sockets:
        try:
            send_json(sock, {"type": "USER_LIST", "users": users})
        except OSError:
            pass


def allow_message(username):
    now = time.monotonic()
    with lock:
        stamps = rate_history.setdefault(username, deque())
        while stamps and now - stamps[0] >= RATE_LIMIT_SECONDS:
            stamps.popleft()
        if len(stamps) >= RATE_LIMIT_COUNT:
            return False, max(1, int(RATE_LIMIT_SECONDS - (now - stamps[0]) + .99))
        stamps.append(now)
        return True, 0


def relay_public(username, msg, sock):
    length, packages = msg.get("message_length"), msg.get("encrypted_for")
    if not isinstance(length, int) or not 1 <= length <= MAX_MESSAGE_LENGTH or not isinstance(packages, dict):
        send_json(sock, {"type": "ERROR", "message": "Invalid public message package or length."})
        return
    allowed, wait = allow_message(username)
    if not allowed:
        send_json(sock, {"type": "ERROR", "message": f"Rate limit reached. Retry in {wait}s."})
        return
    sent = 0
    for uid, info in directory().items():
        cipher = packages.get(uid)
        _, user = find_user(uid)
        if isinstance(cipher, str) and user:
            try:
                send_json(user["socket"], {"type": "PUBLIC_MESSAGE", "sender": username, "ciphertext": cipher})
                sent += 1
            except OSError:
                pass
    send_json(sock, {"type": "INFO", "message": f"Public message relayed to {sent} online user(s)."})


def create_group(username, msg, sock):
    name, requested = msg.get("name"), msg.get("member_ids")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 40:
        send_json(sock, {"type": "ERROR", "message": "Group name must contain 1-40 characters."})
        return
    if not isinstance(requested, list) or not all(isinstance(x, str) for x in requested):
        send_json(sock, {"type": "ERROR", "message": "Invalid member ID list."})
        return
    creator = connected_users.get(username)
    if not creator:
        return
    members = set(requested)
    members.add(creator["user_id"])
    if not 2 <= len(members) <= MAX_GROUP_MEMBERS:
        send_json(sock, {"type": "ERROR", "message": f"Groups need 2-{MAX_GROUP_MEMBERS} members including you."})
        return
    online = directory()
    if members - set(online):
        send_json(sock, {"type": "ERROR", "message": "All members must be online when the group is created."})
        return
    gid = uuid.uuid4().hex[:12]
    group = {"group_id": gid, "name": name.strip(), "members": members, "creator": creator["user_id"]}
    with lock:
        groups[gid] = group
    event = {"type": "GROUP_CREATED", "group": {
        "group_id": gid, "name": group["name"], "members": sorted(members), "creator": group["creator"]}}
    for uid in members:
        _, user = find_user(uid)
        if user:
            try:
                send_json(user["socket"], event)
            except OSError:
                pass
    send_json(sock, {"type": "INFO", "message": f"Group created. ID: {gid}"})


def relay_group(username, msg, sock):
    gid, packages, length = msg.get("group_id"), msg.get("encrypted_for"), msg.get("message_length")
    if not isinstance(length, int) or not 1 <= length <= MAX_MESSAGE_LENGTH or not isinstance(packages, dict):
        send_json(sock, {"type": "ERROR", "message": "Invalid group message package or length."})
        return
    sender = connected_users.get(username)
    with lock:
        group = groups.get(gid)
        if not sender or not group or sender["user_id"] not in group["members"]:
            send_json(sock, {"type": "ERROR", "message": "Group not found or you are not a member."})
            return
        members, group_name = set(group["members"]), group["name"]
    allowed, wait = allow_message(username)
    if not allowed:
        send_json(sock, {"type": "ERROR", "message": f"Rate limit reached. Retry in {wait}s."})
        return
    sent = 0
    for uid in members:
        cipher = packages.get(uid)
        _, user = find_user(uid)
        if isinstance(cipher, str) and user:
            try:
                send_json(user["socket"], {"type": "GROUP_MESSAGE", "group_id": gid,
                    "group_name": group_name, "sender": username, "ciphertext": cipher})
                sent += 1
            except OSError:
                pass
    send_json(sock, {"type": "INFO", "message": f"Encrypted group message relayed to {sent} member(s)."})


def handle_client(sock, address):
    username = None
    reader = None
    print(f"[+] Connection from {address}")
    try:
        reader = sock.makefile("r", encoding="utf-8")
        first = reader.readline(MAX_LINE_BYTES + 1)
        if not first or len(first.encode("utf-8")) > MAX_LINE_BYTES:
            return
        reg = json.loads(first)
        if reg.get("type") != "REGISTER":
            send_json(sock, {"type": "ERROR", "message": "First message must be REGISTER."})
            return
        username, uid, pub = reg.get("username", "").strip(), reg.get("user_id", ""), reg.get("public_key", "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", username) or not re.fullmatch(r"[a-fA-F0-9-]{16,64}", uid) or not isinstance(pub, str) or not pub:
            send_json(sock, {"type": "ERROR", "message": "Invalid username, user ID, or public key."})
            return
        with lock:
            if username in connected_users or any(u["user_id"] == uid for u in connected_users.values()):
                send_json(sock, {"type": "ERROR", "message": "Username or ID is already online."})
                return
            connected_users[username] = {"socket": sock, "public_key": pub, "user_id": uid}
            rate_history.setdefault(username, deque())
        send_json(sock, {"type": "INFO", "message": f"Connected as {username}. Your ID: {uid}"})
        send_json(sock, {"type": "YOUR_ID", "user_id": uid})
        broadcast_users()
        print(f"[+] {username} ({uid}) registered")

        for line in reader:
            if not line.strip():
                continue
            if len(line.encode("utf-8")) > MAX_LINE_BYTES:
                send_json(sock, {"type": "ERROR", "message": "Request too large."})
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                send_json(sock, {"type": "ERROR", "message": "Invalid JSON."})
                continue
            kind = msg.get("type")
            if kind == "LIST":
                send_json(sock, {"type": "USER_LIST", "users": directory()})
            elif kind == "SEND":
                recipient_id, cipher = msg.get("recipient_id"), msg.get("ciphertext")
                _, recipient = find_user(recipient_id)
                if not recipient or not isinstance(cipher, str):
                    send_json(sock, {"type": "ERROR", "message": "Recipient is offline or ciphertext is invalid."})
                else:
                    send_json(recipient["socket"], {"type": "MESSAGE", "sender": username, "ciphertext": cipher})
                    send_json(sock, {"type": "INFO", "message": "Encrypted private message sent."})
            elif kind == "PUBLIC_SEND":
                relay_public(username, msg, sock)
            elif kind == "GROUP_CREATE":
                create_group(username, msg, sock)
            elif kind == "GROUP_LIST":
                user = connected_users.get(username)
                uid = user["user_id"] if user else None
                with lock:
                    result = [{"group_id": gid, "name": g["name"], "members": sorted(g["members"])}
                              for gid, g in groups.items() if uid in g["members"]]
                send_json(sock, {"type": "GROUP_LIST", "groups": result})
            elif kind == "GROUP_SEND":
                relay_group(username, msg, sock)
            else:
                send_json(sock, {"type": "ERROR", "message": "Unknown message type."})
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
        print(f"[!] Client error: {error}")
    finally:
        if username:
            with lock:
                current = connected_users.get(username)
                if current and current["socket"] is sock:
                    del connected_users[username]
                rate_history.pop(username, None)
            broadcast_users()
            print(f"[-] {username} disconnected")
        try:
            if reader:
                reader.close()
        except OSError:
            pass
        sock.close()


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"E2EE relay listening on {HOST}:{PORT}")
    print("Learning prototype only; no account authentication or key verification.")
    try:
        while True:
            client, address = server.accept()
            threading.Thread(target=handle_client, args=(client, address), daemon=True).start()
    except KeyboardInterrupt:
        print("\nServer shutting down.")
    finally:
        server.close()


if __name__ == "__main__":
    start_server()
