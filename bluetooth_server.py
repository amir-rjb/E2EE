#!/usr/bin/env python3
"""Expose the E2EE learning relay over Bluetooth Classic RFCOMM on Linux.

Requires BlueZ and PyBluez. This reuses server.handle_client so Bluetooth and
Wi-Fi clients share the same registration, user directory, and message protocol.
"""
import threading

try:
    import bluetooth
except ImportError as exc:
    raise SystemExit(
        "PyBluez is missing. On Ubuntu install it with: "
        "sudo apt install bluez python3-bluez"
    ) from exc

import server
from server import handle_client

SERVICE_UUID = "bb4f6c30-5b7a-4a1f-9f7d-2f4d2c10e2ee"
SERVICE_NAME = "E2EE Messenger"


def main():
    # Keep TCP and RFCOMM listeners in one process so both transports share
    # connected_users, groups, and the same relay state.
    threading.Thread(target=server.start_server, daemon=True).start()

    listener = bluetooth.BluetoothSocket(bluetooth.RFCOMM)
    listener.bind(("", bluetooth.PORT_ANY))
    listener.listen(5)

    bluetooth.advertise_service(
        listener,
        SERVICE_NAME,
        service_id=SERVICE_UUID,
        service_classes=[SERVICE_UUID, bluetooth.SERIAL_PORT_CLASS],
        profiles=[bluetooth.SERIAL_PORT_PROFILE],
    )

    print("TCP relay is also starting on 0.0.0.0:5000.")
    print(f"{SERVICE_NAME} Bluetooth RFCOMM service is ready.")
    print(f"Local Bluetooth address: {bluetooth.read_local_bdaddr()}")
    print("Pair your Android phone with this laptop, then connect from the app.")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            client, address = listener.accept()
            print(f"[Bluetooth] Connection from {address}")
            threading.Thread(
                target=handle_client,
                args=(client, address),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\nStopping Bluetooth relay.")
    finally:
        try:
            bluetooth.stop_advertising(listener)
        except Exception:
            pass
        listener.close()


if __name__ == "__main__":
    main()
