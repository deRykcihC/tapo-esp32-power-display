import argparse
import getpass
import hashlib
import ipaddress
import json
import sys
import time
from pathlib import Path


WORK = Path(__file__).resolve().parent / "work"
sys.path.insert(0, str(WORK / "tapo-dependencies"))

import serial


def report(message):
    print(message, flush=True)
    WORK.mkdir(exist_ok=True)
    (WORK / "tapo-standalone-status.txt").write_text(message + "\n", encoding="utf-8")


def serial_lines(port, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = port.readline().decode("utf-8", errors="replace").strip()
        if line:
            yield line


def get_settings(default_address):
    report("Waiting for local Wi-Fi and Tapo details.")
    ssid = input("Wi-Fi name (SSID, 2.4 GHz): ")
    wifi_password = getpass.getpass("Wi-Fi password: ")
    tapo_password = getpass.getpass("Tapo app account password: ")
    prompt = f"Tapo plug IP (Enter for {default_address}): " if default_address else "Tapo plug IP: "
    address = input(prompt).strip() or default_address
    if not 0 < len(ssid.encode()) <= 32 or len(wifi_password.encode()) > 64 or not tapo_password:
        raise ValueError("Check the Wi-Fi name and passwords and run setup again.")

    return {
        "ssid": ssid,
        "wifi": wifi_password,
        "tapo": hashlib.sha1(tapo_password.encode()).hexdigest(),
        "ip": str(ipaddress.IPv4Address(address)),
    }


def configure(args):
    with serial.Serial(args.port, 115200, timeout=0.25, write_timeout=2) as port:
        time.sleep(2)
        port.write(b"STATUS\n")
        for line in serial_lines(port, 8):
            if line == "TAPO_STANDALONE_READY":
                break
            if line.startswith("ERROR: Cryptography"):
                raise RuntimeError(line)
        else:
            raise RuntimeError("The standalone sketch did not respond on the USB port.")

        if args.check:
            report("Standalone ESP32 sketch passed its self-test and is ready for Wi-Fi setup.")
            return

        if not args.verify_live:
            settings = get_settings(args.plug_ip)
            payload = json.dumps(settings, ensure_ascii=False).encode() + b"\n"
            report("Testing the ESP32's direct connection to the Tapo plug.")
            port.write(payload)
            del settings, payload

        for line in serial_lines(port, 40):
            if line.startswith("LIVE "):
                report(line)
                return
            if line.startswith("ERROR:"):
                raise RuntimeError(line)
        raise RuntimeError("The ESP32 did not report a live reading before setup timed out.")


def main():
    parser = argparse.ArgumentParser(description="Set up direct ESP32 readings from the Tapo P110.")
    parser.add_argument("--port", default="COM11")
    parser.add_argument("--plug-ip", help="Pre-fill the Tapo plug's IPv4 address.")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check", action="store_true", help="Check the sketch before Wi-Fi setup.")
    checks.add_argument("--verify-live", action="store_true", help="Listen for a live read from an already configured board.")
    args = parser.parse_args()
    try:
        configure(args)
    except (RuntimeError, ValueError) as error:
        report(str(error))
        return 1
    except serial.SerialException:
        report(f"Could not open {args.port}. Close the old Tapo bridge and Arduino Serial Monitor.")
        return 1
    except KeyboardInterrupt:
        report("Setup stopped.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
