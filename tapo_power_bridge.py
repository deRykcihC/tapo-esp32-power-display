import argparse
import asyncio
import getpass
import ipaddress
import sys
import time
from pathlib import Path


WORK_DIR = Path(__file__).resolve().parent / "work"
DEPENDENCIES = WORK_DIR / "tapo-dependencies"
STATUS_FILE = WORK_DIR / "tapo-bridge-status.txt"
sys.path.insert(0, str(DEPENDENCIES))

import serial
from kasa import Discover, KasaException
from tapo import ApiClient


def report(message):
    print(message, flush=True)
    WORK_DIR.mkdir(exist_ok=True)
    STATUS_FILE.write_text(message + "\n", encoding="utf-8")


async def choose_plug(broadcast):
    found = {}

    def record_device(event):
        data = event["discovery_response"]
        details = data.get("result", data)
        if "SMART.TAPOPLUG" in details.get("device_type", ""):
            found[event["meta"]["ip"]] = details.get("device_model", "Tapo plug")

    report("Looking for Tapo plugs on your local network...")
    devices = await Discover.discover(
        target=broadcast, discovery_timeout=4, on_discovered_raw=record_device
    )
    for device in devices.values():
        await device.disconnect()

    choices = list(found.items())
    if len(choices) == 1:
        address, model = choices[0]
        print(f"Found {model} at {address}. Press Enter to use it.")
        entered = input("Plug IP address (Enter uses the one above): ").strip()
        return entered or address

    for address, model in choices:
        print(f"  {address}  {model}")
    if not choices:
        print("Automatic discovery found no Tapo plugs. Look up the plug IP in the Tapo app's Device Info.")
    return input("IP address of the Tapo plug powering your PC: ").strip()


def send_reading(port, watts):
    reading = f"{watts:.1f}"
    expected = f"OK {reading}"
    port.reset_input_buffer()
    port.write(f"{reading}\n".encode("ascii"))
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        response = port.readline().decode("ascii", errors="replace").strip()
        if response == expected:
            return True
    return False


def test_display(port_name):
    with serial.Serial(port_name, 115200, timeout=0.25, write_timeout=2) as port:
        time.sleep(2)
        for watts in (12.3, 87.6):
            if not send_reading(port, watts):
                raise RuntimeError("The ESP32 did not acknowledge the test reading.")
            print(f"ESP32 acknowledged {watts:.1f} W (test value).")


async def run_bridge(args):
    address = args.plug_ip or await choose_plug(args.broadcast)
    ipaddress.IPv4Address(address)

    print("Enter your Tapo account details here. The password stays in memory while this window runs.")
    report("Waiting for the Tapo account sign-in in the bridge terminal.")
    username = input("Tapo account email: ").strip()
    password = getpass.getpass("Tapo password: ")
    report("Connecting to the Tapo plug over the local network...")
    try:
        device = await asyncio.wait_for(ApiClient(username, password).p110(address), timeout=15)
    except Exception as error:
        message = str(error)
        if "TPAP_CREDENTIALS" in message:
            raise RuntimeError("The P110 rejected the Tapo account details.") from None
        if "TPAP_AUTH_ATTEMPTS_LIMIT" in message:
            raise RuntimeError("The P110 is temporarily locked after unsuccessful sign-in attempts.") from None
        raise RuntimeError(f"Could not connect to the P110 ({type(error).__name__}).") from None

    with serial.Serial(args.port, 115200, timeout=0.25, write_timeout=2) as port:
        await asyncio.sleep(2)
        while True:
            try:
                reading = await asyncio.wait_for(device.get_current_power(), timeout=12)
            except TimeoutError:
                report("The Tapo plug did not respond. Retrying...")
            except Exception as error:
                raise RuntimeError(f"The P110 power reading failed ({type(error).__name__}).") from None
            else:
                watts = reading.current_power
                if send_reading(port, watts):
                    report(f"Tapo: {watts:.1f} W received and acknowledged by the ESP32.")
                else:
                    report(f"Tapo read {watts:.1f} W. Waiting for the ESP32 to respond...")
            await asyncio.sleep(5)


def main():
    parser = argparse.ArgumentParser(description="Send live Tapo watts to the ESP32 over USB.")
    parser.add_argument("--port", default="COM11")
    parser.add_argument("--plug-ip", help="Use the given IPv4 address instead of discovery.")
    parser.add_argument("--broadcast", default="255.255.255.255")
    parser.add_argument("--test-display", action="store_true")
    args = parser.parse_args()

    try:
        if args.test_display:
            test_display(args.port)
        else:
            asyncio.run(run_bridge(args))
    except KeyboardInterrupt:
        report("Tapo bridge stopped.")
    except serial.SerialException:
        report(f"Could not use {args.port}. Close Arduino Serial Monitor and check the ESP32 USB cable.")
        return 1
    except (KasaException, OSError, ValueError, RuntimeError) as error:
        report(str(error) if isinstance(error, RuntimeError) else f"Tapo bridge stopped ({type(error).__name__}).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
