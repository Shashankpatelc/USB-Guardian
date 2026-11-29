
import pyudev


class USBDetector:

    def __init__(self):
        self.context = pyudev.Context()

    def get_connected_devices(self):
        devices = []

        for device in self.context.list_devices(
            subsystem="block",
            DEVTYPE="disk"
        ):
            if device.get("ID_BUS") != "usb":
                continue

            info = {
                "device_node": device.device_node,
                "vendor_id": device.get("ID_VENDOR_ID"),
                "product_id": device.get("ID_MODEL_ID"),
                "manufacturer": device.get("ID_VENDOR"),
                "product": device.get("ID_MODEL"),
                "serial": device.get("ID_SERIAL_SHORT"),
                "bus": device.get("ID_BUS"),
            }

            devices.append(info)

        return devices


if __name__ == "__main__":

    detector = USBDetector()
    devices = detector.get_connected_devices()

    if not devices:
        print("No USB storage devices detected.")

    for index, device in enumerate(devices, start=1):
        print(f"\nUSB Storage Device {index}")
        print("-" * 35)

        for key, value in device.items():
            print(f"{key}: {value}")
