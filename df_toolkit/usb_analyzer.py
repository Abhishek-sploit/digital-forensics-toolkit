import struct
import datetime

try:
    from Registry import Registry
except ImportError:
    Registry = None


class USBAnalyzer:
    def __init__(self, system_hive: str, ntuser_hive: str | None = None):
        """
        :param system_hive: path to SYSTEM hive file
        :param ntuser_hive: path to NTUSER.DAT hive file (optional)
        """
        self.system_hive = system_hive
        self.ntuser_hive = ntuser_hive
        self.usb_devices = []

    def analyze(self) -> list:
        if Registry is None:
            raise ImportError("USB analysis requires the python-registry library. Install it with: pip install python-registry")

        system = Registry.Registry(self.system_hive)

        control_set = "CurrentControlSet"
        try:
            current_set = system.open("Select").value("Current").value()
            control_set = f"ControlSet{int(current_set):03d}"
        except (
            Registry.RegistryKeyNotFoundException,
            Registry.RegistryValueNotFoundException,
            ValueError,
            TypeError,
        ):
            pass

        try:
            usbstor_key = system.open(f"{control_set}\\Enum\\USBSTOR")
        except Registry.RegistryKeyNotFoundException:
            print("USBSTOR key not found; no USB devices.")
            return []

        for device in usbstor_key.subkeys():
            for instance in device.subkeys():
                info = self._parse_device_instance(device.name(), instance)
                if info:
                    self.usb_devices.append(info)

        # If NTUSER.DAT provided, extract mount points
        if self.ntuser_hive:
            ntuser = Registry.Registry(self.ntuser_hive)
            self._extract_mountpoints(ntuser)

        return self.usb_devices

    def _parse_device_instance(self, device_name: str, instance_key):
        try:
            try:
                properties = instance_key.subkey("Properties")
            except Registry.RegistryKeyNotFoundException:
                properties = None
            first_install = None
            last_arrival = None

            if properties:
                for prop in properties.subkeys():
                    try:
                        if prop.name() == "0064":
                            data = prop.value("(default)").value()
                            first_install = self._parse_filetime(data)
                        elif prop.name() == "0066":
                            data = prop.value("(default)").value()
                            last_arrival = self._parse_filetime(data)
                    except Registry.RegistryValueNotFoundException:
                        continue

            try:
                serial = instance_key.value("SerialNumber").value()
            except Registry.RegistryValueNotFoundException:
                serial = "N/A"

            return {
                "device_name": device_name,
                "instance_id": instance_key.name(),
                "serial_number": serial,
                "first_install_time": first_install.isoformat() if first_install else None,
                "last_arrival_time": last_arrival.isoformat() if last_arrival else None,
                "mount_points": []
            }
        except Exception as e:
            print(f"Error parsing {device_name}\\{instance_key.name()}: {e}")
            return None

    def _parse_filetime(self, data: bytes) -> datetime.datetime | None:
        if len(data) >= 8:
            timestamp = struct.unpack("<Q", data[:8])[0]
            from .utils import windows_timestamp_to_datetime
            return windows_timestamp_to_datetime(timestamp)
        return None

    def _extract_mountpoints(self, ntuser_registry):
        try:
            mp_key = ntuser_registry.open(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2"
            )
        except Registry.RegistryKeyNotFoundException:
            return

        for cp in mp_key.subkeys():
            volume_name = cp.name()
            if "USBSTOR" in volume_name:  # heuristic
                for device in self.usb_devices:
                    device["mount_points"].append(volume_name)