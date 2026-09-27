class ShellBag:
    def __init__(self):
        self.DriveLetter = ""
        self.FriendlyName = ""
        self.Value = ""
        self.ExtensionBlocks = []

class IExtensionBlock:
    pass

class ShellItem0X01(ShellBag):
    def __init__(self, raw_bytes):
        super().__init__()
        self.DriveLetter = ""
        self.FriendlyName = "Control Panel Category"
        self.ExtensionBlocks = []

        if len(raw_bytes) > 9 and raw_bytes[8] == 0x3A and raw_bytes[9] == 0x00:
            self.FriendlyName = "Hyper-V storage volume"
            self.DriveLetter = raw_bytes[0x6:0x6 + 4].decode('utf-16-le').replace('\x00', '')
            self.Value = raw_bytes[0x32:].decode('utf-16-le').replace('\x00', '')
            return

        if len(raw_bytes) >= 8:
            special_data_sig = int.from_bytes(raw_bytes[4:8], byteorder='little')
        else:
            special_data_sig = 0

        if special_data_sig != 0x39de2184:
            self.Value = raw_bytes[14:].decode('utf-16-le').replace('\x00', '')
            return

        if len(raw_bytes) > 8:
            category_id = raw_bytes[8]
            category_mapping = {
                0x00: "All Control Panel Items",
                0x01: "Appearance and Personalization",
                0x02: "Hardware and Sound",
                0x03: "Network and Internet",
                0x04: "Sound, Speech and Audio Devices",
                0x05: "System and Security",
                0x06: "Clock, Language, and Region",
                0x07: "Ease of Access",
                0x08: "Programs",
                0x09: "User Accounts",
                0x10: "Security Center",
                0x11: "Mobile PC"
            }
            self.Value = category_mapping.get(category_id, f"Unknown category! Category ID: {category_id}")