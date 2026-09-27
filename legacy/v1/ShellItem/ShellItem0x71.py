import struct
from typing import List
import re
from tools.guid import GetFolderNameFromGuid
class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ExtensionBlocks = []

    def __str__(self):
        return ""

class IExtensionBlock:
    def __init__(self):
        self.Signature = 0

class PropertyStore:
    def __init__(self, prop_bytes):
        self.Sheets = []
        pass

    def __str__(self):
        result = []
        for sheet in self.Sheets:
            for key, value in sheet.PropertyNames.items():
                result.append(f"{key}: {value}")
        return '\n'.join(result)

class ShellBagZipContents:
    def __init__(self, raw_bytes):
        self.FriendlyName = ""
        self.Value = ""

class Utils:
    @staticmethod
    def ExtractGuidFromShellItem(raw_bytes):
        return '-'.join([
            raw_bytes[:4].hex(),
            raw_bytes[4:6].hex(),
            raw_bytes[6:8].hex(),
            raw_bytes[8:10].hex(),
            raw_bytes[10:].hex()
        ])

    @staticmethod
    def GetExtensionBlockFromBytes(signature, bytes_data):
        block = IExtensionBlock()
        block.Signature = signature
        return block

class ShellItem0X71(ShellBag):
    def __init__(self, raw_bytes):
        super().__init__()
        self.FriendlyName = "GUID: Control panel"
        self.ExtensionBlocks = []
        self.PropertyStore = None
        index = 2

        index += 2
        index += 10

        data_sig = struct.unpack('<I', raw_bytes[6:10])[0]

        if data_sig == 0xbeebee00:
            self.ProcessPropertyViewDefault(raw_bytes)
            return

        if raw_bytes[2] == 0x4d:
            index -= 10

        if len(raw_bytes) == 0x16:
            index = 4

        raw_guid_1 = raw_bytes[index:index + 16]
        index += 16

        raw_guid = Utils.ExtractGuidFromShellItem(raw_guid_1)
        folder_name = GetFolderNameFromGuid(raw_guid)
        self.Value = folder_name

        if len(raw_bytes) > 32:
            index = 0x1e
            signature_1 = struct.unpack('<I', raw_bytes[index + 4:index + 8])[0]
            block_1 = Utils.GetExtensionBlockFromBytes(signature_1, raw_bytes[index:])
            self.ExtensionBlocks.append(block_1)

    def ProcessPropertyViewDefault(self, raw_bytes):
        self.FriendlyName = "Variable: Users property view"
        index = 10

        shell_property_sheet_list_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        index += 2

        identifier_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        index += 2

        identifier_data = raw_bytes[index:index + identifier_size]
        index += identifier_size

        if shell_property_sheet_list_size > 0:
            prop_bytes = raw_bytes[index:index + shell_property_sheet_list_size]
            self.PropertyStore = PropertyStore(prop_bytes)

            p = [sheet for sheet in self.PropertyStore.Sheets if '32' in sheet.PropertyNames]
            if p:
                prop_bytes_str = '-'.join([f'{byte:02x}' for byte in prop_bytes])
                regex = r'([0-9A-F]{2})-00-EF-BE'
                matches = re.finditer(regex, prop_bytes_str, re.IGNORECASE)
                ext_offsets = []
                for match in matches:
                    ext_offsets.append(match.start())

                for ext_offset in ext_offsets:
                    binary_offset = ext_offset // 3 - 4
                    ex_size = struct.unpack('<h', prop_bytes[binary_offset:binary_offset + 2])[0]
                    ex_bytes = prop_bytes[binary_offset:binary_offset + ex_size]
                    signature_1 = struct.unpack('<I', ex_bytes[4:8])[0]
                    block_1 = Utils.GetExtensionBlockFromBytes(signature_1, ex_bytes)
                    self.ExtensionBlocks.append(block_1)
        else:
            if raw_bytes[0x28] == 0x2f or (raw_bytes[0x24] == 0x4e and raw_bytes[0x26] == 0x2f and raw_bytes[0x28] == 0x41):
                zip_obj = ShellBagZipContents(raw_bytes)
                self.FriendlyName = zip_obj.FriendlyName
                self.Value = zip_obj.Value
                return

        index += shell_property_sheet_list_size
        index += 2

        raw_guid = Utils.ExtractGuidFromShellItem(raw_bytes[index:index + 16])
        index += 16

        raw_guid = Utils.ExtractGuidFromShellItem(raw_bytes[index:index + 16])
        index += 16

        name = GetFolderNameFromGuid(raw_guid)
        self.Value = name

        ext_block_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        if ext_block_size > 0:
            while ext_block_size > 0:
                ext_bytes = raw_bytes[index:index + ext_block_size]
                index += ext_block_size
                signature_1 = struct.unpack('<I', ext_bytes[4:8])[0]
                block_1 = Utils.GetExtensionBlockFromBytes(signature_1, ext_bytes)
                self.ExtensionBlocks.append(block_1)
                ext_block_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]

        terminator = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        if terminator > 0:
            raise Exception(f"Expected terminator of 0, but got {terminator}")

        value_string = next((sheet.PropertyNames.get('10') for sheet in self.PropertyStore.Sheets if '10' in sheet.PropertyNames), None)
        if value_string is None:
            names_list = []
            for sheet in self.PropertyStore.Sheets:
                for value in sheet.PropertyNames.values():
                    names_list.append(value)
            value_string = "::".join(names_list)

        if value_string == "":
            value_string = "No Property sheet value found"

        self.Value = value_string

    def __str__(self):
        result = []
        if self.PropertyStore and self.PropertyStore.Sheets:
            result.append("Property Sheets")
            result.append(str(self.PropertyStore))
        result.append(super().__str__())
        return '\n'.join(result)