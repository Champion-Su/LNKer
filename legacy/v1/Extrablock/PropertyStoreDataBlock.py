from io import BytesIO
from tools.fetch import fetch_ushort,fetch_uint,fetch_byte
from struct import unpack
from tools.convert import windows_time_to_unix,format_guid
from tools.fetch import sanitize_utf16_bytes
import enum
class TypedPropertyValue(object):
    def __init__(self, bytes=None, type=None, value=None):
        self.type = type
        self.value = value
        if bytes:
            self.type = fetch_ushort(BytesIO(bytes))
            padding = bytes[2:4]
            self.value = bytes[4:]
            # self.value = self.value.split(b'\x00\x00')[0]
            # if len(self.value) % 2 != 0:
            #     self.value = self.value + b'\x00'
            # self.value = self.value.decode('utf-16-le')
    def __str__(self):
        value = self.value
        if self.type == 0x1F:
            size = value[:4]
            value = value[4:].decode('utf-16-le')
        elif self.type == 0x15:
            value = unpack('<Q', value)[0]
        elif self.type == 0x13:
            value = unpack('<I', value)[0]
        elif self.type == 0x14:
            value = unpack('<q', value)[0]
        elif self.type == 0x16:
            value = unpack('<i', value)[0]
        elif self.type == 0x17:
            value = unpack('<I', value)[0]
        elif self.type == 0x48:
            value = format_guid(value)
        elif self.type == 0x40:
            stream = BytesIO(value)
            low = fetch_uint(stream)
            high = fetch_uint(stream)
            num = (high << 32) + low
            value = windows_time_to_unix(num)
        elif self.type is None or value is None:
            return 'None None'
        else:
            value = sanitize_utf16_bytes(value)
            size = value[:4]
            value = value[4:].decode('utf-16-le')
        return '%s: %s' % (hex(self.type), value)


class PropertyStoreDataBlock:
    def __init__(self, bytes=None):
        self.Size = None
        self.properties = []
        self._signature = 0xA0000009
        if bytes:
            self._parse_raw_bytes(bytes)

    def _parse_raw_bytes(self, raw_bytes: bytes):
        shell_property_index = 0
        sheet_lists = {}
        sheet_list_slot = 0
        while shell_property_index < len(raw_bytes):
            serialized_size = int.from_bytes(raw_bytes[shell_property_index:shell_property_index+4], byteorder='little')
            if serialized_size == 0 or serialized_size > len(raw_bytes):
                break
            sheet_list_bytes = raw_bytes[shell_property_index:shell_property_index + serialized_size]
            sheet_lists[sheet_list_slot] = sheet_list_bytes

            shell_property_index += serialized_size
            sheet_list_slot += 1

        for sheet_bytes in sheet_lists.values():
            sheet = PropertySheet(sheet_bytes,len(raw_bytes))
            self.properties.append(sheet)
    def get_info(self):
        info = {}
        info["properties"] = []  # Ensure it's always a list
        for sheet in self.properties:
            prefix = f"{{{sheet.guid}}}"
            suffix = "Description"
            value = str(sheet.property_names)  
            info["properties"].append({
                "prefix": prefix,
                "suffix": suffix,
                "value": value
            })
        if not info["properties"]:
            info["properties"].append({
                "prefix": "",
                "suffix": "",
                "value": "(Property store is empty)"
            })
        return info
    
    def __str__(self):
        sb = []
        if self.properties:
            sb.append("==========================================Property store data block (Format: GUID\\ID Description ==> Value)")
            prop_count = 0
            for sheet in self.properties:
                prop_count += 1
                prefix = f" {{GUID}}\\{sheet.property_names}"
                suffix = "Description"
                sb.append(f"{prefix} {suffix} ==> {sheet.guid}\n")
            if prop_count == 0:
                sb.append("(Property store is empty)\n")
        return '\n'.join(sb)

class PropertySheetTypeEnum(enum.Enum):
    Named = 0
    Numeric = 1

def extract_guid_from_shell_item(raw_bytes: bytes) -> str:
    if len(raw_bytes) != 16:
        raise ValueError("Invalid GUID bytes (must be 16 bytes)")
    data1 = unpack("<I", raw_bytes[0:4])[0]
    data2 = unpack("<H", raw_bytes[4:6])[0]
    data3 = unpack("<H", raw_bytes[6:8])[0]
    data4 = raw_bytes[8:16].hex().upper()
    return f"{data1:08x}-{data2:04x}-{data3:04x}-{data4[:4]}-{data4[4:]}"

class PropertySheet:
    def __init__(self, contents: bytes,total_size: int):

        self.property_names = dict()
        self.size = 0
        self.version = ""
        self.guid = ""
        self.property_sheet_type = PropertySheetTypeEnum.Named

        sheet_index = 0

        self.size = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
        sheet_index += 4

        serialized_version = contents[sheet_index:sheet_index+4].hex("-").upper()
        sheet_index += 4
        self.version = serialized_version
        raw_guid = contents[sheet_index:sheet_index+16]
        self.guid = extract_guid_from_shell_item(raw_guid)
        sheet_index += 16

        if self.guid == "d5cdd505-2e9c-101b-9397-08002b2cf9ae":
            self.property_sheet_type = PropertySheetTypeEnum.Named
            self._parse_named_properties(contents, sheet_index)
        else:
            self.property_sheet_type = PropertySheetTypeEnum.Numeric
            self._parse_numeric_properties(contents, sheet_index)

    def _parse_named_properties(self, contents: bytes, start_index: int):
        sheet_index = start_index
        property_values = dict()
        property_slot_number = 0

        while sheet_index < total_size:
            value_size = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
            if value_size == 0:
                break
            sheet_list_bytes = contents[sheet_index:sheet_index+value_size]
            property_values[property_slot_number] = sheet_list_bytes
            property_slot_number += 1
            sheet_index += value_size

        for prop_value in property_values.values():
            prop_index = 0
            value_size = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            name_size = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            prop_index += 1

            property_name = prop_value[prop_index:prop_index+name_size-2].decode("utf-16le")
            prop_index += name_size

            named_type = unpack("<H", prop_value[prop_index:prop_index+2])[0]
            prop_index += 2
            prop_index += 2 

            value_str = self._parse_value_by_type(named_type, prop_value, prop_index)
            self.property_names[property_name] = value_str

        terminator = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
        if terminator != 0:
            raise Exception(f"Expected terminator 0, got {terminator}")

    def _parse_numeric_properties(self, contents: bytes, start_index: int):
        sheet_index = start_index
        property_values = dict()
        property_slot_number = 0

        while sheet_index < len(contents):
            sheet_size = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
            if sheet_size == 0 or sheet_size >= len(contents):
                break
            sheet_list_bytes = contents[sheet_index:sheet_index+sheet_size]
            property_values[property_slot_number] = sheet_list_bytes
            property_slot_number += 1
            sheet_index += sheet_size

        for prop_value in property_values.values():
            prop_index = 0
            value_size = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            property_id = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            prop_index += 1
            if prop_index + 2 <= len(prop_value):
                numeric_type = unpack("<H", prop_value[prop_index:prop_index+2])[0]
                prop_index += 2
            else:
                numeric_type = 0
            prop_index += 2
            prop_index += 2

            value_str = self._parse_value_by_type(numeric_type, prop_value, prop_index)
            self.property_names[str(property_id)] = value_str

    def _parse_value_by_type(self, value_type: int, data: bytes, start_index: int) -> str:
        index = start_index
        try:
            if value_type == 0x000b:  # VT_BOOL
                bool_int = int.from_bytes(data[index:index+4], byteorder="little")
                return str(bool(bool_int))
            elif value_type == 0x0003:
                return str(int.from_bytes(data[index:index+4], byteorder="little"))
            elif value_type == 0x001f:
                uni_length = int.from_bytes(data[index:index+4], byteorder="little")
                index += 4
                if uni_length <= 0:
                    return ""
                unicode_str = data[index:index+(uni_length*2)-2].decode("utf-16le")
                return unicode_str
            elif value_type == 0x0040:  # VT_FILETIME
                filetime = int.from_bytes(data[index:index+8], byteorder="little")
                dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=filetime // 10)
                return dt.strftime("%Y-%m-%d %H:%M:%S")
            else:
                return f"Unknown type: 0x{value_type:X}"
        except Exception as e:
            return f"Parse error: {str(e)}"