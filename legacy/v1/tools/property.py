import enum
from struct import unpack
import datetime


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
    def __init__(self, contents: bytes):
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
        if serialized_version != "31-53-50-53":
            raise Exception(f"Version mismatch! {serialized_version} != 31-53-50-53")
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

        while sheet_index < len(contents):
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
            numeric_type = unpack("<H", prop_value[prop_index:prop_index+2])[0]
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
            elif value_type == 0x0003:  # VT_I4
                return str(int.from_bytes(data[index:index+4], byteorder="little"))
            elif value_type == 0x001f:  # VT_LPWSTR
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