from struct import pack, unpack
from datetime import datetime
import codecs
DEFAULT_ENCODING = 'cp1251'


# Byte Reading Function Groups (Using Different Naming Conventions)
def fetch_byte(buffer):
    remaining = len(buffer.getvalue()) - buffer.tell()
    if remaining < 1:  
        return None  
    return unpack('<B', buffer.read(1))[0]


def fetch_ushort(buffer):
    remaining = len(buffer.getvalue()) - buffer.tell()
    if remaining < 2: 
        return None 
    return unpack('<H', buffer.read(2))[0]


def fetch_uint(buffer):
    remaining = len(buffer.getvalue()) - buffer.tell()
    if remaining < 4:  
        return None 
    return unpack('<I', buffer.read(4))[0]


def fetch_qword(buffer):
    remaining = len(buffer.getvalue()) - buffer.tell()
    if remaining < 8:
        return None  
    return unpack('<Q', buffer.read(8))[0]


# Unicode String Processing (Modify Variable Names and Implementation Methods)
def fetch_unicode_str(buffer):
    str_data = b''
    while True:
        char = buffer.read(2)
        if char == b'\x00\x00':
            break
        str_data += char
    return str_data.decode('utf-16-le')


def fetch_ascii_str(buffer, use_padding=False):
    byte_str = b''
    current_byte = buffer.read(1)
    while current_byte and current_byte != b'\x00':
        byte_str += current_byte
        current_byte = buffer.read(1)
    # Padding processing (adjust the logical expression)
    if use_padding and (len(byte_str) % 2 != 1):
        buffer.read(1)
    try:
        return byte_str.decode(DEFAULT_ENCODING)
    except UnicodeDecodeError:
        return byte_str.decode('unicode-escape', errors='replace')

def fetch_64fixed_str(buffer, is_unicode=True):
    if is_unicode:
        unicode_bytes = buffer.read(64)
        unicode_bytes = unicode_bytes.split(b'\x00\x00')[0]
        if not unicode_bytes:
            return ''
        if len(unicode_bytes) % 2 != 0:
            unicode_bytes = unicode_bytes + b'\x00'
        return unicode_bytes.decode('utf-16-le')
    else:
        return buffer.read(64)

def fetch_fixed_str(buffer, is_unicode=True):
    str_len = fetch_ushort(buffer)
    if str_len is None:
        return
    if is_unicode:
        unicode_bytes = buffer.read(str_len * 2)
        unicode_bytes = unicode_bytes.split(b'\x00\x00')[0]
        if len(unicode_bytes) % 2 != 0:
            unicode_bytes = unicode_bytes + b'\x00'
        try:
            return unicode_bytes.decode('utf-16-le')
        except UnicodeDecodeError:
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, tampering detected)) [Field: Description, Position: {buffer.tell()}]\n')
            return ''    
    else:
        return buffer.read(str_len)


def fetch_bitfield(value, bit_start, bit_count, word_size=16):
    bit_mask = (1 << bit_count) - 1
    shift_amount = word_size - bit_start - bit_count
    return (value >> shift_amount) & bit_mask


def fetch_dos_timestamp(buffer):
    dos_date = fetch_ushort(buffer)
    dos_time = fetch_ushort(buffer)

    year_part = fetch_bitfield(dos_date, 0, 7)
    month_part = fetch_bitfield(dos_date, 7, 4)
    day_part = fetch_bitfield(dos_date, 11, 5)

    hour_part = fetch_bitfield(dos_time, 0, 5)
    min_part = fetch_bitfield(dos_time, 5, 6)
    sec_part = fetch_bitfield(dos_time, 11, 5) * 2

    valid_month = max(month_part, 1) if month_part <= 12 else 1
    valid_day = max(day_part, 1) if day_part <= 31 else 1

    return datetime(
        year=year_part + 1980,
        month=valid_month,
        day=valid_day,
        hour=hour_part,
        minute=min_part,
        second=sec_part
    )

def sanitize_cp1252_bytes(input_bytes, replacement=b'?', max_length=None):
    cp1252_encoding = codecs.lookup('cp1252')
    if max_length is not None:
        input_bytes = input_bytes[:max_length]
    sanitized_bytes = bytearray()
    for byte in input_bytes:
        try:
            cp1252_encoding.decode(bytes([byte]))
            sanitized_bytes.append(byte)
        except UnicodeDecodeError:
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'(Anomaly: EncodingTamperingError(Invalid encoding format, Icon Location tampering detected))\n')
            sanitized_bytes.extend(replacement)
    return bytes(sanitized_bytes)

def sanitize_utf8_bytes(input_bytes, replacement=b'\xEF\xBF\xBD', max_length=None):
    if max_length is not None:
        input_bytes = input_bytes[:max_length]
    
    sanitized_bytes = bytearray()
    i = 0
    while i < len(input_bytes):
        first_byte = input_bytes[i]
        
        if (first_byte & 0b10000000) == 0b00000000:
            sanitized_bytes.append(first_byte)
            i += 1
            continue
        
        elif (first_byte & 0b11100000) == 0b11000000:
            if i + 1 >= len(input_bytes): 
                sanitized_bytes.extend(replacement)
                i += 1
                continue
            second_byte = input_bytes[i+1]
            if (second_byte & 0b11000000) == 0b10000000:
                if first_byte in (0xC0, 0xC1):
                    sanitized_bytes.extend(replacement)
                else:
                    sanitized_bytes.extend(input_bytes[i:i+2])
                i += 2
            else:
                sanitized_bytes.extend(replacement)
                i += 1 

        elif (first_byte & 0b11110000) == 0b11100000:
            if i + 2 >= len(input_bytes): 
                sanitized_bytes.extend(replacement)
                i += 1
                continue
            second_byte = input_bytes[i+1]
            third_byte = input_bytes[i+2]
            if (second_byte & 0b11000000) == 0b10000000 and (third_byte & 0b11000000) == 0b10000000:
                code_point = ((first_byte & 0b00001111) << 12) | ((second_byte & 0b00111111) << 6) | (third_byte & 0b00111111)
                if 0xD800 <= code_point <= 0xDFFF or code_point > 0x10FFFF:
                    sanitized_bytes.extend(replacement)
                else:
                    sanitized_bytes.extend(input_bytes[i:i+3])
                i += 3
            else:
                sanitized_bytes.extend(replacement)
                i += 1
        
        elif (first_byte & 0b11111000) == 0b11110000:
            if i + 3 >= len(input_bytes):  
                sanitized_bytes.extend(replacement)
                i += 1
                continue
            second_byte = input_bytes[i+1]
            third_byte = input_bytes[i+2]
            fourth_byte = input_bytes[i+3]
            if (second_byte & 0b11000000) == 0b10000000 and \
               (third_byte & 0b11000000) == 0b10000000 and \
               (fourth_byte & 0b11000000) == 0b10000000:
                code_point = ((first_byte & 0b00000111) << 18) | ((second_byte & 0b00111111) << 12) | \
                             ((third_byte & 0b00111111) << 6) | (fourth_byte & 0b00111111)
                if 0x10000 <= code_point <= 0x10FFFF:
                    sanitized_bytes.extend(input_bytes[i:i+4])
                else:
                    sanitized_bytes.extend(replacement)
                i += 4
            else:
                sanitized_bytes.extend(replacement)
                i += 1
        
        else:
            sanitized_bytes.extend(replacement)
            i += 1
    
    return bytes(sanitized_bytes)

def sanitize_utf16_bytes(input_bytes, replacement=b'\xFF\xFD', max_length=None):

    if max_length is not None:
        input_bytes = input_bytes[:max_length]
    
    if len(input_bytes) % 2 != 0:
        input_bytes = input_bytes[:-1] if len(input_bytes) > 0 else b''
    
    sanitized_bytes = bytearray()
    
    i = 0
    while i < len(input_bytes):
        code_unit = int.from_bytes(input_bytes[i:i+2], 'little')
        
        if 0xD800 <= code_unit <= 0xDBFF:
            if i + 2 < len(input_bytes):
                next_code_unit = int.from_bytes(input_bytes[i+2:i+4], 'little')
                if 0xDC00 <= next_code_unit <= 0xDFFF:
                    sanitized_bytes.extend(input_bytes[i:i+4])
                    i += 4
                    continue
                else:
                    sanitized_bytes.extend(replacement)
                    i += 2
                    continue
            else:
                sanitized_bytes.extend(replacement)
                i += 2
                continue
        
        elif 0xDC00 <= code_unit <= 0xDFFF:
            sanitized_bytes.extend(replacement)
            i += 2
            continue
        
        sanitized_bytes.extend(input_bytes[i:i+2])
        i += 2
    
    return bytes(sanitized_bytes)