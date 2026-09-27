class LNKAnomaly(Exception):
    """Base class for all LNK file anomalies"""
    def __init__(self, message: str, field: str = "", position: int = -1):
        self.message = message  # Anomaly description
        self.field = field      # Associated file field
        self.position = position# Byte position in file
        super().__init__(message)

    def __str__(self):
        return f"LNKAnomaly({self.message}) [Field: {self.field}, Position: {self.position}]"


class EncodingTamperingError(LNKAnomaly):
    """Encoding tampering anomaly (e.g., Unicode string not terminated with 0x00)"""
    def __init__(self, encoding: str, field: str, position: int):
        msg = f"Invalid encoding format, expected {encoding} encoding but tampering detected"
        super().__init__(msg, field, position)

    def __str__(self): 
        return f"EncodingTamperingError({self.message}) [Field: {self.field}, Position: {self.position}]"


class LengthFieldTamperingError(LNKAnomaly):
    """Length field tampering anomaly (declared length mismatch with actual content length)"""
    def __init__(self, declared_length: int, actual_length: int, field: str, position: int):
        msg = f"Length field tampering, declared length {declared_length} but actual length {actual_length}"
        super().__init__(msg, field, position)

    def __str__(self): 
        return f"LengthFieldTamperingError({self.message}) [Field: {self.field}, Position: {self.position}]"


class ShellItemManipulationError(LNKAnomaly):
    """ShellItem structure manipulation anomaly (e.g., unrecognized ShellItem type or corrupted structure)"""
    def __init__(self, item_type: int, field: str, position: int):
        msg = f"Invalid ShellItem type 0x{item_type:02X}, potential structure manipulation detected"
        super().__init__(msg, field, position)

    def __str__(self): 
        return f"ShellItemManipulationError({self.message}) [Field: {self.field}, Position: {self.position}]"


class PayloadsBeyondTerminatorError(LNKAnomaly):
    """Extra payloads beyond terminator anomaly (e.g., data exists after string terminator)"""
    def __init__(self, terminator_pos: int, extra_length: int, field: str, position: int):
        msg = f"Extra payloads detected beyond terminator: {extra_length} bytes (terminator at 0x{terminator_pos:X})"
        super().__init__(msg, field, position)

    def __str__(self):
        return f"PayloadsBeyondTerminatorError({self.message}) [Field: {self.field}, Position: {self.position}]"


class UnrecognizedBlockTypeError(LNKAnomaly):
    """Unrecognized extension block type anomaly"""
    def __init__(self, block_type: int, field: str, position: int):
        msg = f"Unrecognized extension block type 0x{block_type:X} (no registered handler)"
        super().__init__(msg, field, position)

    def __str__(self):
        return f"UnrecognizedBlockTypeError({self.message}) [Field: {self.field}, Position: {self.position}]"


class ChecksumMismatchError(LNKAnomaly):
    """Checksum validation failure anomaly"""
    def __init__(self, calculated: int, declared: int, field: str, position: int):
        msg = f"Checksum mismatch: calculated 0x{calculated:X}, declared 0x{declared:X}"
        super().__init__(msg, field, position)

    def __str__(self):
        return f"ChecksumMismatchError({self.message}) [Field: {self.field}, Position: {self.position}]"


class InvalidTimestampError(LNKAnomaly):
    """Invalid timestamp format anomaly (e.g., non-UTC time or out-of-range value)"""
    def __init__(self, timestamp_value: int, field: str, position: int):
        msg = f"Invalid timestamp value 0x{timestamp_value:X} (not a valid FILETIME structure)"
        super().__init__(msg, field, position)

    def __str__(self):  
        return f"InvalidTimestampError({self.message}) [Field: {self.field}, Position: {self.position}]"

class InvalidLNKSignatureError(LNKAnomaly):
    """Invalid LNK file signature anomaly (file beginning does not match 0x4C000000)"""
    def __init__(self, field: str = "Header.Signature", position: int = 0):
        msg = "Invalid LNK file signature (expected 0x4C000000 at the beginning)"
        super().__init__(msg, field, position)

    def __str__(self):  
        return f"InvalidLNKSignatureError({self.message}) [Field: {self.field}, Position: {self.position}]"
