from tools.fetch import fetch_ascii_str
from io import BytesIO

class DarwinDataBlock:
    BASE_85 = "!$%&'()*+,-.0123456789=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{}~"

    def __init__(self, raw_bytes, codepage=1252):
        buffer = BytesIO(raw_bytes[8:268])
        try:
            self.ApplicationIdentifierAscii = fetch_ascii_str(buffer)
        except Exception:
            self.ApplicationIdentifierAscii = raw_bytes[8:268].decode(errors='ignore').split('\x00')[0]
        self.ApplicationIdentifierUnicode = raw_bytes[268:788].decode('utf-16le').split('\x00')[0]

        sep_char = '>'
        if '<' in self.ApplicationIdentifierAscii:
            sep_char = '<'

        segs = self.ApplicationIdentifierAscii.split(sep_char)
        left = segs[0]

        raw_darwin = left[:20]
        self.ProductCode = self.decode_darwin_to_guid(raw_darwin)

        self.FeatureName = "(None)"
        if len(left) > 20:
            self.FeatureName = left[20:]

        self.ComponentId = "(None)"
        if len(segs) > 1:
            raw_darwin = segs[1]
            self.ComponentId = self.decode_darwin_to_guid(raw_darwin)

    def decode_darwin_to_guid(self, raw_darwin):
        if not raw_darwin:
            return ""

        chunks = [raw_darwin[i*5:(i+1)*5] for i in range(4)]
        hex_chunks = [self.quad_to_hex(chunk) for chunk in chunks]

        block1 = format(hex_chunks[0], '08X')  
        block2 = format(hex_chunks[1], '08X')
        block2_left = block2[:4]
        block2_right = block2[4:]

        block3 = format(hex_chunks[2], '08X')
        b3 = self.flip_it(block3)
        block3_left = b3[:4]
        block3_right = b3[4:]

        block4 = format(hex_chunks[3], '08X')
        b4 = self.flip_it(block4)

        return f"{{{block1}-{block2_right}-{block2_left}-{block3_left}-{block3_right}{b4}}}"

    def flip_it(self, start):
        subs = [start[i*2:(i+1)*2] for i in range(4)]
        subs.reverse()
        return ''.join(subs)

    def quad_to_hex(self, quad):
        dd = 0
        for char in reversed(quad):
            foo = self.BASE_85.index(char)
            dd += foo
            dd *= 85 if char != quad[-1] else 1
        return dd
    def get_info(self):
        info = {}
        info["Raw data"] = self.ApplicationIdentifierAscii
        info["Product code"] = self.ProductCode
        info["Feature name"] = self.FeatureName
        info["ComponentId"] = self.ComponentId
        return info
    def __str__(self):
        return (
            f"==========================================Darwin data block\n"
            f"Raw data: {self.ApplicationIdentifierAscii}\n"
            f"Product code: {self.ProductCode}\n"
            f"Feature name: {self.FeatureName}\n"
            f"ComponentId: {self.ComponentId}\n"
        )