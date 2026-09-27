from io import BytesIO
import codecs
class IconEnvironmentDataBlock(object):
    def __init__(self, bytes=None):
        self._signature = 0xA0000007
        self.target_ansi = None
        self.target_unicode = None
        if bytes:
            self.read(bytes)

    def read(self, bytes):
        buf = BytesIO(bytes)
        encoding = codecs.lookup(f'cp1252')
        raw_bytes = buf.read(260)
        unicode_bytes = buf.read(520)
        raw_bytes = raw_bytes.split(b'\x00')[0]
        unicode_bytes = unicode_bytes.split(b'\x00\x00')[0]
        if raw_bytes is not None and raw_bytes:
            self.target_ansi = encoding.decode(raw_bytes)
        if unicode_bytes is not None and unicode_bytes:
            unicode_bytes = unicode_bytes + b'\x00'
            self.target_unicode = unicode_bytes.decode('utf-16-le')
    def get_info(self):
        info = {}
        info["header"] = "Icon Environment Data Block"
        info["_signature"] = self._signature
        info["Target ANSI"] = self.target_ansi
        info["Target Unicode"] = self.target_unicode
        return info
    def __str__(self):

        output = [
            "==========================================Icon Environment Data Block",
            f"Signature: {self._signature}",
            "Target ANSI String:",
            f"  - Value: {self.target_ansi if self.target_ansi else 'None'}",
            "Target Unicode String:",
            f"  - Value: {self.target_unicode if self.target_unicode else 'None'}",
        ]

        return '\n'.join(output)


