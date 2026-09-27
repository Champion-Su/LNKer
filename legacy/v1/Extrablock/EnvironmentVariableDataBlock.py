# Historical pylnk3 correspondence; see ../../../THIRD_PARTY_NOTICES.md.
# Not imported by the current lnker package.
from io import BytesIO
import codecs
from tools.fetch import sanitize_cp1252_bytes, sanitize_utf16_bytes
class EnvironmentVariableDataBlock(object):
    def __init__(self, bytes=None):
        self._signature = 0xA0000001
        self.target_ansi = None
        self.target_unicode = None
        if bytes:
            self.read(bytes)

    def read(self, bytes):
        buf = BytesIO(bytes)
        encoding = codecs.lookup(f'cp1252')
        raw_bytes = buf.read(260)
        raw_bytes = raw_bytes.split(b'\x00')[0]
        self.target_ansi = sanitize_cp1252_bytes(raw_bytes)
        self.target_ansi = encoding.decode(self.target_ansi)
        unicode_bytes = buf.read(520)
        unicode_bytes = unicode_bytes.split(b'\x00\x00')[0]
        unicode_bytes = unicode_bytes + b'\x00'
        self.target_unicode = sanitize_utf16_bytes(unicode_bytes)
        self.target_unicode =  self.target_unicode.decode('utf-16-le')
    def __str__(self):
        target_ansi = self.target_ansi.replace('\x00', '')
        target_unicode = self.target_unicode.replace('\x00', '')
        s = f'EnvironmentVariableDataBlock\n TargetAnsi: {target_ansi}\n TargetUnicode: {target_unicode}'
        return s

    def get_info(self):
        info = {}
        info["header"] = "Environment Variable Data Block"
        info["_signature"] = self._signature
        info["Target ANSI"] = self.target_ansi
        info["Target Unicode"] = self.target_unicode
        return info
    
    def __str__(self):

        output = [
            "==========================================Environment Variable Data Block",
            f"Signature: {self._signature}",
            "Target ANSI:",
            f"  - Value: {self.target_ansi if self.target_ansi else 'No value'}",
            "Target Unicode:",
            f"  - Value: {self.target_unicode if self.target_unicode else 'No value'}",
        ]
        
        return '\n'.join(output)
