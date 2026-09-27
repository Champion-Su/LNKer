from enum import IntFlag, IntEnum
from typing import List
from io import BytesIO
from tools.fetch import fetch_uint, fetch_ushort
from tools.fetch import fetch_64fixed_str


class FillAttribute(IntFlag):
    ForegroundBlue = 0x0001
    ForegroundGreen = 0x0002
    ForegroundRed = 0x0003
    ForegroundIntensity = 0x0004
    BackgroundBlue = 0x0010
    BackgroundGreen = 0x0020
    BackgroundRed = 0x0040
    BackgroundIntensity = 0x0080

class FontFamily(IntEnum):
    Dontcare = 0x00
    Roman = 0x10
    Swiss = 0x20
    Modern = 0x30
    Script = 0x40
    Decorative = 0x50
    Else = 0xFF
class CursorWeight(IntEnum):
    Small = 1
    Normal = 2
    Large = 3

class ConsoleDataBlock:
    def __init__(self, raw_bytes):
        buffer = BytesIO(raw_bytes)
        self._signature = 0xA0000002
        self.FillAttributes = FillAttribute(fetch_ushort(buffer))
        self.PopupFillAttributes = FillAttribute(fetch_ushort(buffer))
        self.ScreenWidthBufferSize = fetch_ushort(buffer)
        self.ScreenHeightBufferSize = fetch_ushort(buffer)
        self.WindowWidth = fetch_ushort(buffer)
        self.WindowHeight = fetch_ushort(buffer)
        self.WindowOriginX = fetch_ushort(buffer)
        self.WindowOriginY = fetch_ushort(buffer)
        self.Reserved0 = fetch_uint(buffer)
        self.Reserved1 = fetch_uint(buffer)
        buffer.seek(2, 1)
        self.FontSize = fetch_ushort(buffer)
        self.IsBold = self.FontSize >= 700 
        try:
            self.FontFamily = FontFamily(fetch_uint(buffer))
        except ValueError:
            self.FontFamily = "Unknown"
        font_weight = fetch_ushort(buffer)
        buffer.seek(2, 1)
        self.FaceName = fetch_64fixed_str(buffer, is_unicode=True)
        cur_size = fetch_uint(buffer)
        if cur_size <= 25:
            self.CursorSize = CursorWeight.Small
        elif 26 < cur_size <= 50:
            self.CursorSize = CursorWeight.Normal
        elif 50 < cur_size <= 100:
            self.CursorSize = CursorWeight.Large
        self.IsFullScreen = fetch_uint(buffer) > 0
        self.IsQuickEdit = fetch_uint(buffer) > 0
        self.IsInsertMode = fetch_uint(buffer) > 0
        self.IsAutoPositioned = fetch_uint(buffer) > 0
        self.HistoryBufferSize = fetch_uint(buffer)
        self.HistoryBufferCount = fetch_uint(buffer)
        self.HistoryDuplicatesAllowed = fetch_uint(buffer) > 0
        self.ColorTable = []
        for i in range(8):
            buffer.seek(4, 1)
            self.ColorTable.append(fetch_uint(buffer))
    def get_info(self):
        info = {}
        info["header"] = "Console data block"
        info["_signature"] = self._signature
        info["Fill Attributes"] = self.FillAttributes
        info["Popup Attributes"] = self.PopupFillAttributes
        info["Buffer Size (Width x Height)"] = f"{self.ScreenWidthBufferSize} x {self.ScreenHeightBufferSize}"
        info["Window Size (Width x Height)"] = f"{self.WindowWidth} x {self.WindowHeight}"
        info["Origin (X/Y)"] = f"{self.WindowOriginX}/{self.WindowOriginY}"
        info["Font Size"] = self.FontSize
        info["Is Bold"] = self.IsBold
        info["Face Name"] = self.FaceName
        info["Cursor Size"] = self.CursorSize
        info["Is Full Screen"] = self.IsFullScreen
        info["Is Quick Edit"] = self.IsQuickEdit
        info["Is Insert Mode"] = self.IsInsertMode
        info["Is Auto Positioned"] = self.IsAutoPositioned

    def __str__(self):
        return (
            f"==========================================Console data block\n"
            f" _signature: {self._signature}"
            f" Fill Attributes: {self.FillAttributes}\n"
            f" Popup Attributes: {self.PopupFillAttributes}\n"
            f" Buffer Size (Width x Height): {self.ScreenWidthBufferSize} x {self.ScreenHeightBufferSize}\n"
            f" Window Size (Width x Height): {self.WindowWidth} x {self.WindowHeight}\n"
            f" Origin (X/Y): {self.WindowOriginX}/{self.WindowOriginY}\n"
            f" Font Size: {self.FontSize}\n"
            f" Is Bold: {self.IsBold}\n"
            f" Face Name: {self.FaceName}\n"
            f" Cursor Size: {self.CursorSize}\n"
            f" Is Full Screen: {self.IsFullScreen}\n"
            f" Is Quick Edit: {self.IsQuickEdit}\n"
            f" Is Insert Mode: {self.IsInsertMode}\n"
            f" Is Auto Positioned: {self.IsAutoPositioned}\n"
            f" History Buffer Size: {self.HistoryBufferSize}\n"
            f" History Buffer Count: {self.HistoryBufferCount}\n"
            f" History Duplicates Allowed: {self.HistoryDuplicatesAllowed}\n"
        )