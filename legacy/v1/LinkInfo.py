# Historical pylnk3 correspondence; see ../../THIRD_PARTY_NOTICES.md.
# Not imported by the current lnker package.
from tools.fetch import fetch_ascii_str,fetch_uint
_LINK_INFO_HEADER_OPTIONAL = 0x24
_LINK_INFO_HEADER_DEFAULT = 0x1C
DRIVE_UNKNOWN = "Unknown"
DRIVE_NO_ROOT_DIR = "No root directory"
DRIVE_REMOVABLE = "Removable"
DRIVE_FIXED = "Fixed (Hard disk)"
DRIVE_REMOTE = "Remote (Network drive)"
DRIVE_CDROM = "CD-ROM"
DRIVE_RAMDISK = "Ram disk"
_DRIVE_TYPES = {0: DRIVE_UNKNOWN,
                1: DRIVE_NO_ROOT_DIR,
                2: DRIVE_REMOVABLE,
                3: DRIVE_FIXED,
                4: DRIVE_REMOTE,
                5: DRIVE_CDROM,
                6: DRIVE_RAMDISK}
_DRIVE_TYPE_IDS = dict((v, k) for k, v in _DRIVE_TYPES.items())

class MissingInformationException(Exception):
    pass

class LinkInfo(object):
    def __init__(self, lnk=None):
        if lnk is not None:
            self.start = lnk.tell()
            self.size = fetch_uint(lnk)
            self.header_size = fetch_uint(lnk)
            link_info_flags = fetch_uint(lnk)
            self.local = link_info_flags & 1
            self.remote = link_info_flags & 2
            self.VolumeIDOffset = fetch_uint(lnk)
            self.LocalBasePathOffset = fetch_uint(lnk)
            self.CommonNetworkRelativeLinkOffset = fetch_uint(lnk)
            self.CommonPathSuffixOffset = fetch_uint(lnk)
            if self.header_size >= _LINK_INFO_HEADER_OPTIONAL:
                print("unicode stuff") 
            self._parse_path_elements(lnk)
        else:
            return "LinkInfo: No link data provided"

    def _parse_path_elements(self, lnk):
        if self.local:
            lnk.seek(self.start + self.VolumeIDOffset + 4)
            self.drive_type = _DRIVE_TYPES.get(fetch_uint(lnk))
            self.drive_serial = fetch_uint(lnk)
            lnk.read(4)  # volume name offset (10h)
            self.volume_label = fetch_ascii_str(lnk)
            lnk.seek(self.start + self.LocalBasePathOffset)
            self.local_base_path = fetch_ascii_str(lnk)
            # TODO: unicode
        if self.remote:
            # 20 is the offset of the network share name
            lnk.seek(self.start + self.CommonNetworkRelativeLinkOffset + 20)
            self.network_share_name = fetch_ascii_str(lnk)
            lnk.seek(self.start + self.CommonPathSuffixOffset)
            self.base_name = fetch_ascii_str(lnk)
        self.make_path()

    def make_path(self):
        if self.remote:
            self._path = self.network_share_name + '\\' + self.base_name
        elif self.local:
            self._path = self.local_base_path

    def _calculate_sizes_and_offsets(self):
        self.size_base_name = len(self.base_name) + 1 if self.base_name else 1  # zero terminated strings
        self.size = 28 + self.size_base_name
        if self.remote:
            self.size_network_volume_table = 20 + (len(self.network_share_name) if self.network_share_name else 0) + self.size_base_name
            self.size += self.size_network_volume_table
            self.VolumeIDOffset = 0
            self.LocalBasePathOffset = 0
            self.CommonNetworkRelativeLinkOffset = 28
            self.CommonPathSuffixOffset = self.CommonNetworkRelativeLinkOffset + self.size_network_volume_table
        else:
            self.size_local_volume_table = 16 + (len(self.volume_label) if self.volume_label else 0) + 1
            self.size_local_base_path = len(self.local_base_path) + 1 if self.local_base_path else 1
            self.size += self.size_local_volume_table + self.size_local_base_path
            self.VolumeIDOffset = 28
            self.LocalBasePathOffset = self.VolumeIDOffset + self.size_local_volume_table
            self.CommonNetworkRelativeLinkOffset = 0
            self.CommonPathSuffixOffset = self.LocalBasePathOffset + self.size_local_base_path

    @property
    def path(self):
        return self._path

    def __str__(self):
        s = "File Location Info:"
        if self._path is None:
            return s + " <not specified>"
        if self.remote:
            s += "\n  (remote)"
            s += "\n  Network Share: %s" % self.network_share_name
            s += "\n  Base Name: %s" % self.base_name
        else:
            s += "\n  (local)"
            s += "\n  Volume Type: %s" % self.drive_type
            s += "\n  Volume Serial Number: %s" % self.drive_serial
            s += "\n  Volume Label: %s" % self.volume_label
            s += "\n  Path: %s" % self.local_base_path
        return s
