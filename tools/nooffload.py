"""Disable NIC offloads on an interface via SIOCETHTOOL (no ethtool binary needed).

veth interfaces default to TX-checksum/SG/TSO/GSO/GRO offload on. BMv2 does not
fill in offloaded checksums, so the kernel TCP/UDP stack sends segments with
blank checksums that the peer drops. Turning these off makes real sockets work
across the software switch.

    python3 nooffload.py <iface>
"""
import array
import fcntl
import socket
import struct
import sys

SIOCETHTOOL = 0x8946
CMDS = {  # ethtool set-command numbers
    "txcsum": 0x17, "rxcsum": 0x15, "sg": 0x19,
    "tso": 0x1F, "gso": 0x24, "gro": 0x2C,
}


def disable(iface, name, cmd):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    val = array.array("I", [cmd, 0])            # struct ethtool_value {cmd, data=0}
    ifr = struct.pack("16sP", iface.encode(), val.buffer_info()[0])
    try:
        fcntl.ioctl(s, SIOCETHTOOL, ifr)
    except OSError as e:
        return f"{name}:err({e.errno})"
    finally:
        s.close()
    return f"{name}:off"


if __name__ == "__main__":
    iface = sys.argv[1]
    print(" ".join(disable(iface, n, c) for n, c in CMDS.items()))
