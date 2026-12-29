"""Build a deterministic offline sample. No socket I/O."""
from ipaddress import ip_address
from struct import pack
from pathlib import Path

pcap = bytearray(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

def packet(ms, a, b, src, dst, flags=None, data=b""):
    a, b = ip_address(a), ip_address(b)
    if flags is None:
        proto = 17
        body = pack("!HHHH", src, dst, len(data)+8, 0) + data
    else:
        proto = 6
        body = pack("!HHIIBBHHH", src, dst, 1, 2, 80, flags, 8192, 0, 0)
    if a.version == 4:
        header = pack("!HHHHBBH", 0x4500, 20+len(body), 0, 0, 64, proto, 0)
        kind = 0x0800
    else:
        header = pack("!IHBB", 0x60000000, len(body), proto, 64)
        kind = 0x86dd
    frame = bytes(12)+pack("!H", kind)+header+a.packed+b.packed+body
    pcap.extend(pack("<IIII", 1767268800+ms//1000, ms%1000*1000, len(frame), len(frame))+frame)

client, server, resolver = "192.0.2.10", "203.0.113.8", "192.0.2.53"
question = b"\x04demo\x07example\x00\x00\x01\x00\x01"
packet(0, client, resolver, 55000, 53, data=pack("!6H",1,256,1,0,0,0)+question)
packet(20, resolver, client, 53, 55000, data=pack("!6H",1,0x8180,1,1,0,0)+question+pack("!HHHIH",0xc00c,1,1,90,4)+ip_address(server).packed)
packet(40,client,server,50000,443,2)
packet(60,server,client,443,50000,18)
packet(80,client,server,50000,443,16)
packet(100,"::1","::1",50001,8080,2)
packet(120,"::1","::1",8080,50001,18)
packet(140,"::1","::1",50001,8080,16)
for i in range(5):
    packet(1000+i*300,"127.0.0.1","127.0.0.1",51000+i,9000+i,2)
    packet(1020+i*300,"127.0.0.1","127.0.0.1",9000+i,51000+i,20)
Path(__file__).with_name("demo.pcap").write_bytes(pcap)
