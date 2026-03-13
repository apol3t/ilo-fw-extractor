#!/usr/bin/env python3

import os
import sys
import json
import uuid

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from ilo4lib import *
from struct import unpack_from
from collections import OrderedDict

BEGIN_SIGN_BASE = b"--=</Begin HP Signed File Fingerprint\\>=--"
END_SIGN_BASE = b"--=</End HP Signed File Fingerprint\\>=--"
BEGIN_CERT_BASE = b"-----BEGIN CERTIFICATE-----"
END_CERT_BASE = b"-----END CERTIFICATE-----"

IMG_LIST = ["elf", "kernel_main", "kernel_recovery"]

HPIMAGE_HDR_SIZE = 0x4A0
BOOTLOADER_HDR_SIZE = 0x440
IMG_HDR_SIZE = 0x440

if len(sys.argv) != 3:
    print("usage: %s <filename> <outdir>" % sys.argv[0])
    sys.exit(1)

filename = sys.argv[1]
outdir = sys.argv[2]

if not os.path.exists(outdir):
    os.makedirs(outdir)

with open(filename, "rb") as fff:
    data = fff.read()

offsets_map = OrderedDict()
global_offset = 0

#------------------------------------------------------------------------------
# extract certificates

if BEGIN_SIGN_BASE not in data:
    print("[-] Bad file format\n    No BEGIN signature found")
    sys.exit(1)

off = data.find(END_SIGN_BASE)
if off == -1:
    print("[-] Bad file format\n    No END signature found")
    sys.exit(1)

off += len(END_SIGN_BASE)

while off < len(data) and data[off] in (10, 13):
    off += 1

# discard for now
data = data[off:]
offsets_map["HP_SIGNED_FILE"] = 0
global_offset = off

cert_num = 0
while data.startswith(BEGIN_CERT_BASE):
    off = data.find(END_CERT_BASE) + len(END_CERT_BASE)
    while off < len(data) and data[off] in (10, 13):
        off += 1
        
    cert_data = data[:off]
    data = data[off:]
    offsets_map["HP_CERT%d" % cert_num] = global_offset
    global_offset += off
    print("[+] Extracting certificate %d" % cert_num)
    with open(outdir + "/cert%d.x509" % cert_num, "wb") as fff:
        fff.write(cert_data)
    cert_num += 1

#------------------------------------------------------------------------------
# extract HP images: userland, kernel and bootloader

hpimage_idx = data.find(b"HPIMAGE")

# if no HPIMAGE patter, switchs to Brute-Force mode.
if hpimage_idx == -1:
    print("[-] HPIMAGE magic not found. Firmware is likely an iLO3 format.")
    print("[*] Switching to RAW SCAN mode to find and extract compressed images...")
    
    with open(filename, "rb") as fff:
        full_data = fff.read()
        
    sign = b"iLO3"
    idx = 0
    img_count = 0
    
    while True:
        idx = full_data.find(sign, idx)
        if idx == -1:
            break
            
        
        if idx + 0x40 > len(full_data):
            break
            
        header_data = full_data[idx:idx+IMG_HDR_SIZE]
        if len(header_data) < 0x40:
            idx += 1
            continue
            
        
        pad_len = IMG_HDR_SIZE - len(header_data)
        if pad_len > 0:
            header_data += b"\x00" * pad_len
            
        hdr = ImgHeader.from_buffer_copy(header_data)
        
        
        if 0 < hdr.raw_size < 0x4000000:
            valid_hdr_sz = None
            payload_size = 0
            
            
            for possible_sz in [0x40, 0x440]:
                p_start = idx + possible_sz
                
                
                for p_size in [hdr.raw_size - possible_sz, hdr.raw_size]:
                    if p_size > 4 and p_start + p_size <= len(full_data):
                        test_data = full_data[p_start:p_start + 4]
                        psz, = unpack_from("<L", test_data)
                        
                        
                        if psz == p_size - 4:
                            valid_hdr_sz = possible_sz
                            payload_size = p_size
                            break
                
                if valid_hdr_sz is not None:
                    break
            
            if valid_hdr_sz is not None:
                print(f"\n[+] Found valid iLO Image at offset 0x{idx:08x} (Header Size: 0x{valid_hdr_sz:x})")
                hdr.dump()
                print(f"[+] Extracting Image {img_count} (Raw Size: {hdr.raw_size} bytes, Payload: {payload_size} bytes)")
                
                payload_start = idx + valid_hdr_sz
                data1 = full_data[payload_start:payload_start + payload_size]
                data1 = data1[4:] 
                
                raw_name = os.path.join(outdir, f"raw_image_{img_count}.raw")
                bin_name = os.path.join(outdir, f"extracted_image_{img_count}.bin")
                
                with open(raw_name, "wb") as rf:
                    rf.write(data1)
                
                print("[+] Decompressing...")
                try:
                    out_sz = decompress_all(data1, bin_name)
                    print(f"    Decompressed size: 0x{out_sz:08x}")
                except Exception as e:
                    print(f"    [!] Decompression failed: {e}")
                
                img_count += 1
                idx += valid_hdr_sz + payload_size
                continue
        idx += 1
        
    if img_count == 0:
        print("[-] Raw scan failed to extract any images.")
    else:
        print(f"\n[+] Successfully extracted {img_count} images via raw scan.")
        print("[*] NOTE: The web files are inside these .bin files.")
    sys.exit(0)

data = data[hpimage_idx:]
global_offset += hpimage_idx

hpimage_header = data[:HPIMAGE_HDR_SIZE]
data = data[HPIMAGE_HDR_SIZE:]

offsets_map["HPIMAGE_HDR"] = global_offset
global_offset += HPIMAGE_HDR_SIZE

print("[+] iLO HPIMAGE header :")

with open(outdir + "/hpimage.hdr", "wb") as fff:
    fff.write(hpimage_header)

img_hdr = HpImageHeader.from_buffer_copy(hpimage_header)
img_hdr.dump()

#------------------------------------------------------------------------------
# extract target info

targetListsize = unpack_from("<L", data)[0]

print("\n[+] iLO target list: %x element(s)" % (targetListsize))

data = data[4:]
global_offset += 4

for i in range(targetListsize):
    raw = data[:0x10]
    dev = ""
    target_id = uuid.UUID(raw.hex())
    if target_id in TARGETS:
        dev = TARGETS[target_id]

    print("    target 0x%x (%s)" % (i, dev))
    print(hexdump(raw))

    if dev == "":
        print("[x] unknown target")
        sys.exit(1)

    data = data[0x10:]
    global_offset += 0x10

data = data[4:]
global_offset += 4

#------------------------------------------------------------------------------
# get signature: should be iLO3, iLO4 or iLO5(!)

ilo_sign = data[:4]
ilo_bootloader_header = data[:BOOTLOADER_HDR_SIZE]
ilo_bootloader_footer = data[-0x40:]

data = data[BOOTLOADER_HDR_SIZE:]
offsets_map["BOOTLOADER_HDR"] = global_offset
global_offset += BOOTLOADER_HDR_SIZE

print("[+] iLO bootloader header : %s" % (ilo_bootloader_header[:0x1a].decode('ascii', errors='ignore')))

with open(outdir + "/bootloader.hdr", "wb") as fff:
    fff.write(ilo_bootloader_header)

bootloader_header = BootloaderHeader.from_buffer_copy(ilo_bootloader_header)
bootloader_header.dump()

with open(outdir + "/bootloader.sig", "wb") as fff:
    fff.write(bootloader_header.get_bytes(bootloader_header.signature))

#------------------------------------------------------------------------------
# extract Bootloader footer and cryptographic parameters

print("[+] iLO Bootloader footer : %s" % (ilo_bootloader_footer[:0x1a].decode('ascii', errors='ignore')))

bootloader_footer = BootloaderFooter.from_buffer_copy(ilo_bootloader_footer)
bootloader_footer.dump()

total_size = bootloader_header.total_size

print("\ntotal size:    0x%08x" % total_size)
print("payload size:  0x%08x" % len(data))
print("kernel offset: 0x%08x\n" % bootloader_footer.kernel_offset)

offsets_map["BOOTLOADER"] = global_offset + total_size - bootloader_footer.kernel_offset - BOOTLOADER_HDR_SIZE
ilo_bootloader = data[-bootloader_footer.kernel_offset:-BOOTLOADER_HDR_SIZE]

with open(outdir + "/bootloader.bin", "wb") as fff:
    fff.write(ilo_bootloader)

data = data[:total_size-BOOTLOADER_HDR_SIZE]

ilo_crypto_params = data[len(data)-((~bootloader_footer.sig_offset + 1) & 0xFFFF): len(data)-0x40]

with open(outdir + "/sign_params.raw", "wb") as fff:
    fff.write(ilo_crypto_params)

crypto_params = SignatureParams.from_buffer_copy(ilo_crypto_params)
crypto_params.dump()

#------------------------------------------------------------------------------
# extract images

ilo_num = 0

off = data.find(ilo_sign)

while off >= 0:
    # skip padding
    if data[:off] != b"\xff" * off:
        with open(outdir + "/failed_assert.bin", "wb") as fff:
            fff.write(data)

    assert(data[:off] == b"\xff" * off)
    data = data[off:]
    global_offset += off

    # extract header
    ilo_header = data[:IMG_HDR_SIZE]
    data = data[IMG_HDR_SIZE:]

    with open(outdir + "/%s.hdr" % IMG_LIST[ilo_num], "wb") as fff:
        fff.write(ilo_header)

    print("[+] iLO Header %d: %s" % (ilo_num, ilo_header[:0x1a].decode('ascii', errors='ignore')))

    img_header = ImgHeader.from_buffer_copy(ilo_header)
    img_header.dump()

    with open(outdir + "/%s.sig" % IMG_LIST[ilo_num], "wb") as fff:
        fff.write(img_header.get_bytes(img_header.signature))

    payload_size = img_header.raw_size - IMG_HDR_SIZE

    data1 = data[:payload_size]
    data = data[payload_size:]

    # insert img into offsets map
    offsets_map["%s_HDR" % IMG_LIST[ilo_num].upper()] = global_offset
    global_offset += IMG_HDR_SIZE
    offsets_map["%s" % IMG_LIST[ilo_num].upper()] = global_offset
    global_offset += payload_size

    psz, = unpack_from("<L", data1)
    data1 = data1[4:]
    assert(psz == payload_size-4)
    assert(psz == len(data1))

    with open(outdir + "/%s.raw" % IMG_LIST[ilo_num], "wb") as fff:
        fff.write(data1)

    print("[+] Decompressing")

    output_size = decompress_all(data1, outdir + "/%s.bin" % IMG_LIST[ilo_num])
    print("    decompressed size : 0x%08x\n" % (output_size))

    print("[+] Extracted %s.bin" % IMG_LIST[ilo_num])

    off = data.find(ilo_sign)

    ilo_num += 1
    if ilo_num == 3:
        break

#------------------------------------------------------------------------------
# output offsets map

print("[+] Firmware offset map")
for part, offset in offsets_map.items():
    print("  > %20s at 0x%08x" % (part, offset))

with open(outdir + "/firmware.map", "w") as fff:
    fff.write(json.dumps(offsets_map, sort_keys=True, indent=4, separators=(',', ': ')))

print("\n> done\n")