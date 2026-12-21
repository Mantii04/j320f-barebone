#!/usr/bin/env python3
"""Assembles a Samsung boot image for the J320F from a zImage, reusing the
stock image's header layout, ramdisk, dt blob and SEANDROIDENFORCE tail.

The id field is copied from the template: the bootloader demonstrably does not
check it (the TWRP image carries a different id and boots).

Verified by feeding the stock zImage back in: the output is byte-identical to
stock-boot.img.

Usage: make-bootimg.py --template stock-boot.img --kernel zImage --output boot.img
"""
import argparse, struct, sys

ANDROID_MAGIC = b'ANDROID!'

def split(path):
    d = open(path, 'rb').read()
    if d[:8] != ANDROID_MAGIC:
        raise SystemExit(f'{path}: not an Android boot image')
    hdr = struct.unpack_from('<10I16s512s32s1024s', d, 8)
    (ksize, kaddr, rsize, raddr, ssize, saddr, tags, page,
     dt_size, unused, name, cmdline, id_, extra) = hdr
    off = page
    kernel = d[off:off+ksize]; off += (ksize + page - 1)//page*page
    ramdisk = d[off:off+rsize]; off += (rsize + page - 1)//page*page
    second = d[off:off+ssize]; off += (ssize + page - 1)//page*page
    dt = d[off:off+dt_size]; off += (dt_size + page - 1)//page*page
    tail = d[off:]
    return dict(hdr=hdr, kernel=kernel, ramdisk=ramdisk, second=second, dt=dt,
                tail=tail, page=page, total=len(d))

def pad(b, page):
    return b + b'\0' * ((-len(b)) % page)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--template', required=True)
    ap.add_argument('--kernel', required=True)
    ap.add_argument('--output', required=True)
    a = ap.parse_args()

    t = split(a.template)
    kernel = open(a.kernel, 'rb').read()
    (ksize, kaddr, rsize, raddr, ssize, saddr, tags, page,
     dt_size, unused, name, cmdline, id_, extra) = t['hdr']

    img = bytearray()
    img += pad(struct.pack('<8s10I16s512s32s1024s', ANDROID_MAGIC,
                       len(kernel), kaddr, len(t['ramdisk']), raddr,
                       len(t['second']), saddr, tags, page,
                       len(t['dt']), unused, name, cmdline, id_, extra), page)
    img += pad(kernel, page)
    img += pad(t['ramdisk'], page)
    img += pad(t['second'], page)
    img += pad(t['dt'], page)
    img += t['tail']
    if len(img) < t['total']:
        img += b'\0' * (t['total'] - len(img))
    open(a.output, 'wb').write(img)
    print(f'wrote {a.output}: kernel {len(kernel):#x} total {len(img):#x}')

if __name__ == '__main__':
    main()
