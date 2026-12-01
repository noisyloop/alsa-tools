#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the synthetic fixture tree `root-hda-usb/`.

Everything here is SYNTHETIC: hand-written to match the documented formats of
/proc/asound, /sys/class/sound and USB descriptors. It is not captured from a
real machine and must not be cited as evidence about any real device.
The USB device uses the pid.codes test VID/PID 1209:0001.
"""
import os, shutil, struct, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "root-hda-usb")

def w(rel, text, mode=None):
    p = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(text, bytes) else "w") as f:
        f.write(text)

CODEC = """Codec: Realtek ALC892
Address: 0
AFG Function Id: 0x1 (unsol 1)
Vendor Id: 0x10ec0892
Subsystem Id: 0x1458a002
Revision Id: 0x100302
No Modem Function Group found
Default PCM:
    rates [0x5f0]: 32000 44100 48000 88200 96000 192000
    bits [0xe]: 16 20 24
    formats [0x1]: PCM
Node 0x02 [Audio Output] wcaps 0x41d: Stereo Amp-Out
  Control: name="Front Playback Volume", index=0, device=0
  Amp-Out caps: ofs=0x40, nsteps=0x40, stepsize=0x03, mute=0
Node 0x14 [Pin Complex] wcaps 0x40058d: Stereo Amp-Out
  Control: name="Front Playback Switch", index=0, device=0
  Amp-Out caps: ofs=0x00, nsteps=0x00, stepsize=0x00, mute=1
  Amp-Out vals:  [0x00 0x00]
  Pincap 0x0001003e: IN OUT HP EAPD Detect
  EAPD 0x2: EAPD
  Pin Default 0x01014010: [Jack] Line Out at Ext Rear
    Conn = 1/8, Color = Green
    DefAssociation = 0x1, Sequence = 0x0
  Pin-ctls: 0x40: OUT
  Unsolicited: tag=01, enabled=1
  Connection: 5
     0x0c* 0x0d 0x0e 0x0f 0x26
Node 0x15 [Pin Complex] wcaps 0x40058d: Stereo Amp-Out
  Pincap 0x0001003e: IN OUT HP EAPD Detect
  Pin Default 0x01a19020: [Jack] Mic at Ext Rear
    Conn = 1/8, Color = Pink
  Pin-ctls: 0x20: IN
Node 0x18 [Pin Complex] wcaps 0x40058b: Stereo Amp-In Amp-Out
  Control: name="Rear Mic Boost Volume", index=0, device=0
  Pincap 0x0000373e: IN OUT HP EAPD Detect
    Vref caps: HIZ 50 GRD 80 100
  Pin Default 0x01a19830: [Jack] Mic at Ext Rear
    Conn = 1/8, Color = Pink
  Pin-ctls: 0x24: IN VREF_80
Node 0x1b [Pin Complex] wcaps 0x40058d: Stereo Amp-Out
  Control: name="Headphone Playback Switch", index=0, device=0
  Pincap 0x0001003e: IN OUT HP EAPD Detect
  Pin Default 0x02214020: [Jack] HP Out at Ext Front
    Conn = 1/8, Color = Green
  Pin-ctls: 0xc0: OUT HP
Node 0x1e [Pin Complex] wcaps 0x400781: Stereo Digital
  Pincap 0x00000014: OUT Detect
  Pin Default 0x411111f0: [N/A] Speaker at Ext Rear
    Conn = 1/8, Color = Black
  Pin-ctls: 0x00:
"""

def usb_descriptors():
    b = bytearray()
    b += bytes([18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64]) + struct.pack("<HHH", 0x1209, 0x0001, 0x0123) + bytes([1, 2, 0, 1])
    b += bytes([9, 2, 0, 0, 3, 1, 0, 0x80, 50])
    b += bytes([9, 4, 0, 0, 0, 1, 1, 0x20, 0])                       # AudioControl, UAC2
    b += bytes([17, 0x24, 0x02, 1]) + struct.pack("<H", 0x0201) + bytes([0, 10, 2, 0, 0, 0, 0, 0, 0, 0, 0])  # IT mic
    b += bytes([17, 0x24, 0x02, 2]) + struct.pack("<H", 0x0101) + bytes([0, 10, 2, 0, 0, 0, 0, 0, 0, 0, 0])  # IT USB streaming
    b += bytes([12, 0x24, 0x03, 3]) + struct.pack("<H", 0x0302) + bytes([0, 2, 10, 0, 0, 0])                 # OT headphones
    b += bytes([12, 0x24, 0x03, 4]) + struct.pack("<H", 0x0101) + bytes([0, 1, 10, 0, 0, 0])                 # OT USB streaming
    b += bytes([9, 4, 1, 0, 0, 1, 2, 0x20, 0]) + bytes([9, 4, 1, 1, 2, 1, 2, 0x20, 0])
    b += bytes([7, 5, 0x01, 0x05, 0x00, 0x02, 1]) + bytes([7, 5, 0x81, 0x11, 0x04, 0x00, 4])
    b += bytes([9, 4, 2, 0, 0, 1, 2, 0x20, 0]) + bytes([9, 4, 2, 1, 1, 1, 2, 0x20, 0])
    b += bytes([7, 5, 0x82, 0x05, 0x00, 0x02, 1])
    b += bytes([9, 4, 3, 0, 1, 3, 0, 0, 0])                          # HID
    b += bytes([9, 4, 4, 0, 0, 0xff, 0, 0, 0])                       # vendor-specific
    return bytes(b)

def main():
    shutil.rmtree(ROOT, ignore_errors=True)
    w("proc/asound/cards",
      " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH at 0xf7f10000 irq 32\n"
      " 1 [Device         ]: USB-Audio - Example USB Interface\n                      Example Corp Example USB Interface at usb-0000:00:14.0-2, high speed\n"
      " 2 [Loopback       ]: Loopback - Loopback\n                      Loopback 1\n")
    w("proc/asound/card0/codec#0", CODEC)
    w("proc/asound/card0/pcm0p/info", "card: 0\ndevice: 0\nsubdevice: 0\nstream: PLAYBACK\nid: ALC892 Analog\nname: ALC892 Analog\n")
    w("proc/asound/card0/pcm0p/sub0/status", "state: RUNNING\nowner_pid   : 1001\n")
    w("proc/asound/card0/pcm0c/info", "card: 0\ndevice: 0\nsubdevice: 0\nstream: CAPTURE\nid: ALC892 Analog\nname: ALC892 Analog\n")
    w("proc/asound/card0/pcm0c/sub0/status", "state: RUNNING\nowner_pid   : 1001\ntrigger_time: 1234.5\n")
    w("proc/asound/card1/usbid", "1209:0001\n")
    w("proc/asound/card1/usbbus", "001/005\n")
    w("proc/asound/card1/pcm0p/info", "card: 1\ndevice: 0\nstream: PLAYBACK\nid: USB Audio\nname: USB Audio\n")
    w("proc/asound/card1/pcm0p/sub0/status", "closed\n")
    w("proc/asound/card1/pcm0c/info", "card: 1\ndevice: 0\nstream: CAPTURE\nid: USB Audio\nname: USB Audio\n")
    w("proc/asound/card1/pcm0c/sub0/status", "closed\n")
    w("proc/modules", "snd_usb_audio 380928 2 - Live 0x0\nsnd_hda_intel 61440 3 - Live 0x0\nsnd_aloop 36864 0 - Live 0x0\next4 1 1 - Live 0x0\n")
    hw = "sys/class/sound/hwC0D0/"
    w(hw + "vendor_name", "Realtek\n")
    w(hw + "chip_name", "ALC892\n")
    w(hw + "vendor_id", "0x10ec0892\n")
    w(hw + "subsystem_id", "0x1458a002\n")
    w(hw + "init_pin_configs", "0x14 0x01014010\n0x15 0x01011012\n0x18 0x01a19830\n0x1b 0x02214020\n0x1e 0x411111f0\n")
    w(hw + "driver_pin_configs", "")
    # A user (root) override turned the rear Line Out 0x15 into a Mic input.
    w(hw + "user_pin_configs", "0x15 0x01a19020\n")
    w(hw + "hints", "")
    w(hw + "reconfig", "")
    u = "sys/bus/usb/devices/1-2/"
    w(u + "descriptors", usb_descriptors())
    for k, v in {"idVendor": "1209", "idProduct": "0001", "bcdDevice": "0123", "manufacturer": "Example Corp",
                 "product": "Example USB Interface", "busnum": "1", "devnum": "5", "speed": "480"}.items():
        w(u + k, v + "\n")
    w("sys/bus/usb/devices/1-2:1.0/authorized", "1\n")
    w("sys/bus/usb/devices/1-3/descriptors", bytes([18, 1, 0, 2, 0, 0, 0, 64, 0x6d, 0x04, 0x01, 0x00, 0, 1, 1, 2, 0, 1]) + bytes([9, 2, 0, 0, 1, 1, 0, 0x80, 50]) + bytes([9, 4, 0, 0, 1, 3, 1, 1, 0]))
    for k, v in {"idVendor": "046d", "idProduct": "0001"}.items():
        w("sys/bus/usb/devices/1-3/" + k, v + "\n")
    for n in ["controlC0", "pcmC0D0p", "pcmC0D0c", "hwC0D0", "controlC1", "pcmC1D0p", "pcmC1D0c", "pcmC2D0p", "pcmC2D0c", "seq", "timer"]:
        w("dev/snd/" + n, "")
    w("proc/1001/comm", "arecord\n")
    os.makedirs(os.path.join(ROOT, "proc/1001/fd"), exist_ok=True)
    os.symlink("/dev/snd/pcmC0D0c", os.path.join(ROOT, "proc/1001/fd/4"))
    os.symlink("/dev/snd/controlC0", os.path.join(ROOT, "proc/1001/fd/3"))
    w("proc/2002/comm", "obs\n")
    os.makedirs(os.path.join(ROOT, "proc/2002/fd"), exist_ok=True)
    w("proc/2002/maps", "7f00-7f01 r-xp 0 0:0 0 /usr/lib/libndi.so.5\n")

if __name__ == "__main__":
    main()
