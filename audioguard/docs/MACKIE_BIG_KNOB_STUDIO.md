# Mackie Big Knob Studio (USB ID 0a73:001d as supplied): investigation

**Status: nothing in this document has been tested on the physical device.**
The VID/PID pairing `0x0A73:0x001D` came from the project requester. It has not
been independently confirmed. On a real unit, AudioGuard reports what the
device's own USB descriptors declare, which is authoritative for *that unit
and firmware*. Run:

```sh
audioguard usb            # descriptors, endpoints, terminals, firmware (bcdDevice)
audioguard nodes          # its /dev/snd nodes and who can open them
audioguard mixer          # controls the driver exposes (look for Talkback/Mic/Capture)
```

## Questions and answers

| Question | Answer | Basis |
|---|---|---|
| Does Intel HDA jack retasking apply? | **No.** USB audio has no host-controllable pin widgets. | [V-SRC] USB Audio Class 1.0/2.0 specs; RESEARCH §2.5 |
| Which Linux driver? | `snd-usb-audio` (generic USB Audio Class). No Mackie-specific driver is known in mainline. | [UNVERIFIED for this unit] Check `audioguard usb` → ALSA card, and `/proc/asound/cards` driver "USB-Audio" |
| Can it be playback-only on Linux? | **Yes, at the host side.** ALSA creates separate playback (`pcmC*D*p`) and capture (`pcmC*D*c`) nodes. Capture lockdown makes the capture node root-only and leaves playback untouched. | [V-TEST] mechanism on generic nodes; [UNVERIFIED] on this device |
| USB endpoint restriction (disable the IN endpoint)? | There is no supported per-direction disable in snd-usb-audio. Linux supports per-*interface* deauthorisation (`/sys/bus/usb/devices/<dev>:<cfg>.<intf>/authorized`). How snd-usb-audio behaves when the capture AudioStreaming interface is deauthorised was **not tested**: it may drop capture only, fail to bind, or break the card. AudioGuard does not do this automatically. It only reports deauthorised interfaces. | [DOC] kernel `Documentation/usb/authorization.rst`; behaviour [UNVERIFIED] |
| Hardware vs software routing | Monitor mixing, source selection and the analog outputs on monitor controllers like this are typically done in analog hardware, independent of the computer. | [UNVERIFIED]; see the manufacturer's manual |
| Built-in talkback microphone | Its routing (to cue/headphone outputs, to the USB capture stream, or both) is decided by the unit's hardware/firmware. **Linux can neither observe nor change it** unless the descriptors show a dedicated input terminal or mixer control. Locking the ALSA capture node stops *host processes* from reading the USB capture stream. **It does not mute the talkback mic on the analog side.** | Architecture of USB Audio Class; [UNVERIFIED] for this unit |
| USB recording channel restriction | Only by blocking the capture PCM node (all capture channels). Per-channel restriction is not available through ALSA device permissions. | [V-SRC] ALSA node model |
| Standalone analog operation | Whether the unit passes analog audio without a computer connected depends on its power design and firmware. Check the manual and test. | [UNVERIFIED] |
| Undocumented capabilities | If the descriptors list vendor-specific interfaces (class 0xFF), AudioGuard flags them as "undocumented protocol; never used". AudioGuard sends **no** vendor requests, firmware updates or EEPROM writes. | [V-SRC] AudioGuard code (`usb.rs` parses cached descriptors only) |

## Suggested verification procedure on real hardware

1. `audioguard usb > bks-descriptors.txt`. Record the capture endpoints
   (`CAPTURE ep 0x8?`) and input terminals (Microphone = 0x0201, Line = 0x0603…).
2. `audioguard lockdown apply --system`, then `audioguard status`. Expect
   "All N ALSA capture nodes are inaccessible to uid …".
3. Play audio through the device. Playback should be unaffected.
4. As your normal user: `arecord -D hw:<card>,0 -f S16_LE -r 48000 -d 1 /dev/null`
   should fail with "Permission denied". (This is the only step that uses a
   recorder, and it records to `/dev/null`.)
5. Press talkback. AudioGuard cannot see this. Listen to the analog outputs to
   learn where talkback goes.
6. `audioguard restore`.

Please contribute the (non-identifying) output of step 1 for your firmware
version to `docs/HARDWARE_COMPATIBILITY.md`.
