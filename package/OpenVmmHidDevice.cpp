// SPDX-License-Identifier: BSD-2-Clause-Patent
// Virtual keyboard and absolute pointer for the host's window: one IOHIDDevice each, built on the
// IOHIDResource service and driven by the reims-graphics KEY, POINTER_ABS and WHEEL events. macOS's
// own IOHIDEventDriver reads their reports as it reads a USB keyboard's and a USB tablet's, so the
// guest's keyboard layout, key repeat, pointer acceleration and scrolling settings all apply.
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <string.h>

namespace {

// Report 1 is a boot keyboard (modifiers, reserved, six usages); report 2 carries four Consumer
// bits, as NativeHidInput's keyboard does so the generic keyboard personality matches.
const uint8_t kKeyboardDescriptor[] = {
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x03,
    0x19, 0x00, 0x29, 0x65, 0x15, 0x00, 0x25, 0x65,
    0x75, 0x08, 0x95, 0x06, 0x81, 0x00,
    0x85, 0x02, 0x05, 0x0c, 0x09, 0x40, 0x09, 0x30, 0x09, 0xe9, 0x09, 0xea, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x04, 0x81, 0x02,
    0x75, 0x04, 0x95, 0x01, 0x81, 0x03, 0xc0
};

// An absolute mouse: five buttons, absolute X and Y in 0..32767, a relative wheel and AC Pan. Its
// seven-byte report has no report id: buttons, X little-endian, Y little-endian, wheel, pan.
const uint8_t kTabletDescriptor[] = {
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
    0x95, 0x01, 0x75, 0x03, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06,
    0x05, 0x0c, 0x0a, 0x38, 0x02, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06,
    0xc0, 0xc0
};

// A ten-finger Touch Screen collection, as NativeHidInput's digitizer: Tip Switch, Touch Valid (1, or
// IOHIDEventDriver takes the finger for a palm), Contact Identifier, X and Y 0..32767 per finger,
// then Contact Count. Report 3 is one byte of id, sixty of fingers and one of count.
#define FINGER_DESC \
    0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, \
        0x09, 0x47, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03, 0x09, 0x51, 0x75, 0x08, 0x95, \
        0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02, 0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, \
        0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02, 0x09, 0x31, 0x81, 0x02, 0x05, 0x0d, 0xc0

const uint8_t kTouchDescriptor[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x03,
    FINGER_DESC, FINGER_DESC, FINGER_DESC, FINGER_DESC, FINGER_DESC,
    FINGER_DESC, FINGER_DESC, FINGER_DESC, FINGER_DESC, FINGER_DESC,
    0x09, 0x54, 0x75, 0x08, 0x95, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x81, 0x02, 0xc0
};
const uint32_t kTouchFingers = 10;
// Contact identifiers the digitizer report gives fingers, from 0: macOS's touch pipeline takes a
// digitizer contact for a path of its own and refuses any whose identifier is 30 or more
// (BackBoardHIDTouchEventProcessor, MAX_PATH_COUNT).
const uint32_t kTouchContactMax = 30;

enum : uint32_t { kKindKeyboard = 0, kKindTablet = 1, kKindTouch = 2 };
enum : int32_t { kAxisMax = 32767, kFinePerNotch = 2560 };

} // namespace

class OpenVmmHidDevice : public IOHIDDevice {
    OSDeclareDefaultStructors(OpenVmmHidDevice)

    IOWorkLoop *inputLoop = nullptr;
    uint32_t kind = kKindKeyboard;
    uint8_t modifiers = 0;
    uint8_t keys[6] = {};
    uint16_t absX = 0;
    uint16_t absY = 0;
    uint8_t buttons = 0;
    int32_t fineUp = 0;
    int32_t fineLeft = 0;
    int32_t touchPrevRaw[kTouchFingers] = {-1, -1, -1, -1, -1, -1, -1, -1, -1, -1};
    uint8_t touchPrevCid[kTouchFingers] = {};
    uint16_t touchPrevX[kTouchFingers] = {};
    uint16_t touchPrevY[kTouchFingers] = {};
    volatile uint32_t reportsSent = 0;
    volatile uint32_t firstFailure = 0;

    IOReturn submit(const uint8_t *bytes, size_t size) {
        IOBufferMemoryDescriptor *buffer =
            IOBufferMemoryDescriptor::withBytes(bytes, size, kIODirectionNone);
        if (!buffer) return kIOReturnNoMemory;
        IOReturn result = handleReport(buffer, kIOHIDReportTypeInput, 0);
        OSSafeReleaseNULL(buffer);
        if (result == kIOReturnSuccess) {
            if (__atomic_add_fetch(&reportsSent, 1, __ATOMIC_RELAXED) == 1)
                IOLog("OpenVmmHid: first %s report delivered\n",
                      kind == kKindTablet ? "pointer"
                      : kind == kKindTouch ? "touch"
                                           : "keyboard");
        } else if (__atomic_exchange_n(&firstFailure, 1, __ATOMIC_ACQ_REL) == 0) {
            IOLog("OpenVmmHid: handleReport failed 0x%x\n", static_cast<unsigned>(result));
        }
        return result;
    }

    void sendKeyboard() {
        uint8_t report[9];
        report[0] = 1;
        report[1] = modifiers;
        report[2] = 0;
        memcpy(&report[3], keys, sizeof(keys));
        submit(report, sizeof(report));
    }

    void sendTablet(int8_t wheel, int8_t pan) {
        uint8_t report[7];
        report[0] = buttons;
        report[1] = static_cast<uint8_t>(absX & 0xff);
        report[2] = static_cast<uint8_t>(absX >> 8);
        report[3] = static_cast<uint8_t>(absY & 0xff);
        report[4] = static_cast<uint8_t>(absY >> 8);
        report[5] = static_cast<uint8_t>(wheel);
        report[6] = static_cast<uint8_t>(pan);
        submit(report, sizeof(report));
    }

public:
    void setKind(uint32_t value) { kind = value; }

    IOWorkLoop *getWorkLoop() const override { return inputLoop; }
    OSString *newTransportString() const override { return OSString::withCString("Virtual"); }
    // No Apple vendor or product ID: an Apple keyboard's made macOS's AppleHIDKeyboardEventDriver
    // claim the keyboard, and with it the guest's pointer stopped taking reports (measured), while
    // an Apple mouse's did the same to the tablet. The Keyboard Setup Assistant is answered on the
    // guest's side instead (the keyboard type it records in com.apple.keyboardtype.plist).
    OSString *newProductString() const override {
        return OSString::withCString(kind == kKindTablet  ? "OpenVMM Virtual Tablet"
                                     : kind == kKindTouch ? "OpenVMM Virtual Touchscreen"
                                                          : "OpenVMM Virtual Keyboard");
    }

    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
        if (!out) return kIOReturnBadArgument;
        if (kind == kKindTouch)
            *out = IOBufferMemoryDescriptor::withBytes(kTouchDescriptor, sizeof(kTouchDescriptor),
                                                       kIODirectionNone);
        else if (kind == kKindTablet)
            *out = IOBufferMemoryDescriptor::withBytes(kTabletDescriptor, sizeof(kTabletDescriptor),
                                                       kIODirectionNone);
        else
            *out = IOBufferMemoryDescriptor::withBytes(kKeyboardDescriptor,
                                                       sizeof(kKeyboardDescriptor),
                                                       kIODirectionNone);
        return *out ? kIOReturnSuccess : kIOReturnNoMemory;
    }

    // No feature reports: a caller that asks (macOS's Keyboard Setup Assistant queries the keyboard's
    // features as it starts) is answered at once, not left waiting on a report the virtual device
    // never sends.
    IOReturn getReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) override {
        return kIOReturnUnsupported;
    }
    IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) override {
        return kIOReturnSuccess;
    }

    // The built-in display's container UUID, made as NativeLegacyDisplay::containerID makes it:
    // FNV-1a of /chosen/unique-chip-id, then of the label, twice; name-based version bits, RFC 4122
    // variant. macOS's WindowServer ties a digitizer to the display whose container ID equals the
    // digitizer's kUSBContainerID and looks the display up by its displayUUID, the framebuffer's
    // IOMFBUUID.
    void publishContainerID() {
        uint64_t seed = 0;
        if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
            OSData *id = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));
            if (id && id->getLength() >= sizeof(seed)) memcpy(&seed, id->getBytesNoCopy(), sizeof(seed));
            chosen->release();
        }
        static const char label[] = "builtin-display-container";
        uint8_t u[16];
        uint64_t h = 0xcbf29ce484222325ull;
        for (unsigned i = 0; i < 8; ++i) h = (h ^ ((seed >> (8 * i)) & 0xff)) * 0x100000001b3ull;
        for (unsigned half = 0; half < 2; ++half) {
            for (const char *c = label; *c; ++c) h = (h ^ (uint8_t)*c) * 0x100000001b3ull;
            h = (h ^ half) * 0x100000001b3ull;
            for (unsigned i = 0; i < 8; ++i) u[half * 8 + i] = (uint8_t)(h >> (8 * i));
        }
        u[6] = (uint8_t)((u[6] & 0x0f) | 0x50);
        u[8] = (uint8_t)((u[8] & 0x3f) | 0x80);
        char text[37];
        snprintf(text, sizeof(text), "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                 u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13],
                 u[14], u[15]);
        setProperty("kUSBContainerID", text);
        setProperty("displayUUID", text);
    }

    bool start(IOService *provider) override {
        inputLoop = IOWorkLoop::workLoop();
        if (!inputLoop) return false;
        if (!setProperty("HIDDefaultBehavior", true)) return false;
        if (kind == kKindTouch) {
            // Its own digitizer collection: Built-In, DisplayIntegrated and
            // DigitizerCollectionDispatch make IOHIDEventDriver send each report's fingers as one
            // digitizer collection with a child per finger (else each finger is taken for the whole
            // touch set: no two fingers down together); the Digitizer page's Touch Screen usage is
            // its personality, with the built-in display's container ID tying it to that display.
            if (!setProperty("Built-In", true) || !setProperty("DisplayIntegrated", true) ||
                !setProperty("DigitizerCollectionDispatch", true) ||
                !setProperty("PrimaryUsagePage", (unsigned long long)0x0d, 32) ||
                !setProperty("PrimaryUsage", (unsigned long long)0x04, 32))
                return false;
            publishContainerID();
        }
        if (!IOHIDDevice::start(provider)) return false;
        return true;
    }

    void stop(IOService *provider) override { IOHIDDevice::stop(provider); }

    void free() override {
        OSSafeReleaseNULL(inputLoop);
        IOHIDDevice::free();
    }

    void postKey(uint32_t usagePage, uint32_t usage, bool down) {
        if (kind != kKindKeyboard || usagePage != 0x07) return;
        bool changed = false;
        if (usage >= 0xe0 && usage <= 0xe7) {
            const uint8_t bit = static_cast<uint8_t>(1u << (usage - 0xe0));
            const uint8_t next =
                down ? static_cast<uint8_t>(modifiers | bit) : static_cast<uint8_t>(modifiers & ~bit);
            if (next != modifiers) {
                modifiers = next;
                changed = true;
            }
        } else if (usage >= 0x04 && usage <= 0x65) {
            uint32_t at = 6;
            for (uint32_t i = 0; i < 6; ++i) {
                if (keys[i] == usage) {
                    at = i;
                    break;
                }
            }
            if (down) {
                if (at == 6) {
                    for (uint32_t i = 0; i < 6; ++i) {
                        if (keys[i] == 0) {
                            keys[i] = static_cast<uint8_t>(usage);
                            changed = true;
                            break;
                        }
                    }
                }
            } else if (at < 6) {
                for (uint32_t i = at; i < 5; ++i) keys[i] = keys[i + 1];
                keys[5] = 0;
                changed = true;
            }
        }
        if (changed) sendKeyboard();
    }

    void postPointer(int32_t x, int32_t y, uint32_t width, uint32_t height, uint32_t held) {
        if (kind != kKindTablet || width == 0 || height == 0) return;
        if (x < 0) x = 0;
        if (static_cast<uint32_t>(x) >= width) x = static_cast<int32_t>(width - 1);
        if (y < 0) y = 0;
        if (static_cast<uint32_t>(y) >= height) y = static_cast<int32_t>(height - 1);
        absX = width > 1 ? static_cast<uint16_t>(static_cast<uint32_t>(x) * kAxisMax / (width - 1)) : 0;
        absY = height > 1 ? static_cast<uint16_t>(static_cast<uint32_t>(y) * kAxisMax / (height - 1)) : 0;
        buttons = static_cast<uint8_t>(held & 0x1f);
        sendTablet(0, 0);
    }

    void postWheel(int32_t notchesUp, int32_t notchesLeft, int32_t fUp, int32_t fLeft) {
        if (kind != kKindTablet) return;
        int32_t wheel = notchesUp;
        int32_t pan = -notchesLeft;
        if (wheel == 0 && pan == 0) {
            if ((fineUp > 0 && fUp < 0) || (fineUp < 0 && fUp > 0)) fineUp = 0;
            if ((fineLeft > 0 && fLeft < 0) || (fineLeft < 0 && fLeft > 0)) fineLeft = 0;
            fineUp += fUp;
            fineLeft += fLeft;
            wheel = fineUp / kFinePerNotch;
            pan = -(fineLeft / kFinePerNotch);
            fineUp -= wheel * kFinePerNotch;
            fineLeft += pan * kFinePerNotch;
            if (wheel == 0 && pan == 0) return;
        }
        if (wheel > 127) wheel = 127;
        if (wheel < -127) wheel = -127;
        if (pan > 127) pan = 127;
        if (pan < -127) pan = -127;
        sendTablet(static_cast<int8_t>(wheel), static_cast<int8_t>(pan));
    }

    // Every finger on the guest's touchscreen now: the whole set, at pixels of the guest's mode. A
    // finger that was down and is gone lifts at its last place; the rest go down where they are.
    // The host's finger ids are its own (Windows' pass 30), so each is given a small contact
    // identifier, the same from its touch to its lift and no other's.
    void postTouch(const int32_t *xs, const int32_t *ys, const uint32_t *ids, uint32_t count,
                   uint32_t width, uint32_t height) {
        if (kind != kKindTouch || width == 0 || height == 0) return;
        if (count > kTouchFingers) count = kTouchFingers;
        uint8_t report[1 + kTouchFingers * 6 + 1] = {3};
        uint32_t slot = 0;
        int32_t nowRaw[kTouchFingers];
        uint8_t nowCid[kTouchFingers];
        uint16_t nowX[kTouchFingers];
        uint16_t nowY[kTouchFingers];
        uint32_t down = 0;
        bool cidUsed[kTouchContactMax] = {};
        for (uint32_t j = 0; j < kTouchFingers; ++j)
            if (touchPrevRaw[j] >= 0) cidUsed[touchPrevCid[j]] = true;
        for (uint32_t j = 0; j < kTouchFingers; ++j) {
            const int32_t id = touchPrevRaw[j];
            if (id < 0) continue;
            bool kept = false;
            for (uint32_t i = 0; i < count && !kept; ++i) kept = static_cast<int32_t>(ids[i]) == id;
            if (kept || slot >= kTouchFingers) continue;
            uint8_t *f = report + 1 + slot * 6;
            f[0] = 2;  // tip up, valid
            f[1] = touchPrevCid[j];
            f[2] = static_cast<uint8_t>(touchPrevX[j] & 0xff);
            f[3] = static_cast<uint8_t>(touchPrevX[j] >> 8);
            f[4] = static_cast<uint8_t>(touchPrevY[j] & 0xff);
            f[5] = static_cast<uint8_t>(touchPrevY[j] >> 8);
            ++slot;
        }
        for (uint32_t i = 0; i < count; ++i) {
            const int32_t id = static_cast<int32_t>(ids[i]);
            int32_t x = xs[i];
            int32_t y = ys[i];
            if (x < 0) x = 0;
            if (static_cast<uint32_t>(x) >= width) x = static_cast<int32_t>(width - 1);
            if (y < 0) y = 0;
            if (static_cast<uint32_t>(y) >= height) y = static_cast<int32_t>(height - 1);
            const uint16_t nx = width > 1 ? static_cast<uint16_t>(static_cast<uint32_t>(x) * kAxisMax /
                                                                  (width - 1))
                                          : 0;
            const uint16_t ny = height > 1 ? static_cast<uint16_t>(static_cast<uint32_t>(y) * kAxisMax /
                                                                   (height - 1))
                                           : 0;
            bool duplicate = false;
            for (uint32_t k = 0; k < down && !duplicate; ++k) duplicate = nowRaw[k] == id;
            if (duplicate || slot >= kTouchFingers) continue;
            uint8_t cid = 0xff;
            for (uint32_t j = 0; j < kTouchFingers; ++j)
                if (touchPrevRaw[j] == id) {
                    cid = touchPrevCid[j];
                    break;
                }
            if (cid == 0xff)
                for (uint32_t c = 0; c < kTouchContactMax; ++c)
                    if (!cidUsed[c]) {
                        cid = static_cast<uint8_t>(c);
                        cidUsed[c] = true;
                        break;
                    }
            if (cid == 0xff) continue;
            uint8_t *f = report + 1 + slot * 6;
            f[0] = 3;  // tip down, valid
            f[1] = cid;
            f[2] = static_cast<uint8_t>(nx & 0xff);
            f[3] = static_cast<uint8_t>(nx >> 8);
            f[4] = static_cast<uint8_t>(ny & 0xff);
            f[5] = static_cast<uint8_t>(ny >> 8);
            ++slot;
            nowRaw[down] = id;
            nowCid[down] = cid;
            nowX[down] = nx;
            nowY[down] = ny;
            ++down;
        }
        if (slot == 0) return;
        report[1 + kTouchFingers * 6] = static_cast<uint8_t>(slot);
        for (uint32_t j = 0; j < kTouchFingers; ++j) {
            touchPrevRaw[j] = j < down ? nowRaw[j] : -1;
            if (j < down) {
                touchPrevCid[j] = nowCid[j];
                touchPrevX[j] = nowX[j];
                touchPrevY[j] = nowY[j];
            }
        }
        submit(report, sizeof(report));
    }
};

OSDefineMetaClassAndStructors(OpenVmmHidDevice, IOHIDDevice)

static OpenVmmHidDevice *gKeyboard = nullptr;
static OpenVmmHidDevice *gTablet = nullptr;
static OpenVmmHidDevice *gTouch = nullptr;

extern "C" IOService *openvmm_hid_allocate_keyboard(void) {
    OpenVmmHidDevice *device = new OpenVmmHidDevice;
    if (device) device->setKind(kKindKeyboard);
    return device;
}

extern "C" IOService *openvmm_hid_allocate_tablet(void) {
    OpenVmmHidDevice *device = new OpenVmmHidDevice;
    if (device) device->setKind(kKindTablet);
    return device;
}

extern "C" IOService *openvmm_hid_allocate_touch(void) {
    OpenVmmHidDevice *device = new OpenVmmHidDevice;
    if (device) device->setKind(kKindTouch);
    return device;
}

extern "C" void openvmm_hid_publish(IOService *keyboard, IOService *tablet, IOService *touch) {
    if (keyboard)
        __atomic_store_n(&gKeyboard, static_cast<OpenVmmHidDevice *>(keyboard), __ATOMIC_RELEASE);
    if (tablet)
        __atomic_store_n(&gTablet, static_cast<OpenVmmHidDevice *>(tablet), __ATOMIC_RELEASE);
    if (touch)
        __atomic_store_n(&gTouch, static_cast<OpenVmmHidDevice *>(touch), __ATOMIC_RELEASE);
}

extern "C" void openvmm_hid_post_key(uint32_t usage_page, uint32_t usage, uint32_t down) {
    OpenVmmHidDevice *device = __atomic_load_n(&gKeyboard, __ATOMIC_ACQUIRE);
    if (device) device->postKey(usage_page, usage, down != 0);
}

extern "C" void openvmm_hid_post_pointer(int32_t x, int32_t y, uint32_t mode_width,
                                         uint32_t mode_height, uint32_t buttons) {
    OpenVmmHidDevice *device = __atomic_load_n(&gTablet, __ATOMIC_ACQUIRE);
    if (device) device->postPointer(x, y, mode_width, mode_height, buttons);
}

extern "C" void openvmm_hid_post_wheel(int32_t notches_up, int32_t notches_left, int32_t fine_up,
                                       int32_t fine_left) {
    OpenVmmHidDevice *device = __atomic_load_n(&gTablet, __ATOMIC_ACQUIRE);
    if (device) device->postWheel(notches_up, notches_left, fine_up, fine_left);
}

extern "C" void openvmm_hid_post_touch(const int32_t *xs, const int32_t *ys, const uint32_t *ids,
                                       uint32_t count, uint32_t mode_width, uint32_t mode_height) {
    OpenVmmHidDevice *device = __atomic_load_n(&gTouch, __ATOMIC_ACQUIRE);
    if (device) device->postTouch(xs, ys, ids, count, mode_width, mode_height);
}
