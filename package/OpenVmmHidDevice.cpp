// SPDX-License-Identifier: BSD-2-Clause-Patent
// Virtual keyboard and absolute pointer for the host's window: one IOHIDDevice each, built on the
// IOHIDResource service and driven by the reims-graphics KEY, POINTER_ABS and WHEEL events. macOS's
// own IOHIDEventDriver reads their reports as it reads a USB keyboard's and a USB tablet's, so the
// guest's keyboard layout, key repeat, pointer acceleration and scrolling settings all apply.
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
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

enum : uint32_t { kKindKeyboard = 0, kKindTablet = 1 };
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
                      kind == kKindTablet ? "pointer" : "keyboard");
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
    // An Apple identity for the keyboard alone: macOS's Keyboard Setup Assistant treats a keyboard
    // that does not carry an Apple vendor ID as an unknown device and asks the person to identify
    // its layout, and an Apple vendor ID with an Apple keyboard's product ID is a keyboard the
    // system already knows. The tablet keeps its own numbers: given an Apple mouse's, macOS's
    // event driver stopped taking its pointer reports (measured: the cursor stopped moving).
    OSString *newManufacturerString() const override {
        return OSString::withCString(kind == kKindTablet ? "OpenVMM" : "Apple Inc.");
    }
    OSString *newProductString() const override {
        return OSString::withCString(kind == kKindTablet ? "OpenVMM Virtual Tablet" : "Apple Keyboard");
    }
    OSNumber *newVendorIDNumber() const override {
        return kind == kKindTablet ? nullptr : OSNumber::withNumber(0x05acU, 32);
    }
    OSNumber *newProductIDNumber() const override {
        return kind == kKindTablet ? nullptr : OSNumber::withNumber(0x0250U, 32);
    }
    OSNumber *newVersionNumber() const override {
        return kind == kKindTablet ? nullptr : OSNumber::withNumber(0x0100U, 32);
    }

    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
        if (!out) return kIOReturnBadArgument;
        if (kind == kKindTablet)
            *out = IOBufferMemoryDescriptor::withBytes(kTabletDescriptor, sizeof(kTabletDescriptor),
                                                       kIODirectionNone);
        else
            *out = IOBufferMemoryDescriptor::withBytes(kKeyboardDescriptor,
                                                       sizeof(kKeyboardDescriptor),
                                                       kIODirectionNone);
        return *out ? kIOReturnSuccess : kIOReturnNoMemory;
    }

    bool start(IOService *provider) override {
        inputLoop = IOWorkLoop::workLoop();
        if (!inputLoop) return false;
        if (!setProperty("HIDDefaultBehavior", true)) return false;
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
};

OSDefineMetaClassAndStructors(OpenVmmHidDevice, IOHIDDevice)

static OpenVmmHidDevice *gKeyboard = nullptr;
static OpenVmmHidDevice *gTablet = nullptr;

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

extern "C" void openvmm_hid_publish(IOService *keyboard, IOService *tablet) {
    if (keyboard)
        __atomic_store_n(&gKeyboard, static_cast<OpenVmmHidDevice *>(keyboard), __ATOMIC_RELEASE);
    if (tablet)
        __atomic_store_n(&gTablet, static_cast<OpenVmmHidDevice *>(tablet), __ATOMIC_RELEASE);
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
