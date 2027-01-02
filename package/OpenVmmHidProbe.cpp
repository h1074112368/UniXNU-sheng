// SPDX-License-Identifier: BSD-2-Clause-Patent
// Brings up the OpenVMM virtual keyboard and tablet once IOHIDFamily is loaded: a kernel thread
// waits for IOHIDResource, registers OpenVmmHidDevice's class (as HidInputProbe does for
// NativeHidInput) and attaches one device of each kind to it.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <kern/thread.h>

extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *);
extern kmod_info_t g_kernel_kmod_info;
extern "C" void openvmm_hid_static_init(void) __asm__("__GLOBAL__sub_I_OpenVmmHidDevice.cpp");
extern "C" void rgfx_trackpad_static_init(void) __asm__("__GLOBAL__sub_I_RgfxTrackpadDevice.cpp");
extern "C" IOService *openvmm_hid_allocate_keyboard(void);
extern "C" IOService *openvmm_hid_allocate_tablet(void);
extern "C" IOService *openvmm_hid_allocate_touch(void);
extern "C" void openvmm_hid_publish(IOService *keyboard, IOService *tablet, IOService *touch);

namespace {

IOService *startDevice(IOService *allocated, IOService *resource) {
    IOService *device = allocated;
    if (!device) return nullptr;
    const bool valid = device->metaCast("IOHIDDevice") && device->init();
    const bool attached = valid && device->attach(resource);
    const bool started = attached && device->start(resource);
    if (!started) {
        if (attached) device->detach(resource);
        OSSafeReleaseNULL(device);
        return nullptr;
    }
    return device;
}

void openvmmHidBootstrap(void *, wait_result_t) {
    const kern_return_t family = OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
    const int eventDriver =
        family == 0 ? OSKext::loadKextWithIdentifier("com.apple.iokit.IOHIDEventDriver", true, false,
                                                     kOSKextExcludeNone, kOSKextExcludeNone,
                                                     nullptr)
                    : -1;
    // The trackpad's driver (AppleMultitouchTrackpadHIDEventDriver, in AppleMultitouchDriver.kext): the
    // guest's trackpad device is matched by it when the host has a touchpad for it.
    const int multitouch =
        family == 0 ? OSKext::loadKextWithIdentifier("com.apple.driver.AppleMultitouchDriver", true, false,
                                                     kOSKextExcludeNone, kOSKextExcludeNone,
                                                     nullptr)
                    : -1;
    IOService *resource = nullptr;
    for (uint32_t attempt = 0; attempt < 100 && !resource; ++attempt) {
        OSDictionary *match = IOService::serviceMatching("IOHIDResource");
        if (!match) break;
        resource = IOService::waitForMatchingService(match, 500000000ULL);
        OSSafeReleaseNULL(match);
        if (!resource) IOSleep(100);
    }
    if (!resource) {
        IOLog("OpenVmmHid: no IOHIDResource (IOHIDFamily %d, IOHIDEventDriver %d)\n",
              static_cast<int>(family), eventDriver);
        return;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        IOLog("OpenVmmHid: preModLoad failed\n");
        OSSafeReleaseNULL(resource);
        return;
    }
    openvmm_hid_static_init();
    rgfx_trackpad_static_init();
    const int registered = OSMetaClass::postModLoad(handle);
    if (registered != 0) {
        IOLog("OpenVmmHid: postModLoad failed %d\n", registered);
        OSSafeReleaseNULL(resource);
        return;
    }
    IOService *keyboard = startDevice(openvmm_hid_allocate_keyboard(), resource);
    IOService *tablet = startDevice(openvmm_hid_allocate_tablet(), resource);
    IOService *touch = startDevice(openvmm_hid_allocate_touch(), resource);
    openvmm_hid_publish(keyboard, tablet, touch);
    IOLog("OpenVmmHid: IOHIDFamily %d, IOHIDEventDriver %d, AppleMultitouchDriver %d, keyboard %p, tablet %p, touch %p\n",
          static_cast<int>(family), eventDriver, multitouch, keyboard, tablet, touch);
    OSSafeReleaseNULL(resource);
}

} // namespace

extern "C" void openvmm_hid_probe(void) {
    static int started = 0;
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL) != 0) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(openvmmHidBootstrap, nullptr, &thread) == KERN_SUCCESS)
        thread_deallocate(thread);
}
