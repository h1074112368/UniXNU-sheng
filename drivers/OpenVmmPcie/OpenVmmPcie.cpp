// SPDX-License-Identifier: BSD-2-Clause-Patent
// OpenVmmPcie: the PCIe root bus of the OpenVMM guest, and the reims-graphics device on it.
//
// Four drivers in one kernel image: the interrupt controller of the hypervisor's GICv2m frame
// (OpenVmmGicMsi), the message-interrupt controller IOPCIFamily asks for MSI addresses
// (OpenVmmPcieMSI), the host bridge that enumerates the bus (OpenVmmPcie) and a probe of the
// reims-graphics device up to its first scanout (OpenVmmReimsProbe). With openvmm-gop=1 the firmware's framebuffer
// is moved into that device's scanout room before the display's probes run, so that the legacy display's frames
// land where the host shows them. The IOPCIFamily
// classes they derive from live in the collection kext; the declarations come from the private
// copy of Apple's public IOPCIFamily headers in abi/, which build-openvmm-pcie.py checks against
// the collection (same vtable entries, signed with the same diversities).
//
// Addresses, as the Linux guest measured them (vmhold.py's PCIe flags): ECAM 0xCC000000..0xDC000000,
// root bus windows 0xDC000000..0xE0000000 and 0x80000000..0xC0000000, GICv2m frame 0xEFFE8000 with
// SPI 864..991; an MSI is a 32-bit write of the SPI number to 0xEFFE8040. The device tree nodes are
// /arm-io/gic-mbi and /arm-io/pcie (make_openvmm_adt.py --gic-msi --pcie).
#include <Availability.h>
// The family's public headers annotate declarations for platforms (bridgeos) that the kernel's bundled Availability.h has no table for; the
// declarations are the same without the annotations, and the SDK's <os/availability.h> only adds Swift ones on top of the same macros.
#define __OS_AVAILABILITY__
#undef API_DEPRECATED_WITH_REPLACEMENT
#define API_DEPRECATED_WITH_REPLACEMENT(...)
#include <IOKit/pci/IOPCIPrivate.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOFilterInterruptEventSource.h>
#include <IOKit/IOInterruptController.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMessage.h>
#include <libkern/OSDebug.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/OSKextLib.h>
#include <kern/thread.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context,
                                      uint32_t *readback, uint64_t *router);
extern "C" IOReturn armcpu_spi_mask(uint32_t intid, bool masked);
extern "C" uint64_t armcpu_spi_count(uint32_t intid);
// The macOS 27.3 kernel patch macos-console-redirect.patch: hand the console's video to another framebuffer.
extern "C" int PE_set_console_video(const PE_Video *info) __attribute__((weak_import));
// drivers/OpenVmmRgfx (native_openvmm_rgfx_start): takes the reims device with the full control-ring core and the Metal
// accelerator when built in; false (or absent) leaves the device to OpenVmmReimsProbe.
extern "C" bool native_openvmm_rgfx_start(IOPCIDevice *reims) __attribute__((weak_import));

// Where the start-up got to, for the serial log and the debugger.
volatile uint32_t openvmm_pcie_stage;
volatile uint32_t openvmm_pcie_spi_taken;

// What /arm-io/pcie names as its device-interrupt-parent.
static const uint32_t kGicMsiPhandle = 0x4d424946;
static const char kGicMsiName[] = "OpenVmmGicMsi";

// * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
// The interrupt controller of the GICv2m SPIs.

class OpenVmmGicMsi : public IOInterruptController {
    OSDeclareDefaultStructors(OpenVmmGicMsi)

    struct Line {
        OpenVmmGicMsi *owner;
        uint32_t intid;
        bool attached;
        IOInterruptVector *volatile vector;
    };
    uint32_t fBase = 0;
    uint32_t fCount = 0;
    Line *fLines = nullptr;

    Line *line(IOInterruptVectorNumber number);
    static void dispatch(void *context);

public:
    bool start(IOService *provider) override;
    void free() override;
    IOReturn handleInterrupt(void *refCon, IOService *nub, int source) override;
    bool vectorCanBeShared(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    int getVectorType(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    void initVector(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    void disableVectorHard(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    void enableVector(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    uint32_t base() const { return fBase; }
    uint32_t count() const { return fCount; }
};

OSDefineMetaClassAndStructors(OpenVmmGicMsi, IOInterruptController)

bool OpenVmmGicMsi::start(IOService *provider)
{
    if (!IOInterruptController::start(provider)) {
        return false;
    }
    // mbi-ranges: the first SPI and how many there are.
    uint32_t base = 864, count = 128;
    OSData *ranges = OSDynamicCast(OSData, provider->getProperty("mbi-ranges"));
    if (ranges == nullptr || ranges->getLength() != sizeof(uint32_t[2])) {
        IOLog("OpenVmmGicMsi: %s has no mbi-ranges, assuming %u+%u\n", provider->getName(), base, count);
    } else {
        const uint32_t *pair = static_cast<const uint32_t *>(ranges->getBytesNoCopy());
        base = pair[0];
        count = pair[1];
    }
    OSArray *memory = provider->getDeviceMemory();
    if (base < 32 || count == 0 || base + count > 1020 || memory == nullptr || memory->getCount() == 0) {
        IOLog("OpenVmmGicMsi: bad frame or mbi-ranges %u+%u\n", base, count);
        return false;
    }
    fBase = base;
    fCount = count;
    fLines = IONewZero(Line, count);
    // The MSI controller hands registerInterrupt and enableInterrupt to this controller, whose
    // IOInterruptController code takes the vector by the nub's specifier: an INTID.
    vectors = IONewZero(IOInterruptVector, base + count);
    if (fLines == nullptr || vectors == nullptr) {
        return false;
    }
    for (uint32_t i = 0; i < base + count; i++) {
        vectors[i].interruptLock = IOLockAlloc();
        if (vectors[i].interruptLock == nullptr) {
            return false;
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        fLines[i].owner = this;
        fLines[i].intid = base + i;
    }
    // The frame is memory index 0 of this service (the nub's reg).
    setDeviceMemory(memory);
    const OSSymbol *name = OSSymbol::withCString(kGicMsiName);
    IOReturn result = getPlatform()->registerInterruptController(const_cast<OSSymbol *>(name), this);
    if (result != kIOReturnSuccess) {
        IOLog("OpenVmmGicMsi: registerInterruptController: 0x%x\n", result);
        name->release();
        return false;
    }
    setProperty("InterruptControllerName", const_cast<OSSymbol *>(name));
    name->release();
    setProperty("AAPL,phandle", const_cast<uint32_t *>(&kGicMsiPhandle), sizeof(kGicMsiPhandle));
    IOLog("OpenVmmGicMsi: INTID %u..%u\n", fBase, fBase + fCount - 1);
    registerService();
    return true;
}

void OpenVmmGicMsi::free()
{
    // Attached lines keep pointers to fLines, so a controller that attached one is never freed.
    if (fLines != nullptr) {
        IODelete(fLines, Line, fCount);
        fLines = nullptr;
    }
    if (vectors != nullptr) {
        for (uint32_t i = 0; i < fBase + fCount; i++) {
            if (vectors[i].interruptLock != nullptr) {
                IOLockFree(vectors[i].interruptLock);
            }
        }
        IODelete(vectors, IOInterruptVector, fBase + fCount);
        vectors = nullptr;
    }
    IOInterruptController::free();
}

OpenVmmGicMsi::Line *OpenVmmGicMsi::line(IOInterruptVectorNumber number)
{
    if (number < 0 || static_cast<uint32_t>(number) < fBase || static_cast<uint32_t>(number) - fBase >= fCount) {
        return nullptr;
    }
    return &fLines[static_cast<uint32_t>(number) - fBase];
}

// One vector of the MSI controller, run from ArmCpu's SPI handler before its EOI.
void OpenVmmGicMsi::dispatch(void *context)
{
    Line *line = static_cast<Line *>(context);
    IOInterruptVector *vector = line->vector;
    if (vector == nullptr) {
        armcpu_spi_mask(line->intid, true);
        return;
    }
    vector->interruptActive = 1;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!vector->interruptDisabledSoft) {
        vector->handler(vector->target, vector->refCon, vector->nub, vector->source);
    } else {
        // Soft disabled: mask the line until enableInterrupt, which sees interruptDisabledHard and calls enableVector.
        vector->interruptDisabledHard = 1;
        armcpu_spi_mask(line->intid, true);
    }
    vector->interruptActive = 0;
}

IOReturn OpenVmmGicMsi::handleInterrupt(void *, IOService *, int)
{
    return kIOReturnSuccess;   // ArmCpu dispatches each line itself
}

bool OpenVmmGicMsi::vectorCanBeShared(IOInterruptVectorNumber, IOInterruptVector *)
{
    return false;
}

int OpenVmmGicMsi::getVectorType(IOInterruptVectorNumber, IOInterruptVector *)
{
    return kIOInterruptTypeEdge;
}

void OpenVmmGicMsi::initVector(IOInterruptVectorNumber number, IOInterruptVector *vector)
{
    Line *entry = line(number);
    if (entry == nullptr) {
        IOLog("OpenVmmGicMsi: vector %d is not an MSI SPI\n", static_cast<int>(number));
        return;
    }
    entry->vector = vector;
    if (!entry->attached) {
        IOReturn result = armcpu_spi_attach(entry->intid, true, &OpenVmmGicMsi::dispatch, entry, nullptr, nullptr);
        if (result != kIOReturnSuccess) {
            IOLog("OpenVmmGicMsi: attach INTID %u: 0x%x\n", entry->intid, result);
            return;
        }
        entry->attached = true;
        openvmm_pcie_spi_taken = entry->intid;
    }
    // armcpu_spi_attach enables the line; a vector starts hard disabled until enableVector.
    armcpu_spi_mask(entry->intid, true);
}

void OpenVmmGicMsi::disableVectorHard(IOInterruptVectorNumber number, IOInterruptVector *)
{
    Line *entry = line(number);
    if (entry != nullptr && entry->attached) {
        armcpu_spi_mask(entry->intid, true);
    }
}

void OpenVmmGicMsi::enableVector(IOInterruptVectorNumber number, IOInterruptVector *)
{
    Line *entry = line(number);
    if (entry != nullptr && entry->attached) {
        armcpu_spi_mask(entry->intid, false);
    }
}

// * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
// The message-interrupt controller IOPCIFamily binds a device's MSI-X table to.

class OpenVmmPcieMSI : public IOPCIMessagedInterruptController {
    OSDeclareDefaultStructors(OpenVmmPcieMSI)

    IOInterruptController *fParent = nullptr;
    IOPhysicalAddress fDoorbell = 0;
    uint32_t fBase = 0;
    uint32_t fCount = 0;

public:
    static OpenVmmPcieMSI *withFrame(IOInterruptController *parent, IOPhysicalAddress frame);
    bool initController(IOInterruptController *parent, IOPhysicalAddress frame);
    void free() override;
    void initVector(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    void enableVector(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    void disableVectorHard(IOInterruptVectorNumber number, IOInterruptVector *vector) override;
    IOReturn handleInterrupt(void *refCon, IOService *nub, int source) override;
    IOPhysicalAddress doorbell() const { return fDoorbell; }
    uint32_t base() const { return fBase; }
    uint32_t count() const { return fCount; }
};

OSDefineMetaClassAndStructors(OpenVmmPcieMSI, IOPCIMessagedInterruptController)

OpenVmmPcieMSI *OpenVmmPcieMSI::withFrame(IOInterruptController *parent, IOPhysicalAddress frame)
{
    OpenVmmPcieMSI *me = OSTypeAlloc(OpenVmmPcieMSI);
    if (me == nullptr) {
        return nullptr;
    }
    if (!me->initController(parent, frame)) {
        me->release();
        return nullptr;
    }
    return me;
}

bool OpenVmmPcieMSI::initController(IOInterruptController *parent, IOPhysicalAddress frame)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(frame, 0x1000);
    IOMemoryMap *map = memory ? memory->map(kIOMapInhibitCache | kIOMapAnywhere) : nullptr;
    if (map == nullptr) {
        IOLog("OpenVmmPcieMSI: cannot map the MSI frame at 0x%llx\n", frame);
        if (memory != nullptr) {
            memory->release();
        }
        return false;
    }
    volatile uint8_t *regs = reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress());
    uint32_t typer = OSReadLittleInt32(regs, 8);
    map->release();
    memory->release();
    // GICv2m MSI_TYPER: bit 31 is set by OpenVMM for the bridge's check; base and count are 13-bit fields.
    if ((typer & 0x80000000) == 0 || parent == nullptr) {
        IOLog("OpenVmmPcieMSI: MSI_TYPER 0x%x\n", typer);
        return false;
    }
    uint32_t count = typer & 0x1fff;
    uint32_t base = (typer >> 16) & 0x1fff;
    if (count == 0 || base < 32 || base + count > 1020) {
        IOLog("OpenVmmPcieMSI: bad MSI frame %u+%u\n", base, count);
        return false;
    }
    if (!IOPCIMessagedInterruptController::init(count, base, 0)) {
        return false;
    }
    fParent = parent;
    fBase = base;
    fCount = count;
    fDoorbell = frame + 0x40;   // SETSPI_NS
    return true;
}

void OpenVmmPcieMSI::free()
{
    IOPCIMessagedInterruptController::free();
}

// The vectors are the parent controller's SPIs: base + the local number.
void OpenVmmPcieMSI::initVector(IOInterruptVectorNumber number, IOInterruptVector *vector)
{
    fParent->initVector(static_cast<IOInterruptVectorNumber>(fBase) + number, vector);
}

void OpenVmmPcieMSI::enableVector(IOInterruptVectorNumber number, IOInterruptVector *vector)
{
    fParent->enableVector(static_cast<IOInterruptVectorNumber>(fBase) + number, vector);
}

void OpenVmmPcieMSI::disableVectorHard(IOInterruptVectorNumber number, IOInterruptVector *vector)
{
    fParent->disableVectorHard(static_cast<IOInterruptVectorNumber>(fBase) + number, vector);
}

IOReturn OpenVmmPcieMSI::handleInterrupt(void *, IOService *, int)
{
    // The parent controller runs the vector's handler itself; nothing comes here.
    IOLog("OpenVmmPcieMSI: unexpected handleInterrupt\n");
    return kIOReturnSuccess;
}

// * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
// The host bridge: ECAM config space and the root bus windows.

class OpenVmmPcie : public IOPCIHostBridge {
    OSDeclareDefaultStructors(OpenVmmPcie)

    static const unsigned kMaxBuses = 256;
    static const IOPhysicalLength kEcamBusSpan = 1 << 20;

    IOPhysicalAddress fEcamBase = 0;
    unsigned fEcamBuses = 0;
    IOLock *fMapLock = nullptr;
    IOMemoryMap *fBusPage[kMaxBuses] = {};
    OpenVmmPcieMSI *fMsi = nullptr;

    volatile uint8_t *functionPage(IOPCIAddressSpace space);

public:
    bool setMsiController(OpenVmmPcieMSI *msi);
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    bool configure(IOService *provider) override;
    IOReturn callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                  void *param3, void *param4) override;
    IODeviceMemory *ioDeviceMemory( void ) override;
    IOPCIAddressSpace getBridgeSpace( void ) override;
    UInt32 configRead32( IOPCIAddressSpace space, UInt8 offset ) override;
    void configWrite32( IOPCIAddressSpace space, UInt8 offset, UInt32 data ) override;
    UInt16 configRead16( IOPCIAddressSpace space, UInt8 offset ) override;
    void configWrite16( IOPCIAddressSpace space, UInt8 offset, UInt16 data ) override;
    UInt8 configRead8( IOPCIAddressSpace space, UInt8 offset ) override;
    void configWrite8( IOPCIAddressSpace space, UInt8 offset, UInt8 data ) override;
};

OSDefineMetaClassAndStructors(OpenVmmPcie, IOPCIHostBridge)

bool OpenVmmPcie::setMsiController(OpenVmmPcieMSI *msi)
{
    if (fMsi != nullptr || msi == nullptr) {
        return false;
    }
    msi->retain();
    fMsi = msi;
    return true;
}

IOService *OpenVmmPcie::probe(IOService *provider, SInt32 *score)
{
    // IOPCIHostBridge::probe makes the bridge's data object.
    if (IOPCIHostBridge::probe(provider, score) == nullptr) {
        return nullptr;
    }
    // reg of /arm-io/pcie is the ECAM: 1 MiB per bus. A bus's window is mapped the first time a function on it is read.
    // getDeviceMemoryWithIndex borrows the provider's memory object; it is not retained for us.
    IODeviceMemory *ecam = provider->getDeviceMemoryWithIndex(0);
    if (ecam == nullptr || ecam->getLength() < (kMaxBuses << 20) || (ecam->getPhysicalAddress() & 0xfffff) != 0 ||
        (fMapLock = IOLockAlloc()) == nullptr) {
        IOLog("OpenVmmPcie: %s has no 256 MiB ECAM at a 1 MiB boundary\n", provider->getName());
        return nullptr;
    }
    fEcamBase = ecam->getPhysicalAddress();
    fEcamBuses = kMaxBuses;
    return this;
}

// The 1 MiB ECAM window of a bus, mapped the first time a function on it is reached.
volatile uint8_t *OpenVmmPcie::functionPage(IOPCIAddressSpace space)
{
    if (space.s.space != 0 || space.s.busNum >= fEcamBuses) {   // 0 is configuration space
        return nullptr;
    }
    uint32_t bus = space.s.busNum;
    IOMemoryMap *map = fBusPage[bus];
    if (map == nullptr) {
        IOLockLock(fMapLock);
        map = fBusPage[bus];
        if (map == nullptr) {
            // A bus is 1 MiB of ECAM: 32 devices of 32 KiB, 8 functions of 4 KiB each.
            IODeviceMemory *window = IODeviceMemory::withRange(fEcamBase + (static_cast<IOPhysicalAddress>(bus) << 20),
                                                                kEcamBusSpan);
            map = window ? window->map(kIOMapInhibitCache | kIOMapAnywhere) : nullptr;
            if (window != nullptr) {
                window->release();
            }
            if (map == nullptr) {
                IOLog("OpenVmmPcie: cannot map the config window of bus %u\n", bus);
            }
            fBusPage[bus] = map;
        }
        IOLockUnlock(fMapLock);
    }
    return map ? reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress()) : nullptr;
}

static size_t functionOffset(IOPCIAddressSpace space, UInt8 offset)
{
    return (static_cast<size_t>(space.s.deviceNum) << 15) | (static_cast<size_t>(space.s.functionNum) << 12) |
           (((static_cast<size_t>(space.es.registerNumExtended) << 8) | offset) & 0xfff);
}

UInt32 OpenVmmPcie::configRead32( IOPCIAddressSpace space, UInt8 offset )
{
    volatile uint8_t *page = (offset & 3) ? nullptr : functionPage(space);
    return page ? OSReadLittleInt32(page, functionOffset(space, offset)) : 0xffffffff;
}

void OpenVmmPcie::configWrite32( IOPCIAddressSpace space, UInt8 offset, UInt32 data )
{
    volatile uint8_t *page = (offset & 3) ? nullptr : functionPage(space);
    if (page != nullptr) {
        OSWriteLittleInt32(page, functionOffset(space, offset), data);
    }
}

UInt16 OpenVmmPcie::configRead16( IOPCIAddressSpace space, UInt8 offset )
{
    volatile uint8_t *page = (offset & 1) ? nullptr : functionPage(space);
    return page ? OSReadLittleInt16(page, functionOffset(space, offset)) : 0xffff;
}

void OpenVmmPcie::configWrite16( IOPCIAddressSpace space, UInt8 offset, UInt16 data )
{
    volatile uint8_t *page = (offset & 1) ? nullptr : functionPage(space);
    if (page != nullptr) {
        OSWriteLittleInt16(page, functionOffset(space, offset), data);
    }
}

UInt8 OpenVmmPcie::configRead8( IOPCIAddressSpace space, UInt8 offset )
{
    volatile uint8_t *page = functionPage(space);
    return page ? page[functionOffset(space, offset)] : 0xff;
}

void OpenVmmPcie::configWrite8( IOPCIAddressSpace space, UInt8 offset, UInt8 data )
{
    volatile uint8_t *page = functionPage(space);
    if (page != nullptr) {
        page[functionOffset(space, offset)] = data;
    }
}

IOPCIAddressSpace OpenVmmPcie::getBridgeSpace( void )
{
    IOPCIAddressSpace space;
    space.bits = 0;
    return space;   // bus 0, device 0, function 0
}

IODeviceMemory *OpenVmmPcie::ioDeviceMemory( void )
{
    return nullptr;   // no I/O port window; memory BARs are guest physical addresses as they are
}

bool OpenVmmPcie::configure(IOService * provider)
{
    // ranges: <flags, PCI address, parent address, size>, 28 bytes each, little endian (the contract
    // Apple's own host bridges use). The windows are where IOPCIFamily may place BARs.
    OSData *ranges = OSDynamicCast(OSData, provider->getProperty("ranges"));
    OSData *addressCells = OSDynamicCast(OSData, provider->getProperty("#address-cells"));
    OSData *sizeCells = OSDynamicCast(OSData, provider->getProperty("#size-cells"));
    if (ranges == nullptr || addressCells == nullptr || sizeCells == nullptr || ranges->getLength() % 28 != 0 ||
        addressCells->getLength() != 4 || sizeCells->getLength() != 4) {
        IOLog("OpenVmmPcie: %s lacks ranges or cells\n", provider->getName());
        return false;
    }
    const uint32_t cells[] = {*static_cast<const uint32_t *>(addressCells->getBytesNoCopy()),
                              *static_cast<const uint32_t *>(sizeCells->getBytesNoCopy())};
    if (cells[0] != 3 || cells[1] != 2) {
        IOLog("OpenVmmPcie: cells %u/%u\n", cells[0], cells[1]);
        return false;
    }
    const uint8_t *bytes = static_cast<const uint8_t *>(ranges->getBytesNoCopy());
    unsigned entries = ranges->getLength() / 28;
    for (unsigned i = 0; i < entries; i++) {
        uint32_t flags = 0;
        uint64_t pci = 0, size = 0;
        memcpy(&flags, bytes + i * 28, 4);
        memcpy(&pci, bytes + i * 28 + 4, 8);
        memcpy(&size, bytes + i * 28 + 20, 8);
        // IOPCIFamily keeps prefetchable BARs in a list of their own: the 64-bit window goes there.
        const bool prefetchable = (flags & 0x40000000) != 0 || ((flags >> 24) & 3) == 3;
        IOLog("OpenVmmPcie: window %u pci 0x%llx..0x%llx%s\n", i, pci, pci + size - 1, prefetchable ? " prefetchable" : "");
        if (size == 0 || !(prefetchable ? addBridgePrefetchableMemoryRange(pci, size)
                                        : addBridgeMemoryRange(pci, size, true))) {
            IOLog("OpenVmmPcie: window %u refused\n", i);
            return false;
        }
    }
    return IOPCIHostBridge::configure(provider);
}

IOReturn OpenVmmPcie::callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1,
                                           void *param2, void *param3, void *param4)
{
    // The family compares the symbol it was handed with the ones it made from these two names.
    if (functionName->isEqualTo("GetMessagedInterruptController") && fMsi != nullptr) {
        *static_cast<IOPCIMessagedInterruptController **>(param2) = fMsi;
        return kIOReturnSuccess;
    }
    if (functionName->isEqualTo("GetMessagedInterruptAddress") && fMsi != nullptr) {
        // param3 is the vector (an SPI number), param4 the message: address low, address high, data.
        uintptr_t vector = reinterpret_cast<uintptr_t>(param3);
        if (vector < fMsi->base() || vector >= fMsi->base() + fMsi->count()) {
            return kIOReturnUnsupported;
        }
        uint32_t *message = static_cast<uint32_t *>(param4);
        message[0] = static_cast<uint32_t>(fMsi->doorbell());
        message[1] = static_cast<uint32_t>(fMsi->doorbell() >> 32);
        message[2] = static_cast<uint32_t>(vector);
        return kIOReturnSuccess;
    }
    return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
}

bool OpenVmmPcie::start(IOService *provider)
{
    if (fMsi == nullptr || !IOPCIHostBridge::start(provider)) {
        return false;
    }
    IOPCIAddressSpace root = getBridgeSpace();
    IOLog("OpenVmmPcie: ECAM 0x%llx, bus 0 device 0 is %04x:%04x, MSI doorbell 0x%llx, SPI %u..%u\n", fEcamBase,
          configRead16(root, kIOPCIConfigVendorID), configRead16(root, kIOPCIConfigDeviceID), fMsi->doorbell(),
          fMsi->base(), fMsi->base() + fMsi->count() - 1);
    return true;
}

void OpenVmmPcie::stop(IOService *provider)
{
    IOPCIHostBridge::stop(provider);
}

void OpenVmmPcie::free()
{
    if (fMsi != nullptr) {
        fMsi->release();
        fMsi = nullptr;
    }
    for (unsigned bus = 0; bus < kMaxBuses; bus++) {
        if (fBusPage[bus] != nullptr) {
            fBusPage[bus]->release();
            fBusPage[bus] = nullptr;
        }
    }
    if (fMapLock != nullptr) {
        IOLockFree(fMapLock);
        fMapLock = nullptr;
    }
    IOPCIHostBridge::free();
}

// * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
// The reims-graphics device (1234:5247) up to its first scanout: the wire's handshake, the display
// listing, vblank notes and a test pattern. reims-vgpu's wire.rs and reims_graphics_wire.h define
// the registers, rings and messages used here; the real driver comes after this probe.

enum : uint32_t {
    kRgfxMagic = 0x58464752, kRgfxVersion = 3,
    kRgfxRegFeaturesLo = 0x008, kRgfxRegFeaturesHi = 0x00c, kRgfxRegStatus = 0x010,
    kRgfxRegRegionSizeLo = 0x014, kRgfxRegRegionSizeHi = 0x018, kRgfxRegDoorbell = 0x020,
    kRgfxRegDriverFeaturesLo = 0x024, kRgfxRegDriverFeaturesHi = 0x028,
    kRgfxRegFeaturesExt = 0x058, kRgfxRegDriverFeaturesExt = 0x05c,
    kRgfxStatusReset = 0, kRgfxStatusDriverReady = 1, kRgfxConsumerAsleep = 1,
    kRgfxMsgPad = 0, kRgfxCmdGetDisplays = 1, kRgfxCmdSetScanout = 2, kRgfxCmdSetVblank = 5,
    kRgfxEvtComplete = 256, kRgfxEvtDisplays = 257, kRgfxEvtVblank = 259,
    kRgfxRingDataSize = 32768, kRgfxRingSpan = 0x10000, kRgfxCompleteOffset = 0x10000,
    kRgfxAllocationsOffset = 0x400000,   // where display 0's scanout room starts, 64 KiB aligned
    kRgfxScanoutSpan = 0x8000000,        // and how long it is
    kRgfxScanoutWidth = 1024, kRgfxScanoutHeight = 768,
};

// Where the probe got to, and what it counted.
volatile uint32_t openvmm_reims_stage, openvmm_reims_interrupts, openvmm_reims_messages, openvmm_reims_vblanks;
volatile uint32_t openvmm_reims_displays, openvmm_reims_scanout_status, openvmm_reims_vblank_status;
// Display 0's scanout room once the firmware's framebuffer was moved into it (openvmm-gop=1), else 0.
static IOPhysicalAddress gScanout;

// Display 0's scanout room as the tree tells it: the start of the 64-bit window of the pcie node, the device's BAR 2.
static IOPhysicalAddress scanoutRoom(IOService *pcie)
{
    OSData *ranges = OSDynamicCast(OSData, pcie->getProperty("ranges"));
    const uint8_t *bytes = ranges ? static_cast<const uint8_t *>(ranges->getBytesNoCopy()) : nullptr;
    if (bytes == nullptr || ranges->getLength() % 28 != 0) {
        return 0;
    }
    for (unsigned i = 0; i < ranges->getLength() / 28; i++) {
        uint32_t flags = 0;
        uint64_t pci = 0, size = 0;
        memcpy(&flags, bytes + i * 28, 4);
        memcpy(&pci, bytes + i * 28 + 4, 8);
        memcpy(&size, bytes + i * 28 + 20, 8);
        const bool prefetchable = (flags & 0x40000000) != 0 || ((flags >> 24) & 3) == 3;
        if (prefetchable && size >= kRgfxAllocationsOffset + kRgfxScanoutSpan) {
            return pci + kRgfxAllocationsOffset;
        }
    }
    return 0;
}

static void count(volatile uint32_t &counter)
{
    __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);
}

// A ring in BAR 2: 256 bytes of header, then 32 KiB of messages, in a 64 KiB span.
struct RgfxRing {
    uint64_t producer;            // the producer's free-running byte count
    uint64_t completedSeqno;
    uint32_t producerWaiting;
    uint32_t reserved14;
    int64_t guestClockOffset;
    uint32_t guestClockBound;
    uint8_t reserved24[28];
    uint64_t consumer;            // the consumer's free-running byte count
    uint8_t reserved48[56];
    uint32_t consumerIdle;        // kRgfxConsumerAsleep while the consumer sleeps
    uint32_t memoryRoom;
    uint8_t reserved88[56];
    uint32_t armed;               // 1 when the guest wants an interrupt on a completion ring
    uint32_t raiseAll;
    uint8_t reservedC8[56];
    uint8_t data[kRgfxRingDataSize];
};
static_assert(sizeof(RgfxRing) == 256 + kRgfxRingDataSize, "ring layout");

struct RgfxMessage { uint32_t type; uint32_t size; uint64_t seqno; };
struct RgfxSetScanout { RgfxMessage header; uint32_t display; uint32_t width; uint32_t height; uint32_t stride; uint64_t offset; };
struct RgfxSetVblank { RgfxMessage header; uint32_t display; uint32_t enabled; };

class OpenVmmReimsProbe : public IOService {
    OSDeclareDefaultStructors(OpenVmmReimsProbe)

    IOMemoryMap *fRegisters = nullptr;
    IOMemoryMap *fRings = nullptr;
    IOMemoryMap *fScanout = nullptr;
    volatile uint8_t *fReg = nullptr;
    RgfxRing *fSubmit = nullptr;
    RgfxRing *fComplete = nullptr;
    uint8_t *fPixels = nullptr;
    IOWorkLoop *fWorkLoop = nullptr;
    IOFilterInterruptEventSource *fMsix = nullptr;
    uint64_t fProducer = 0;
    uint64_t fConsumer = 0;
    uint64_t fSeqno = 0;
    uint64_t fVblankSeqno = 0;
    uint64_t fScanoutSeqno = 0;
    uint32_t fDisplay = 0;
    uint64_t fBadAt = ~0ull;
    uint32_t fBadSize = 0;
    bool fTaken = false;

    uint32_t read(uint32_t offset) const;
    void write(uint32_t offset, uint32_t value) const;
    void post(const void *message, uint32_t bytes);
    void takeCompletions();
    static bool filter(OSObject *owner, IOFilterInterruptEventSource *sender);
    static void action(OSObject *owner, IOInterruptEventSource *sender, int count);

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
};

OSDefineMetaClassAndStructors(OpenVmmReimsProbe, IOService)

// openvmm-reims=0 leaves the device to another driver.
static bool openvmmReimsEnabled()
{
    uint32_t enabled = 1;
    return PE_parse_boot_argn("openvmm-reims", &enabled, sizeof(enabled)) ? enabled != 0 : true;
}

uint32_t OpenVmmReimsProbe::read(uint32_t offset) const
{
    return OSReadLittleInt32(fReg, offset);
}

void OpenVmmReimsProbe::write(uint32_t offset, uint32_t value) const
{
    OSWriteLittleInt32(fReg, offset, value);
}

bool OpenVmmReimsProbe::start(IOService *provider)
{
    IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, provider);
    if (pci == nullptr || !IOService::start(provider)) {
        return false;
    }
    openvmm_reims_stage = 1;
    pci->setMemoryEnable(true);
    pci->setBusMasterEnable(true);
    fRegisters = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0);
    if (fRegisters == nullptr) {
        IOLog("OpenVmmReimsProbe: BAR0 not mapped\n");
        openvmm_reims_stage = 0x100;
        return false;
    }
    fReg = reinterpret_cast<volatile uint8_t *>(fRegisters->getVirtualAddress());
    const uint32_t magic = read(0), version = read(4);
    const uint64_t features = (static_cast<uint64_t>(read(kRgfxRegFeaturesHi)) << 32) | read(kRgfxRegFeaturesLo);
    const uint64_t regionSize = (static_cast<uint64_t>(read(kRgfxRegRegionSizeHi)) << 32) | read(kRgfxRegRegionSizeLo);
    IOLog("OpenVmmReimsProbe: magic %08x version %u features %016llx ext %08x region 0x%llx status %u\n", magic, version,
          features, read(kRgfxRegFeaturesExt), regionSize, read(kRgfxRegStatus));
    if (magic != kRgfxMagic || version != kRgfxVersion) {
        openvmm_reims_stage = 0x200;
        return false;
    }
    openvmm_reims_stage = 2;
    // The rings and display 0's scanout, mapped write-back like the RAM they are for the host.
    IODeviceMemory *region = pci->getDeviceMemoryWithRegister(kIOPCIConfigBaseAddress2);
    const IOPhysicalAddress base = region ? region->getPhysicalAddress() : 0;
    const IOPhysicalLength length = region ? region->getLength() : 0;
    const IOPhysicalLength pixels = kRgfxScanoutWidth * kRgfxScanoutHeight * 4;
    if (base == 0 || length < kRgfxAllocationsOffset + pixels || regionSize > length) {
        IOLog("OpenVmmReimsProbe: BAR2 is 0x%llx bytes at 0x%llx, the region 0x%llx\n", length, base, regionSize);
        openvmm_reims_stage = 0x300;
        return false;
    }
    IODeviceMemory *span = IODeviceMemory::withRange(base, 2 * kRgfxRingSpan);
    fRings = span ? span->map(kIOMapAnywhere | kIOMapCopybackCache) : nullptr;
    if (span != nullptr) {
        span->release();
    }
    span = IODeviceMemory::withRange(base + kRgfxAllocationsOffset, pixels);
    fScanout = span ? span->map(kIOMapAnywhere | kIOMapCopybackCache) : nullptr;
    if (span != nullptr) {
        span->release();
    }
    if (fRings == nullptr || fScanout == nullptr) {
        IOLog("OpenVmmReimsProbe: BAR2 not mapped\n");
        openvmm_reims_stage = 0x400;
        return false;
    }
    fSubmit = reinterpret_cast<RgfxRing *>(fRings->getVirtualAddress());
    fComplete = reinterpret_cast<RgfxRing *>(fRings->getVirtualAddress() + kRgfxCompleteOffset);
    fPixels = reinterpret_cast<uint8_t *>(fScanout->getVirtualAddress());
    // MSI-X vector 0 is the device's first message-signalled interrupt.
    int msix = -1;
    for (int i = 0;; i++) {
        int type = 0;
        if (pci->getInterruptType(i, &type) != kIOReturnSuccess) {
            break;
        }
        if (type & (kIOInterruptTypePCIMessaged | kIOInterruptTypePCIMessagedX)) {
            msix = i;
            break;
        }
    }
    if (msix >= 0 && (fWorkLoop = IOWorkLoop::workLoop()) != nullptr) {
        fMsix = IOFilterInterruptEventSource::filterInterruptEventSource(this, action, filter, pci, msix);
    }
    if (fMsix == nullptr || fWorkLoop->addEventSource(fMsix) != kIOReturnSuccess) {
        IOLog("OpenVmmReimsProbe: no messaged interrupt (index %d)\n", msix);
        openvmm_reims_stage = 0x500;
        return false;
    }
    openvmm_reims_stage = 3;
    // From scratch: reset, take none of the optional features, take the rings' counters as they
    // stand, arm the completion ring and say the driver is ready.
    fTaken = true;
    write(kRgfxRegStatus, kRgfxStatusReset);
    write(kRgfxRegDriverFeaturesLo, 0);
    write(kRgfxRegDriverFeaturesHi, 0);
    __builtin_arm_dsb(0xf);
    fProducer = __atomic_load_n(&fSubmit->producer, __ATOMIC_ACQUIRE);
    fConsumer = __atomic_load_n(&fComplete->producer, __ATOMIC_ACQUIRE);
    __atomic_store_n(&fComplete->consumer, fConsumer, __ATOMIC_RELEASE);
    fComplete->armed = 1;
    __builtin_arm_dsb(0xf);
    (void)__atomic_load_n(&fComplete->producer, __ATOMIC_ACQUIRE);
    write(kRgfxRegStatus, kRgfxStatusDriverReady);
    fMsix->enable();
    IOLog("OpenVmmReimsProbe: ready, driver features %016llx ext %x, ring 0 producer %llu consumer %llu idle %u, "
          "completion producer %llu armed %u\n",
          (static_cast<uint64_t>(read(kRgfxRegDriverFeaturesHi)) << 32) | read(kRgfxRegDriverFeaturesLo),
          read(kRgfxRegDriverFeaturesExt), fProducer, __atomic_load_n(&fSubmit->consumer, __ATOMIC_ACQUIRE),
          fSubmit->consumerIdle, fConsumer, fComplete->armed);
    const RgfxMessage displays = {kRgfxCmdGetDisplays, sizeof(displays), ++fSeqno};
    post(&displays, sizeof(displays));
    // The answer comes on the work loop; this is the report thread.
    for (unsigned i = 0; i < 300 && openvmm_reims_displays == 0; i++) {
        IOSleep(10);
    }
    if (openvmm_reims_displays == 0) {
        IOLog("OpenVmmReimsProbe: no display listing: messages %u interrupts %u, completion producer %llu consumer %llu\n",
              openvmm_reims_messages, openvmm_reims_interrupts,
              __atomic_load_n(&fComplete->producer, __ATOMIC_ACQUIRE), fConsumer);
        openvmm_reims_stage = 0x600;
        return true;
    }
    openvmm_reims_stage = 4;
    openvmm_reims_scanout_status = 0xffffffff;
    openvmm_reims_vblank_status = 0xffffffff;
    const RgfxSetVblank vblank = {{kRgfxCmdSetVblank, sizeof(vblank), fVblankSeqno = ++fSeqno}, fDisplay, 1};
    post(&vblank, sizeof(vblank));
    // The scanout is the firmware's framebuffer where that was moved into the room (the host scans the room at
    // its refresh, frame after frame, with nothing to send for it); else a test pattern: colour bars that step
    // in brightness down the screen.
    RgfxSetScanout scanout = {{kRgfxCmdSetScanout, sizeof(scanout), fScanoutSeqno = ++fSeqno}, fDisplay,
                              kRgfxScanoutWidth, kRgfxScanoutHeight, kRgfxScanoutWidth * 4, kRgfxAllocationsOffset};
    PE_Video video = {};
    if (gScanout != 0 && !PE_current_console(&video)) {
        scanout.width = static_cast<uint32_t>(video.v_width);
        scanout.height = static_cast<uint32_t>(video.v_height);
        scanout.stride = static_cast<uint32_t>(video.v_rowBytes);
    } else {
        for (uint32_t y = 0; y < kRgfxScanoutHeight; y++) {
            uint8_t *row = fPixels + y * kRgfxScanoutWidth * 4;
            for (uint32_t x = 0; x < kRgfxScanoutWidth; x++) {
                const uint32_t bar = x * 8 / kRgfxScanoutWidth;
                const uint8_t level = static_cast<uint8_t>(0x40 + (y * 0xbf / kRgfxScanoutHeight));
                const uint8_t red = (bar & 1) ? level : 0, green = (bar & 2) ? level : 0, blue = (bar & 4) ? level : 0;
                row[x * 4 + 0] = blue;
                row[x * 4 + 1] = green;
                row[x * 4 + 2] = red;
                row[x * 4 + 3] = 0xff;
            }
        }
    }
    __builtin_arm_dsb(0xf);
    post(&scanout, sizeof(scanout));
    for (unsigned i = 0; i < 100 && (openvmm_reims_scanout_status == 0xffffffff || openvmm_reims_vblank_status == 0xffffffff); i++) {
        IOSleep(10);
    }
    openvmm_reims_stage = 5;
    IOLog("OpenVmmReimsProbe: scanout %ux%u, row %u, at 0x%x: status %u, vblank status %u, %u vblanks, %u messages, %u interrupts\n",
          scanout.width, scanout.height, scanout.stride, kRgfxAllocationsOffset, openvmm_reims_scanout_status,
          openvmm_reims_vblank_status, openvmm_reims_vblanks, openvmm_reims_messages, openvmm_reims_interrupts);
    return true;
}

// A message on the control submission ring; the doorbell wakes the host when it sleeps.
void OpenVmmReimsProbe::post(const void *message, uint32_t bytes)
{
    uint32_t offset = static_cast<uint32_t>(fProducer % kRgfxRingDataSize);
    if (kRgfxRingDataSize - offset < bytes) {
        const RgfxMessage pad = {kRgfxMsgPad, kRgfxRingDataSize - offset, 0};   // to the ring's end
        memcpy(fSubmit->data + offset, &pad, sizeof(pad));
        fProducer += kRgfxRingDataSize - offset;
        offset = 0;
    }
    memcpy(fSubmit->data + offset, message, bytes);
    fProducer += bytes;
    __atomic_store_n(&fSubmit->producer, fProducer, __ATOMIC_RELEASE);
    __builtin_arm_dsb(0xf);
    if (fSubmit->consumerIdle == kRgfxConsumerAsleep) {
        write(kRgfxRegDoorbell, 0);
    }
}

// On the work loop: what the host posted on the completion ring, then the ring is armed again.
void OpenVmmReimsProbe::takeCompletions()
{
    RgfxRing *ring = fComplete;
    uint64_t producer = __atomic_load_n(&ring->producer, __ATOMIC_ACQUIRE);
    while (fConsumer != producer) {
        const uint64_t offset = fConsumer % kRgfxRingDataSize;
        const uint8_t *body = ring->data + offset;
        // Type and size first: a PAD at the ring's end may be those 8 bytes alone (no seqno).
        uint32_t type = 0, size = 0;
        memcpy(&type, body, 4);
        memcpy(&size, body + 4, 4);
        const uint32_t least = type == kRgfxMsgPad ? 8 : sizeof(RgfxMessage);
        if (size < least || (size & 7) != 0 || size > kRgfxRingDataSize - offset || size > producer - fConsumer) {
            if (fBadAt != offset || fBadSize != size) {
                fBadAt = offset;
                fBadSize = size;
                IOLog("OpenVmmReimsProbe: bad message type %u, %u bytes at %llu (producer %llu)\n", type, size, fConsumer,
                      producer);
            }
            break;
        }
        if (type == kRgfxMsgPad) {
            fConsumer += size;
            continue;
        }
        RgfxMessage header;
        memcpy(&header, body, sizeof(header));
        fConsumer += header.size;
        count(openvmm_reims_messages);
        if (header.type == kRgfxEvtDisplays && openvmm_reims_displays == 0) {
            uint32_t count = 0;
            memcpy(&count, body + 16, 4);
            openvmm_reims_displays = count;
            const uint8_t *at = body + 20;
            for (uint32_t i = 0; i < count && i < 8 && at + 16 <= body + header.size; i++) {
                uint32_t entry[4];
                memcpy(entry, at, 16);
                at += 16;
                uint32_t mode[3] = {0, 0, 0};
                if (entry[3] != 0 && at + 12 <= body + header.size) {
                    memcpy(mode, at, 12);
                }
                IOLog("OpenVmmReimsProbe: display %u %s, %u modes, first %ux%u at %u mHz\n", entry[0],
                      entry[1] ? "connected" : "disconnected", entry[3], mode[0], mode[1], mode[2]);
                at += 12ull * entry[3];
                if (i == 0) {
                    fDisplay = entry[0];
                }
            }
        } else if (header.type == kRgfxEvtComplete) {
            uint32_t status = 0xffffffff;
            memcpy(&status, body + 16, 4);
            if (header.seqno == fVblankSeqno) {
                openvmm_reims_vblank_status = status;
            } else if (header.seqno == fScanoutSeqno) {
                openvmm_reims_scanout_status = status;
            }
            IOLog("OpenVmmReimsProbe: command %llu complete, status %u\n", header.seqno, status);
        } else if (header.type == kRgfxEvtVblank) {
            count(openvmm_reims_vblanks);
        } else {
            IOLog("OpenVmmReimsProbe: event %u, %u bytes, seqno %llu\n", header.type, header.size, header.seqno);
        }
        producer = __atomic_load_n(&ring->producer, __ATOMIC_ACQUIRE);
    }
    __atomic_store_n(&ring->consumer, fConsumer, __ATOMIC_RELEASE);
    __builtin_arm_dsb(0xf);
    ring->armed = 1;
    __builtin_arm_dsb(0xf);
    (void)__atomic_load_n(&ring->producer, __ATOMIC_ACQUIRE);
}

bool OpenVmmReimsProbe::filter(OSObject *, IOFilterInterruptEventSource *)
{
    count(openvmm_reims_interrupts);
    return true;
}

void OpenVmmReimsProbe::action(OSObject *owner, IOInterruptEventSource *, int)
{
    static_cast<OpenVmmReimsProbe *>(owner)->takeCompletions();
}

void OpenVmmReimsProbe::stop(IOService *provider)
{
    if (fTaken) {
        fTaken = false;
        fMsix->disable();
        write(kRgfxRegStatus, kRgfxStatusReset);
    }
    IOService::stop(provider);
}

void OpenVmmReimsProbe::free()
{
    if (fMsix != nullptr) {
        fWorkLoop->removeEventSource(fMsix);
        fMsix->release();
        fMsix = nullptr;
    }
    if (fWorkLoop != nullptr) {
        fWorkLoop->release();
        fWorkLoop = nullptr;
    }
    IOMemoryMap *maps[] = {fRings, fScanout, fRegisters};
    for (unsigned i = 0; i < 3; i++) {
        if (maps[i] != nullptr) {
            maps[i]->release();
        }
    }
    fRings = fScanout = fRegisters = nullptr;
    IOService::free();
}

// * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
// Start-up: package/SourceStorage.cpp calls both. The classes once IOPCIFamily is loaded, with the
// storage classes; the bus once the platform expert exists.

extern void native_openvmm_pcie_static_init(void) __asm__("__GLOBAL__sub_I_OpenVmmPcie.cpp");

// The started host bridge and probe, kept for good (the interrupt controller is kept the same way:
// its allocation reference is never released).
static IOService *gPcieBridge;
static OpenVmmReimsProbe *gReimsProbe;

// The service named name at or below parent in the service plane, retained: the nearest first, to a
// limited depth. (ArmDTPlatform hangs the /arm-io devices' nubs below itself, three entries below
// IOKit's root nub.)
static IOService *serviceNamed(IOService *parent, const char *name, unsigned depth)
{
    OSIterator *iterator = parent->getChildIterator(gIOServicePlane);
    if (iterator == nullptr) {
        return nullptr;
    }
    IOService *found = nullptr;
    OSObject *object;
    while (found == nullptr && (object = iterator->getNextObject()) != nullptr) {
        IOService *service = OSDynamicCast(IOService, object);
        if (service != nullptr && strcmp(service->getName(), name) == 0) {
            found = service;
            service->retain();
        }
    }
    if (found == nullptr && depth > 1) {
        iterator->reset();
        while (found == nullptr && (object = iterator->getNextObject()) != nullptr) {
            IOService *service = OSDynamicCast(IOService, object);
            if (service != nullptr) {
                found = serviceNamed(service, name, depth - 1);
            }
        }
    }
    iterator->release();
    return found;
}

// The names of a service's direct children, for the serial log when a node is missing.
static void logChildren(IOService *parent, const char *what)
{
    OSIterator *iterator = parent->getChildIterator(gIOServicePlane);
    if (iterator == nullptr) {
        IOLog("OpenVmmPcie: %s %s has no children\n", parent->getMetaClass()->getClassName(), what);
        return;
    }
    char names[512];
    unsigned count = 0, used = snprintf(names, sizeof(names), "%s %s:", parent->getMetaClass()->getClassName(), what);
    OSObject *object;
    while (used < sizeof(names) - 2 && (object = iterator->getNextObject()) != nullptr) {
        IOService *service = OSDynamicCast(IOService, object);
        if (service != nullptr) {
            used += static_cast<unsigned>(snprintf(names + used, sizeof(names) - used, " %s", service->getName()));
            count++;
        }
    }
    iterator->release();
    IOLog("OpenVmmPcie: %s (%u)\n", names, count);
}

// Every PCI function below the bridge in the service plane, for the serial log: identity, driver, and
// for a bridge its buses and the express link.
static void logFunctions(IOService *root, unsigned &seen)
{
    OSIterator *iterator = root->getChildIterator(gIOServicePlane);
    if (iterator == nullptr) {
        return;
    }
    OSObject *object;
    while ((object = iterator->getNextObject()) != nullptr) {
        IOService *service = OSDynamicCast(IOService, object);
        if (service == nullptr) {
            continue;
        }
        IOPCIDevice *device = OSDynamicCast(IOPCIDevice, service);
        if (device != nullptr) {
            const uint8_t header = device->configRead8(kIOPCIConfigHeaderType);
            IOLog("OpenVmmPcie: %02x:%02x.%x %04x:%04x class %06x rev %02x header %02x, driver %s, command %04x\n",
                  device->getBusNumber(), device->getDeviceNumber(), device->getFunctionNumber(),
                  device->configRead16(kIOPCIConfigVendorID), device->configRead16(kIOPCIConfigDeviceID),
                  device->configRead32(kIOPCIConfigRevisionID) >> 8, device->configRead8(kIOPCIConfigRevisionID), header,
                  service->getClient() ? service->getClient()->getName() : "none", device->configRead16(kIOPCIConfigCommand));
            if ((header & 0x7f) == 1) {
                IOLog("OpenVmmPcie: %02x:%02x.%x bridge bus %02x..%02x, control %04x, io %04x, mem %04x/%04x, pref %04x/%04x\n",
                      device->getBusNumber(), device->getDeviceNumber(), device->getFunctionNumber(), device->configRead8(0x18),
                      device->configRead8(0x1a), device->configRead16(0x3e), device->configRead16(0x1c),
                      device->configRead16(0x20), device->configRead16(0x22), device->configRead16(0x24),
                      device->configRead16(0x26));
            }
            uint8_t capability = device->configRead8(0x34);
            for (unsigned hops = 0; hops < 48 && capability >= 0x40; hops++) {
                const uint8_t kind = device->configRead8(capability);
                if (kind == 0x10) {
                    IOLog("OpenVmmPcie: %02x:%02x.%x express cap %02x link %04x slot %04x root %u\n", device->getBusNumber(),
                          device->getDeviceNumber(), device->getFunctionNumber(), capability, device->configRead16(capability + 0x12),
                          device->configRead16(capability + 0x1a), device->configRead32(capability + 4) >> 16 & 0xf);
                    break;
                }
                capability = device->configRead8(capability + 1);
            }
            seen++;
        }
        logFunctions(service, seen);
    }
    iterator->release();
}

// The first PCI function below the bridge with the given identity, retained.
static IOPCIDevice *findDevice(IOService *root, uint16_t vendor, uint16_t identity)
{
    OSIterator *iterator = root->getChildIterator(gIOServicePlane);
    IOPCIDevice *found = nullptr;
    if (iterator == nullptr) {
        return nullptr;
    }
    OSObject *object;
    while ((object = iterator->getNextObject()) != nullptr) {
        IOService *service = OSDynamicCast(IOService, object);
        if (service == nullptr) {
            continue;
        }
        IOPCIDevice *device = OSDynamicCast(IOPCIDevice, service);
        if (device != nullptr && device->configRead16(kIOPCIConfigVendorID) == vendor &&
            device->configRead16(kIOPCIConfigDeviceID) == identity) {
            found = device;
            device->retain();
            break;
        }
        found = findDevice(service, vendor, identity);
        if (found != nullptr) {
            break;
        }
    }
    iterator->release();
    return found;
}

static void openvmmPcieReport(void *context, wait_result_t);

// openvmm-pcie=0 leaves the bus alone.
static bool openvmmPcieEnabled()
{
    uint32_t enabled = 1;
    return PE_parse_boot_argn("openvmm-pcie", &enabled, sizeof(enabled)) ? enabled != 0 : true;
}

extern "C" void native_openvmm_pcie_register(void);

void native_openvmm_pcie_register(void)
{
    if (openvmm_pcie_stage != 0 || !openvmmPcieEnabled()) {
        return;
    }
    openvmm_pcie_stage = 1;
    // The classes this driver derives from are the collection's; make sure the family's code is loaded.
    OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOPCIFamily");
    const OSSymbol *name = OSSymbol::withCString("IOPCIHostBridge");
    const OSMetaClass *family = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name != nullptr) {
        name->release();
    }
    if (family == nullptr) {
        IOLog("OpenVmmPcie: IOPCIFamily load failed %x\n", status);
        openvmm_pcie_stage = 0x100;
        return;
    }
    // Our classes' static constructors (the archive carries them as a late object).
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (handle == nullptr) {
        openvmm_pcie_stage = 0x200;
        return;
    }
    native_openvmm_pcie_static_init();
    kern_return_t meta = OSMetaClass::postModLoad(handle);
    if (meta != KERN_SUCCESS) {
        IOLog("OpenVmmPcie: postModLoad %x\n", meta);
        openvmm_pcie_stage = 0x300;
        return;
    }
    openvmm_pcie_stage = 2;
}

extern "C" void native_openvmm_pcie_start(IOService *platform);

void native_openvmm_pcie_start(IOService *platform)
{
    if (openvmm_pcie_stage != 2 || platform == nullptr) {
        return;
    }
    openvmm_pcie_stage = 3;
    // The nubs of /arm-io's devices are the platform expert's children (ArmDTPlatform::createDeviceNubs);
    // the service the storage start waited for may be IOKit's root nub, above the expert.
    IOService *roots[] = {IOService::getPlatform(), platform};
    IOService *mbi = nullptr, *pcie = nullptr;
    for (unsigned i = 0; i < 2 && (mbi == nullptr || pcie == nullptr); i++) {
        if (roots[i] == nullptr) {
            continue;
        }
        if (mbi == nullptr) {
            mbi = serviceNamed(roots[i], "gic-mbi", 4);
        }
        if (pcie == nullptr) {
            pcie = serviceNamed(roots[i], "pcie", 4);
        }
    }
    if (mbi == nullptr || pcie == nullptr) {
        IOLog("OpenVmmPcie: no %s node\n", mbi == nullptr ? "gic-mbi" : "pcie");
        logChildren(roots[0] != nullptr ? roots[0] : platform, "children");
        if (roots[0] != nullptr && platform != nullptr && roots[0] != platform) {
            logChildren(platform, "children");
        }
        openvmm_pcie_stage = 0x400;
        OSSafeReleaseNULL(mbi);
        OSSafeReleaseNULL(pcie);
        return;
    }
    openvmm_pcie_stage = 4;
    // openvmm-gop=1: the firmware's framebuffer moves into the device's scanout room, where the legacy display's
    // frames then land for the host to show. It happens here, ahead of the display's probes, needing nothing from
    // the bus; the probe has the device scan the room once the bus is up. PE_state is read-only after lockdown,
    // so the console's video is handed over through the redirect the macOS 27.3 kernel patch adds.
    unsigned redirect = 0;
    if (PE_parse_boot_argn("openvmm-gop", &redirect, sizeof(redirect)) && redirect == 1 && openvmmReimsEnabled()) {
        const IOPhysicalAddress room = scanoutRoom(pcie);
        PE_Video video = {};
        const bool haveVideo = room != 0 && !PE_current_console(&video) && video.v_baseAddr != 0;
        if (haveVideo) {
            // openvmm-gop-width and openvmm-gop-height: the mode the scanout room takes in place of the firmware's
            // 1024 x 768 GOP mode, so that the guest's desktop is drawn a guest pixel to a physical pixel. The
            // frame lands in the room (128 MiB), not in the firmware's framebuffer.
            unsigned gopWidth = 0, gopHeight = 0;
            PE_parse_boot_argn("openvmm-gop-width", &gopWidth, sizeof(gopWidth));
            PE_parse_boot_argn("openvmm-gop-height", &gopHeight, sizeof(gopHeight));
            if (gopWidth >= 640 && gopHeight >= 480 && gopWidth <= 16384 && gopHeight <= 16384) {
                video.v_width = gopWidth;
                video.v_height = gopHeight;
                video.v_rowBytes = static_cast<uint64_t>(gopWidth) * 4;
            }
        }
        if (haveVideo && video.v_width != 0 &&
            video.v_height != 0 && video.v_depth == 32 && video.v_rotate == 0 && video.v_rowBytes >= video.v_width * 4 &&
            (video.v_rowBytes & 3) == 0 && video.v_rowBytes <= kRgfxScanoutSpan / video.v_height) {
            if (&PE_set_console_video != nullptr) {
                const IOPhysicalAddress old = video.v_baseAddr;
                video.v_baseAddr = room;
                PE_set_console_video(&video);
                gScanout = room;
                IOLog("OpenVmmPcie: framebuffer 0x%llx, %lu x %lu, row %llu: it is now the scanout at 0x%llx\n",
                      (unsigned long long)old, (unsigned long)video.v_width, (unsigned long)video.v_height,
                      (unsigned long long)video.v_rowBytes, (unsigned long long)room);
            } else {
                IOLog("OpenVmmPcie: openvmm-gop=1, but this kernel has no PE_set_console_video\n");
            }
        } else {
            IOLog("OpenVmmPcie: openvmm-gop=1, but the scanout room is 0x%llx and the framebuffer 0x%llx, %lu x %lu x %lu, "
                  "row %llu, rotated %lu\n", (unsigned long long)room, (unsigned long long)video.v_baseAddr,
                  (unsigned long)video.v_width, (unsigned long)video.v_height, (unsigned long)video.v_depth,
                  (unsigned long long)video.v_rowBytes, (unsigned long)video.v_rotate);
        }
    }
    OpenVmmGicMsi *gic = OSTypeAlloc(OpenVmmGicMsi);
    const char *step = (gic == nullptr || !gic->init()) ? "init" : !gic->attach(mbi) ? "attach" : !gic->start(mbi) ? "start" : nullptr;
    if (step != nullptr) {
        IOLog("OpenVmmGicMsi: %s failed\n", step);
        openvmm_pcie_stage = 0x500;
        OSSafeReleaseNULL(gic);
        OSSafeReleaseNULL(mbi);
        OSSafeReleaseNULL(pcie);
        return;
    }
    openvmm_pcie_stage = 5;
    // The frame is reg of the gic-mbi node (the provider's memory object is borrowed, not retained).
    IOPhysicalAddress frame = 0xEFFE8000;
    IODeviceMemory *frameMemory = mbi->getDeviceMemoryWithIndex(0);
    if (frameMemory != nullptr && frameMemory->getLength() == 0x1000) {
        frame = frameMemory->getPhysicalAddress();
    }
    OpenVmmPcieMSI *msi = OpenVmmPcieMSI::withFrame(gic, frame);
    openvmm_pcie_stage = 6;
    OpenVmmPcie *bridge = OSTypeAlloc(OpenVmmPcie);
    SInt32 score = 0;
    const char *bridgeStep = nullptr;
    if (msi == nullptr) {
        bridgeStep = "msi";
    } else if (bridge == nullptr) {
        bridgeStep = "alloc";
    } else if (!bridge->setMsiController(msi)) {
        bridgeStep = "msi";
    } else if (!bridge->init(nullptr)) {
        bridgeStep = "init";
    } else if (bridge->probe(pcie, &score) != bridge) {
        bridgeStep = "probe";
    } else if (!bridge->attach(pcie)) {
        bridgeStep = "attach";
    } else if (!bridge->start(pcie)) {
        bridgeStep = "start";
    }
    if (bridgeStep != nullptr) {
        IOLog("OpenVmmPcie: %s failed\n", bridgeStep);
        openvmm_pcie_stage = 0x700;
        OSSafeReleaseNULL(bridge);
        OSSafeReleaseNULL(msi);
        OSSafeReleaseNULL(mbi);
        OSSafeReleaseNULL(pcie);
        return;
    }
    // IOPCIBridge::start registered the bridge itself. The controllers stay up for good; the report
    // thread takes its own reference to the bridge, so one is kept here for the kernel's lifetime.
    gPcieBridge = bridge;
    bridge->retain();
    openvmm_pcie_stage = 8;
    thread_t thread = nullptr;
    if (kernel_thread_start(openvmmPcieReport, bridge, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        bridge->release();
    }
    OSSafeReleaseNULL(msi);
    OSSafeReleaseNULL(mbi);
    OSSafeReleaseNULL(pcie);
}

// Runs with the bridge retained by the caller.
static void openvmmPcieReport(void *context, wait_result_t)
{
    IOService *bridge = static_cast<IOService *>(context);
    IOPCIDevice *reims = nullptr;
    for (unsigned round = 0; round < 60 && (reims = findDevice(bridge, 0x1234, 0x5247)) == nullptr; round++) {
        IOSleep(250);
    }
    unsigned seen = 0;
    logFunctions(bridge, seen);
    if (reims == nullptr) {
        IOLog("OpenVmmPcie: no reims-graphics device on the bus (%u functions)\n", seen);
    } else if (openvmmReimsEnabled()) {
        bool took = false;
        if (&native_openvmm_rgfx_start != nullptr) {
            took = native_openvmm_rgfx_start(reims);
        }
        if (!took) {
        OpenVmmReimsProbe *probe = OSTypeAlloc(OpenVmmReimsProbe);
        const char *step = (probe == nullptr || !probe->init()) ? "init" : !probe->attach(reims) ? "attach" : !probe->start(reims) ? "start" : nullptr;
        if (step != nullptr) {
            IOLog("OpenVmmReimsProbe: %s failed (stage %u)\n", step, openvmm_reims_stage);
            if (probe != nullptr) {
                probe->detach(reims);
                probe->release();
            }
        } else {
            gReimsProbe = probe;
        }
        }
    }
    IOSleep(1500);
    seen = 0;
    logFunctions(bridge, seen);
    IOLog("OpenVmmPcie: %u functions, SPI %u interrupts %llu, stage %u; reims stage %u, %u messages, %u interrupts, "
          "%u vblanks\n", seen, openvmm_pcie_spi_taken,
          openvmm_pcie_spi_taken ? armcpu_spi_count(openvmm_pcie_spi_taken) : 0, openvmm_pcie_stage, openvmm_reims_stage,
          openvmm_reims_messages, openvmm_reims_interrupts, openvmm_reims_vblanks);
    OSSafeReleaseNULL(reims);
    bridge->release();
    openvmm_pcie_stage = 9;
}
