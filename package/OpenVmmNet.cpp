// SPDX-License-Identifier: BSD-2-Clause-Patent
// macOS: en0 over the host's user-mode network (OpenVMM virtio-net on virtio-mmio; the host's
// consomme backend answers DHCP/DNS and NATs to the host's network). The controller is an
// IOEthernetController of the original IONetworkingFamily, built like ShengEthernet.cpp
// (net-ether-<build>.json): its vtable is the collection's slot for slot, every family import is
// bound to the collection's symbol.
//
// The virtio device is polled. A kernel thread drains the transmit list (outputPacket only queues,
// it must not block), reaps the used rings of both queues and hands received frames to the
// interface (inputPacket). The ADT wires no interrupt for the device, and the packet path never
// arms per-packet timers: the thread sleeps 1 ms when idle and delays a little while there is work.
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/OSAtomic.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <pexpert/pexpert.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <sys/errno.h>
#include <sys/systm.h>
#include <sys/kpi_mbuf.h>
#include <net/kpi_interface.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-anon-enum-enum-conversion"   // the family's headers mix anonymous enums
#define __PRIVATE_SPI__   // the shipped family uses IONetworkController's reserved slots 2-5
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <IOKit/network/IOOutputQueue.h>
#pragma clang diagnostic pop

// The subclasses below are allocated with the sizes these headers give; the build passes the collection's.
static_assert(sizeof(IOEthernetController) == SHENG_ETHERNET_CONTROLLER_SIZE, "IOEthernetController as the collection has it");
static_assert(sizeof(IOEthernetInterface) == SHENG_ETHERNET_INTERFACE_SIZE, "IOEthernetInterface as the collection has it");

extern kmod_info_t g_kernel_kmod_info;
extern "C" void openvmm_net_static_init(void) __asm__("__GLOBAL__sub_I_OpenVmmNet.cpp");
// Result of the probe: 0 not run, 1 started, negative: the step that failed.
extern "C" volatile int openvmm_net_state = 0;

namespace {

constexpr unsigned kQueueSize = 64;
constexpr uint32_t kRxBufferSize = 2048;
constexpr uint32_t kTxBufferSize = 2048;
constexpr unsigned kNetHeader = 12;          // virtio_net_hdr_v1: no offloads, num_buffers 1
constexpr unsigned kMinFrame = 14;
constexpr unsigned kMaxFrame = 1522;         // Ethernet header + 1500 payload + VLAN tag
constexpr unsigned kPendingMax = 256;
constexpr unsigned kQueuePage = 4096;
constexpr unsigned kDescOffset = 0;          // 64 descriptors of 16 bytes
constexpr unsigned kAvailOffset = 1024;      // flags u16, idx u16, ring[64] u16, used_event u16
constexpr unsigned kUsedOffset = 2048;       // flags u16, idx u16, ring[64] { id u32, length u32 }
constexpr uint64_t kLinkSpeed = 1000ULL * 1000 * 1000;

// virtio-mmio registers (virtio 1.2, modern transport).
enum : unsigned {
    kRegMagic = 0x00, kRegVersion = 0x04, kRegDeviceId = 0x08,
    kRegDeviceFeatures = 0x10, kRegDeviceFeaturesSel = 0x14,
    kRegDriverFeatures = 0x20, kRegDriverFeaturesSel = 0x24,
    kRegQueueSel = 0x30, kRegQueueNumMax = 0x34, kRegQueueNum = 0x38, kRegQueueReady = 0x44,
    kRegQueueNotify = 0x50, kRegInterruptStatus = 0x60, kRegInterruptAck = 0x64,
    kRegStatus = 0x70,
    kRegQueueDescLow = 0x80, kRegQueueDriverLow = 0x90, kRegQueueDeviceLow = 0xa0,
    kRegConfig = 0x100,
};
constexpr unsigned kQueueRx = 0, kQueueTx = 1;
constexpr uint32_t kMagic = 0x74726976;      // "virt"
constexpr uint32_t kVersionModern = 2;
constexpr uint32_t kDeviceNet = 1;
constexpr uint32_t kStatusAcknowledge = 1, kStatusDriver = 2, kStatusDriverOk = 4, kStatusFeaturesOk = 8;
constexpr uint32_t kNetFeatureMac = 1u << 5;     // VIRTIO_NET_F_MAC, bank 0
constexpr uint32_t kFeatureVersion1 = 1u << 0;   // VIRTIO_F_VERSION_1, bank 1 (bit 32)
constexpr uint16_t kDescWrite = 2;               // VRING_DESC_F_WRITE

struct Descriptor { uint64_t address; uint32_t length; uint16_t flags; uint16_t next; };
struct UsedElement { uint32_t id; uint32_t length; };
static_assert(sizeof(Descriptor) == 16 && sizeof(UsedElement) == 8, "VirtIO wire layout");

inline void dmaBarrier() { __asm__ volatile ("dmb osh" ::: "memory"); }

struct VirtQueue {
    IOBufferMemoryDescriptor *memory = nullptr;
    uint64_t physical = 0;
    unsigned char *page = nullptr;
    Descriptor *descriptors = nullptr;
    volatile uint16_t *availIndex = nullptr;
    volatile uint16_t *availRing = nullptr;
    volatile uint16_t *usedIndex = nullptr;
    volatile UsedElement *usedRing = nullptr;
    uint16_t nextAvail = 0;
    uint16_t lastUsed = 0;
};

struct OpenVmmNetDevice {
    IOMemoryMap *mapping = nullptr;
    uintptr_t registers = 0;
    uint64_t physical = 0;
    VirtQueue rx, tx;
    IOBufferMemoryDescriptor *rxMemory = nullptr, *txMemory = nullptr;
    unsigned char *rxBuffers = nullptr, *txBuffers = nullptr;
    uint64_t rxPhysical = 0, txPhysical = 0;
    uint8_t mac[6] = {};
    uint8_t txBusy[kQueueSize] = {};
    unsigned txNextSlot = 0;
    uint8_t txScratch[kMaxFrame] = {};
    uint32_t txFrames = 0, rxFrames = 0, txDropped = 0, rxDropped = 0;
    bool ready = false;

    uint32_t read32(unsigned offset) const { return *reinterpret_cast<volatile uint32_t *>(registers + offset); }
    void write32(unsigned offset, uint32_t value)
    {
        *reinterpret_cast<volatile uint32_t *>(registers + offset) = value;
        __asm__ volatile ("dsb oshst" ::: "memory");
    }
    void writeAddress(unsigned offset, uint64_t value)
    {
        write32(offset, static_cast<uint32_t>(value));
        write32(offset + 4, static_cast<uint32_t>(value >> 32));
    }

    bool discover();
    bool open(uint64_t address);
    bool reset();
    bool setupQueue(VirtQueue &queue, unsigned index);
    bool negotiate();
    unsigned reapTx();
    bool sendFrame(const uint8_t *frame, unsigned length);
    unsigned receive(IOEthernetInterface *interface);
    void deliver(IOEthernetInterface *interface, const uint8_t *frame, unsigned length);
    void ackInterrupts();
};

OpenVmmNetDevice gDevice;

bool OpenVmmNetDevice::discover()
{
    IORegistryEntry *armio = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
    if (!armio) return false;
    OSData *ranges = OSDynamicCast(OSData, armio->getProperty("ranges"));
    uint64_t parentBase = 0;
    if (ranges && ranges->getLength() >= 24)
        memcpy(&parentBase, static_cast<const uint8_t *>(ranges->getBytesNoCopy()) + 8, 8);
    if (!parentBase) { armio->release(); return false; }
    OSIterator *iterator = armio->getChildIterator(gIODTPlane);
    armio->release();
    if (!iterator) return false;
    bool found = false;
    while (IORegistryEntry *child = OSDynamicCast(IORegistryEntry, iterator->getNextObject())) {
        OSData *compatible = OSDynamicCast(OSData, child->getProperty("compatible"));
        if (!compatible || compatible->getLength() != 12 ||
            memcmp(compatible->getBytesNoCopy(), "virtio,mmio", 12)) continue;
        OSData *reg = OSDynamicCast(OSData, child->getProperty("reg"));
        if (!reg || reg->getLength() < 16) continue;
        uint64_t offset = 0, size = 0;
        memcpy(&offset, reg->getBytesNoCopy(), 8);
        memcpy(&size, static_cast<const uint8_t *>(reg->getBytesNoCopy()) + 8, 8);
        if (open(parentBase + offset)) { found = true; break; }
    }
    iterator->release();
    return found;
}

bool OpenVmmNetDevice::open(uint64_t address)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(address, 0x1000);
    if (!memory) return false;
    mapping = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
    memory->release();
    if (!mapping || mapping->getLength() < 0x10c) { if (mapping) mapping->release(); mapping = nullptr; return false; }
    registers = static_cast<uintptr_t>(mapping->getVirtualAddress());
    // The disks on the other virtio-mmio slots are the block driver's: leave them alone.
    if (read32(kRegMagic) != kMagic || read32(kRegVersion) != kVersionModern || read32(kRegDeviceId) != kDeviceNet) {
        mapping->release();
        mapping = nullptr;
        registers = 0;
        return false;
    }
    physical = address;
    return negotiate();
}

bool OpenVmmNetDevice::reset()
{
    write32(kRegStatus, 0);
    uint64_t deadline;
    clock_interval_to_deadline(100, kMillisecondScale, &deadline);
    while (read32(kRegStatus) != 0) {
        if (mach_absolute_time() >= deadline) return false;
        IODelay(1);
    }
    return true;
}

bool OpenVmmNetDevice::setupQueue(VirtQueue &queue, unsigned index)
{
    write32(kRegQueueSel, index);
    if (read32(kRegQueueReady) != 0 || read32(kRegQueueNumMax) < kQueueSize) {
        IOLog("OpenVmmNet: queue %u is not free or too small (ready %u, max %u)\n", index, read32(kRegQueueReady), read32(kRegQueueNumMax));
        return false;
    }
    if (!queue.memory) {
        queue.memory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
            static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous), kQueuePage, 4096);
    }
    if (!queue.memory) return false;
    IOByteCount length = 0;
    queue.physical = queue.memory->getPhysicalSegment(0, &length);
    queue.page = static_cast<unsigned char *>(queue.memory->getBytesNoCopy());
    if (!queue.physical || length < kQueuePage || !queue.page) return false;
    bzero(queue.page, kQueuePage);
    queue.descriptors = reinterpret_cast<Descriptor *>(queue.page + kDescOffset);
    queue.availIndex = reinterpret_cast<volatile uint16_t *>(queue.page + kAvailOffset + 2);
    queue.availRing = reinterpret_cast<volatile uint16_t *>(queue.page + kAvailOffset + 4);
    queue.usedIndex = reinterpret_cast<volatile uint16_t *>(queue.page + kUsedOffset + 2);
    queue.usedRing = reinterpret_cast<volatile UsedElement *>(queue.page + kUsedOffset + 4);
    write32(kRegQueueNum, kQueueSize);
    writeAddress(kRegQueueDescLow, queue.physical + kDescOffset);
    writeAddress(kRegQueueDriverLow, queue.physical + kAvailOffset);
    writeAddress(kRegQueueDeviceLow, queue.physical + kUsedOffset);
    write32(kRegQueueReady, 1);
    return true;
}

bool OpenVmmNetDevice::negotiate()
{
    if (!reset()) return false;
    write32(kRegStatus, kStatusAcknowledge);
    write32(kRegStatus, kStatusAcknowledge | kStatusDriver);
    write32(kRegDeviceFeaturesSel, 0);
    const uint32_t offerLow = read32(kRegDeviceFeatures);
    write32(kRegDeviceFeaturesSel, 1);
    const uint32_t offerHigh = read32(kRegDeviceFeatures);
    if (!(offerHigh & kFeatureVersion1)) {
        IOLog("OpenVmmNet: virtio-net at %llx is not a modern device (features %08x %08x)\n", physical, offerLow, offerHigh);
        reset();
        return false;
    }
    const uint32_t ackLow = offerLow & kNetFeatureMac;
    const uint32_t ackHigh = offerHigh & kFeatureVersion1;
    write32(kRegDriverFeaturesSel, 0);
    write32(kRegDriverFeatures, ackLow);
    write32(kRegDriverFeaturesSel, 1);
    write32(kRegDriverFeatures, ackHigh);
    write32(kRegStatus, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
    if (!(read32(kRegStatus) & kStatusFeaturesOk)) {
        IOLog("OpenVmmNet: the device refused the features (%08x %08x)\n", ackLow, ackHigh);
        reset();
        return false;
    }
    if (ackLow & kNetFeatureMac) {
        // 32-bit config reads only: WHP on this host rejects byte-sized MMIO intercepts (syndrome 0 -> fatal error).
        const uint32_t low = read32(kRegConfig);
        const uint32_t high = read32(kRegConfig + 4);
        for (unsigned i = 0; i < 4; ++i) mac[i] = static_cast<uint8_t>(low >> (8 * i));
        mac[4] = static_cast<uint8_t>(high);
        mac[5] = static_cast<uint8_t>(high >> 8);
    }
    static const uint8_t fallback[6] = {0x02, 0x52, 0x47, 0x46, 0x00, 0x01};
    if ((mac[0] & 1) != 0 || (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0) memcpy(mac, fallback, sizeof mac);
    if (!setupQueue(rx, kQueueRx) || !setupQueue(tx, kQueueTx)) { reset(); return false; }
    const IOOptionBits dmaOptions =
        static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous);
    rxMemory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, dmaOptions, kQueueSize * kRxBufferSize, 4096);
    txMemory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, dmaOptions, kQueueSize * kTxBufferSize, 4096);
    if (!rxMemory || !txMemory) { reset(); return false; }
    IOByteCount rxLength = 0, txLength = 0;
    rxPhysical = rxMemory->getPhysicalSegment(0, &rxLength);
    txPhysical = txMemory->getPhysicalSegment(0, &txLength);
    rxBuffers = static_cast<unsigned char *>(rxMemory->getBytesNoCopy());
    txBuffers = static_cast<unsigned char *>(txMemory->getBytesNoCopy());
    if (!rxPhysical || !txPhysical || rxLength < kQueueSize * kRxBufferSize || txLength < kQueueSize * kTxBufferSize ||
        !rxBuffers || !txBuffers) {
        reset();
        return false;
    }
    for (unsigned i = 0; i < kQueueSize; ++i) {
        rx.descriptors[i] = { rxPhysical + static_cast<uint64_t>(i) * kRxBufferSize, kRxBufferSize, kDescWrite, 0 };
        rx.availRing[i] = static_cast<uint16_t>(i);
    }
    rx.nextAvail = kQueueSize;
    rx.lastUsed = 0;
    tx.nextAvail = 0;
    tx.lastUsed = 0;
    txNextSlot = 0;
    memset(txBusy, 0, sizeof txBusy);
    dmaBarrier();
    *rx.availIndex = rx.nextAvail;
    dmaBarrier();
    const uint32_t live = kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk | kStatusDriverOk;
    write32(kRegStatus, live);
    if ((read32(kRegStatus) & live) != live) {
        IOLog("OpenVmmNet: the device did not come up (status %x)\n", read32(kRegStatus));
        reset();
        return false;
    }
    write32(kRegQueueNotify, kQueueRx);
    ready = true;
    IOLog("OpenVmmNet: virtio-net at %llx, MAC %02x:%02x:%02x:%02x:%02x:%02x, %u RX buffers posted\n",
          physical, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], kQueueSize);
    return true;
}

unsigned OpenVmmNetDevice::reapTx()
{
    unsigned done = 0;
    for (;;) {
        dmaBarrier();
        const uint16_t used = *tx.usedIndex;
        const uint16_t pending = static_cast<uint16_t>(used - tx.lastUsed);
        if (!pending) break;
        if (pending > kQueueSize) { tx.lastUsed = used; break; }
        const uint32_t id = tx.usedRing[tx.lastUsed % kQueueSize].id;
        if (id < kQueueSize) txBusy[id] = 0;
        tx.lastUsed++;
        done++;
    }
    return done;
}

bool OpenVmmNetDevice::sendFrame(const uint8_t *frame, unsigned length)
{
    if (!ready || !frame || length < kMinFrame || length > kMaxFrame) return false;
    unsigned slot = kQueueSize;
    for (unsigned i = 0; i < kQueueSize; ++i) {
        const unsigned candidate = (txNextSlot + i) % kQueueSize;
        if (!txBusy[candidate]) { slot = candidate; break; }
    }
    if (slot == kQueueSize) return false;
    txBusy[slot] = 1;
    txNextSlot = (slot + 1) % kQueueSize;
    uint8_t *buffer = txBuffers + static_cast<uint64_t>(slot) * kTxBufferSize;
    bzero(buffer, kNetHeader);
    memcpy(buffer + kNetHeader, frame, length);
    tx.descriptors[slot] = { txPhysical + static_cast<uint64_t>(slot) * kTxBufferSize,
                             kNetHeader + length, 0, 0 };
    const uint16_t avail = tx.nextAvail;
    tx.availRing[avail % kQueueSize] = static_cast<uint16_t>(slot);
    dmaBarrier();
    tx.nextAvail = static_cast<uint16_t>(avail + 1);
    *tx.availIndex = tx.nextAvail;
    dmaBarrier();
    write32(kRegQueueNotify, kQueueTx);
    if (txFrames++ == 0) IOLog("OpenVmmNet: first frame sent (%u bytes)\n", length);
    return true;
}

unsigned OpenVmmNetDevice::receive(IOEthernetInterface *interface)
{
    unsigned handled = 0, reposted = 0;
    for (;;) {
        dmaBarrier();
        const uint16_t used = *rx.usedIndex;
        const uint16_t pending = static_cast<uint16_t>(used - rx.lastUsed);
        if (!pending) break;
        if (pending > kQueueSize) { rx.lastUsed = used; break; }
        const uint32_t id = rx.usedRing[rx.lastUsed % kQueueSize].id;
        const uint32_t length = rx.usedRing[rx.lastUsed % kQueueSize].length;
        rx.lastUsed++;
        if (id >= kQueueSize) continue;
        if (length >= kNetHeader + kMinFrame && length <= kRxBufferSize) {
            if (interface)
                deliver(interface, rxBuffers + static_cast<uint64_t>(id) * kRxBufferSize + kNetHeader, length - kNetHeader);
            handled++;
        } else {
            rxDropped++;
        }
        rx.availRing[rx.nextAvail % kQueueSize] = static_cast<uint16_t>(id);
        rx.nextAvail = static_cast<uint16_t>(rx.nextAvail + 1);
        reposted++;
    }
    if (reposted) {
        dmaBarrier();
        *rx.availIndex = rx.nextAvail;
        dmaBarrier();
        write32(kRegQueueNotify, kQueueRx);
    }
    return handled;
}

void OpenVmmNetDevice::deliver(IOEthernetInterface *interface, const uint8_t *frame, unsigned length)
{
    mbuf_t packet = nullptr;
    // A cluster-sized packet: a smaller mbuf_allocpacket can come back as a zero-length pkthdr mbuf chained to a data
    // mbuf (MHLEN is under 134 bytes here), and inputPacket strips the frame header from the first mbuf only.
    if (mbuf_allocpacket(MBUF_DONTWAIT, kRxBufferSize, nullptr, &packet) != 0 || !packet) { rxDropped++; return; }
    if (mbuf_copyback(packet, 0, length, frame, MBUF_DONTWAIT) != 0) { mbuf_freem(packet); rxDropped++; return; }
    interface->inputPacket(packet, length, 0);
    if (rxFrames++ == 0) IOLog("OpenVmmNet: first frame received (%u bytes)\n", length);
}

void OpenVmmNetDevice::ackInterrupts()
{
    const uint32_t status = read32(kRegInterruptStatus);
    if (status) write32(kRegInterruptAck, status);
}

}  // namespace

class OpenVmmNetInterface : public IOEthernetInterface {
    OSDeclareDefaultStructors(OpenVmmNetInterface)
};

OSDefineMetaClassAndStructors(OpenVmmNetInterface, IOEthernetInterface)

class OpenVmmNet : public IOEthernetController {
    OSDeclareDefaultStructors(OpenVmmNet)
    OpenVmmNetInterface *interface = nullptr;
    const IONetworkMedium *medium = nullptr;
    uint8_t address[6] = {};
public:
    bool enabled = false;
    volatile bool linkUp = false;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    // The family's start waits for IOBSD unless the controller says not to; that wait needs IOResources matched, which it
    // is not while this controller, attached to IOResources, is being started there: a boot deadlock (ShengEthernet.cpp).
    UInt32 getFeatures() const override { return kIONetworkFeatureNoBSDWait; }
    IONetworkInterface *createInterface() override;
    IOReturn getHardwareAddress(IOEthernetAddress *out) override;
    IOReturn enable(IONetworkInterface *) override;
    IOReturn disable(IONetworkInterface *) override;
    UInt32 outputPacket(mbuf_t packet, void *) override;
    IOReturn setPromiscuousMode(bool) override { return kIOReturnSuccess; }
    IOReturn setMulticastMode(bool) override { return kIOReturnSuccess; }
    IOReturn setMulticastList(IOEthernetAddress *, UInt32) override { return kIOReturnSuccess; }
    bool poll();
};

OSDefineMetaClassAndStructors(OpenVmmNet, IOEthernetController)

static OpenVmmNet *volatile gController;
static IOSimpleLock *gPendingLock = nullptr;
static mbuf_t gPendingHead = nullptr;     // outputPacket's frames waiting for a transmit slot, under gPendingLock
static uint32_t gPendingCount = 0;

static void netPoll(void *, wait_result_t)
{
    unsigned idle = 0;
    for (;;) {
        OpenVmmNet *controller = gController;
        const bool work = controller ? controller->poll() : false;
        if (work) { idle = 0; IODelay(20); }
        else if (++idle < 4) IODelay(50);
        else { idle = 4; IOSleep(1); }
    }
}

bool OpenVmmNet::poll()
{
    if (!gDevice.ready) return false;
    bool work = false;
    mbuf_t pending = nullptr;
    if (gPendingLock) {
        IOSimpleLockLock(gPendingLock);
        pending = gPendingHead;
        gPendingHead = nullptr;
        gPendingCount = 0;
        IOSimpleLockUnlock(gPendingLock);
    }
    if (gDevice.reapTx() > 0) work = true;
    mbuf_t unsent = nullptr;
    while (pending) {
        mbuf_t packet = pending;
        pending = mbuf_nextpkt(packet);
        mbuf_setnextpkt(packet, nullptr);
        const size_t length = mbuf_pkthdr_len(packet);
        bool sent = false;
        if (length >= kMinFrame && length <= kMaxFrame && mbuf_copydata(packet, 0, length, gDevice.txScratch) == 0)
            sent = gDevice.sendFrame(gDevice.txScratch, static_cast<unsigned>(length));
        if (sent) {
            freePacket(packet);
            work = true;
        } else {
            mbuf_setnextpkt(packet, unsent);
            unsent = packet;
            work = true;
        }
    }
    if (unsent && gPendingLock) {
        IOSimpleLockLock(gPendingLock);
        while (unsent) {
            mbuf_t packet = unsent;
            unsent = mbuf_nextpkt(packet);
            mbuf_setnextpkt(packet, gPendingHead);
            gPendingHead = packet;
            gPendingCount++;
        }
        IOSimpleLockUnlock(gPendingLock);
    }
    if (gDevice.receive(enabled ? interface : nullptr) > 0) work = true;
    gDevice.ackInterrupts();
    return work;
}

IONetworkInterface *OpenVmmNet::createInterface()
{
    OpenVmmNetInterface *made = OSTypeAlloc(OpenVmmNetInterface);
    if (made && !made->init(this)) OSSafeReleaseNULL(made);
    return made;
}

IOReturn OpenVmmNet::getHardwareAddress(IOEthernetAddress *out)
{
    if (!out) return kIOReturnBadArgument;
    memcpy(out->bytes, address, sizeof address);
    return kIOReturnSuccess;
}

IOReturn OpenVmmNet::enable(IONetworkInterface *iface)
{
    enabled = true;
    linkUp = gDevice.ready;
    if (linkUp) setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, medium, kLinkSpeed);
    else setLinkStatus(kIONetworkLinkValid, nullptr);
    // apsd refuses an interface without a LinkQuality state ("LQM off and unusable") and akd then times out;
    // a wired link is always good (IFNET_LQM_THRESH_GOOD).
    if (linkUp && iface && iface->getIfnet()) ifnet_set_link_quality(iface->getIfnet(), 100);
    return kIOReturnSuccess;
}

IOReturn OpenVmmNet::disable(IONetworkInterface *)
{
    enabled = false;
    linkUp = false;
    setLinkStatus(kIONetworkLinkValid, nullptr);
    return kIOReturnSuccess;
}

// Called by the data link layer with the output queue abstracted away (createOutputQueue() is not overridden). The
// implementation must not block: the frame is queued and the poll thread copies it into the ring.
UInt32 OpenVmmNet::outputPacket(mbuf_t packet, void *)
{
    if (!packet) return kIOReturnOutputSuccess;
    const size_t length = mbuf_pkthdr_len(packet);
    if (!linkUp || !gPendingLock || length < kMinFrame || length > kMaxFrame) {
        freePacket(packet);
        return ENOBUFS;
    }
    mbuf_setnextpkt(packet, nullptr);
    IOSimpleLockLock(gPendingLock);
    if (gPendingCount >= kPendingMax) {
        IOSimpleLockUnlock(gPendingLock);
        freePacket(packet);
        return ENOBUFS;
    }
    mbuf_setnextpkt(packet, gPendingHead);
    gPendingHead = packet;
    gPendingCount++;
    IOSimpleLockUnlock(gPendingLock);
    return kIOReturnOutputSuccess;
}

bool OpenVmmNet::start(IOService *provider)
{
    if (!gDevice.discover()) {
        IOLog("OpenVmmNet: no virtio-net device on virtio-mmio\n");
        return false;
    }
    memcpy(address, gDevice.mac, sizeof address);
    if (!IOEthernetController::start(provider)) return false;
    OSDictionary *media = OSDictionary::withCapacity(1);
    IONetworkMedium *auto1g = IONetworkMedium::medium(IOMediumType(kIOMediumEthernetAuto), kLinkSpeed);
    bool ok = media && auto1g && IONetworkMedium::addMedium(media, auto1g) && publishMediumDictionary(media);
    medium = ok ? IONetworkMedium::getMediumWithType(getMediumDictionary(), auto1g->getType()) : nullptr;
    OSSafeReleaseNULL(auto1g);
    OSSafeReleaseNULL(media);
    if (!ok || !medium || !setSelectedMedium(medium)) return false;
    setProperty("IOBuiltin", true);
    if (!attachInterface(reinterpret_cast<IONetworkInterface **>(&interface), false)) return false;
    // As the primary built-in interface (en0 when ShengEthernet is off): Apple's network identity and
    // account daemons select en0 by these properties.
    interface->setProperty("IOBuiltin", true);
    interface->setProperty("IOPrimaryInterface", true);
    interface->registerService();
    thread_t thread = nullptr;
    if (kernel_thread_start(netPoll, nullptr, &thread) != KERN_SUCCESS) return false;
    thread_deallocate(thread);
    return true;
}

void OpenVmmNet::stop(IOService *provider)
{
    if (interface) { detachInterface(interface); OSSafeReleaseNULL(interface); }
    IOEthernetController::stop(provider);
}

namespace {

void worker(void *, wait_result_t)
{
    // IONetworkingFamily has no personality on this board; loading it runs its constructors before this class registers.
    const OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.iokit.IONetworkingFamily");
    if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) { openvmm_net_state = -1; thread_terminate(current_thread()); }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) { openvmm_net_state = -2; thread_terminate(current_thread()); }
    openvmm_net_static_init();
    if (OSMetaClass::postModLoad(handle)) { openvmm_net_state = -3; thread_terminate(current_thread()); }
    if (!gPendingLock) gPendingLock = IOSimpleLockAlloc();
    OpenVmmNet *controller = OSTypeAlloc(OpenVmmNet);
    IOService *parent = IOService::getResourceService();
    bool attached = false;
    if (!controller || !controller->init(nullptr) || !parent || !gPendingLock) openvmm_net_state = -4;
    else if (!(attached = controller->attach(parent))) openvmm_net_state = -5;
    else if (!controller->start(parent)) openvmm_net_state = -6;
    else { controller->registerService(); controller->retain(); gController = controller; openvmm_net_state = 1; }
    if (openvmm_net_state != 1) {
        if (attached) controller->detach(parent);
        IOLog("OpenVmmNet: not started (%d)\n", openvmm_net_state);
    }
    OSSafeReleaseNULL(controller);
    thread_terminate(current_thread());
}

}  // namespace

// The board entry (LegacyDisplayProbe.cpp's late probes), macOS only. Boot argument openvmm-net=0 keeps it off.
extern "C" void openvmm_net_probe(void)
{
    static int started = 0;
    unsigned enabled = 1;
    if (PE_parse_boot_argn("openvmm-net", &enabled, sizeof enabled) && enabled == 0) return;
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL) != 0) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(worker, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
