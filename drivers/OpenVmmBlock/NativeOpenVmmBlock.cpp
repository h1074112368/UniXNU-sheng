// SPDX-License-Identifier: BSD-2-Clause-Patent
// OpenVMM virtio-mmio root storage: the owner-verified SHNGROOT windows of the macOS userdata
// image published as read-only IOBlockStorageDevice services. It reuses the generic layout,
// verification and publication code of NativeUfs (drivers/ShengUfs) with a polled modern
// virtio-mmio block transport in place of the SM8550 UFS host controller.
//
// The root disk is the virtio-mmio block device whose GPT contains a "userdata" partition
// starting with a valid SHNGROOT manifest. Every other virtio-mmio block device is ignored.
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOStorageDeviceCharacteristics.h>
#include <IOKit/storage/IOStorageProtocolCharacteristics.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOBSD.h>
#include <libkern/crypto/sha2.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/libkern.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <kern/debug.h>
#include <pexpert/pexpert.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_kern_xnu.h>
#include <mach/mach_vm.h>
#include <sys/types.h>
#include <sys/param.h>
#include "verified_root.h"
#include "VerifiedBlockPolicy.h"
#include "RootDiagnostics.h"

extern "C" {
extern const struct vr_crypto vr_xnu_crypto;
extern const uint8_t verified_root_key[];
}

// The generic root code (RootLayout.h/RootWindowRead.h) reads in kDataMax pieces.
static constexpr uint32_t kDataMax = 131072;
static inline uint64_t timerTicks (void) { return mach_absolute_time (); }

extern "C" {
extern volatile uint64_t native_ufs_block_reads;
void boot_progress_poll (void);
}

static UfsRootDiagnostics gRootDiagnostic;
static bool gRootDiagnosticEnabled;
static void rootDiagnosticFailure (const char *reason);

// ---- polled virtio-mmio block transport (virtio 1.2, modern split queue) -------------------------------
namespace {
constexpr unsigned kQueueSize = 8;
constexpr uint32_t kTransferBytes = kDataMax;   // 128 KiB, 32 x 4096-byte blocks
struct Descriptor { uint64_t address; uint32_t length; uint16_t flags; uint16_t next; };
struct Request { uint32_t operation; uint32_t reserved; uint64_t sector; };
struct Used { uint32_t id; uint32_t length; };
static_assert (sizeof (Descriptor) == 16 && sizeof (Request) == 16 && sizeof (Used) == 8, "VirtIO wire layout");
inline void dmaBarrier () { __asm__ volatile ("dmb osh" ::: "memory"); }
}

class OpenVmmVirtioBlock {
public:
  OSSharedPtr<IOMemoryMap> mapping;
  IOBufferMemoryDescriptor *queueMemory = nullptr;
  IOBufferMemoryDescriptor *transferMemory = nullptr;
  IOLock *gate = nullptr;
  uintptr_t registers = 0;
  uint64_t queuePhysical = 0, transferPhysical = 0;
  uint64_t capacity = 0;          // 512-byte sectors
  uint64_t physical = 0;
  uint16_t availableIndex = 0, usedIndex = 0;
  bool online = false, readOnly = true;
  bool ready () const { return online && registers && gate; }

  uint32_t read32 (unsigned offset) const { return *reinterpret_cast<volatile uint32_t *> (registers + offset); }
  void write32 (unsigned offset, uint32_t value)
  {
    *reinterpret_cast<volatile uint32_t *> (registers + offset) = value;
    __asm__ volatile ("dsb oshst" ::: "memory");
  }
  void writeAddress (unsigned offset, uint64_t value)
  {
    write32 (offset, static_cast<uint32_t> (value));
    write32 (offset + 4, static_cast<uint32_t> (value >> 32));
  }
  bool reset ()
  {
    if (!registers) return true;
    online = false;
    write32 (0x70, 0);
    uint64_t deadline;
    clock_interval_to_deadline (1000, kMillisecondScale, &deadline);
    while (read32 (0x70)) {
      if (mach_absolute_time () >= deadline) return false;
      IODelay (1);
    }
    return true;
  }
  bool open (uint64_t phys)
  {
    physical = phys;
    IODeviceMemory *memory = IODeviceMemory::withRange (phys, 0x1000);
    if (!memory) return false;
    mapping = OSSharedPtr<IOMemoryMap> (memory->map (kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
    memory->release ();
    if (!mapping || mapping->getLength () < 0x108) return false;
    registers = static_cast<uintptr_t> (mapping->getVirtualAddress ());
    if (read32 (0x00) != 0x74726976 || read32 (0x04) != 2 || read32 (0x08) != 2) {
      IOLog ("NativeOpenVmm: %llx is not a modern virtio-mmio block device (magic %08x version %u device %u)\n",
             phys, read32 (0x00), read32 (0x04), read32 (0x08));
      registers = 0;
      mapping.reset ();
      return false;
    }
    return negotiate ();
  }
  // From reset to DRIVER_OK with a fresh queue. The lock and the buffers are made once.
  bool negotiate ()
  {
    if (!reset ()) return false;
    write32 (0x70, 1);                 // ACKNOWLEDGE
    write32 (0x70, 3);                 // DRIVER
    write32 (0x14, 0);
    const uint32_t low = read32 (0x10);
    write32 (0x14, 1);
    const uint32_t high = read32 (0x10);
    if (!(high & 1)) { reset (); return false; }   // VIRTIO_F_VERSION_1
    readOnly = (low & (1U << 5)) != 0;              // VIRTIO_BLK_F_RO
    write32 (0x24, 0);
    write32 (0x20, readOnly ? (1U << 5) : 0);
    write32 (0x24, 1);
    write32 (0x20, 1);                 // VIRTIO_F_VERSION_1 is feature bit 32
    write32 (0x70, 11);                // FEATURES_OK
    if (!(read32 (0x70) & 8)) { reset (); return false; }
    write32 (0x30, 0);
    if (read32 (0x44) || read32 (0x34) < kQueueSize) { reset (); return false; }
    if (!gate) gate = IOLockAlloc ();
    if (!queueMemory) queueMemory = IOBufferMemoryDescriptor::inTaskWithOptions (kernel_task,
      static_cast<IOOptionBits> (kIODirectionInOut) | static_cast<IOOptionBits> (kIOMemoryPhysicallyContiguous), 4096, 4096);
    if (!transferMemory) transferMemory = IOBufferMemoryDescriptor::inTaskWithOptions (kernel_task,
      static_cast<IOOptionBits> (kIODirectionInOut) | static_cast<IOOptionBits> (kIOMemoryPhysicallyContiguous), kTransferBytes, 4096);
    if (!gate || !queueMemory || !transferMemory) { reset (); return false; }
    IOByteCount queueLength = 0, transferLength = 0;
    queuePhysical = queueMemory->getPhysicalSegment (0, &queueLength);
    transferPhysical = transferMemory->getPhysicalSegment (0, &transferLength);
    if (!queuePhysical || !transferPhysical || queueLength < 4096 || transferLength < kTransferBytes) { reset (); return false; }
    bzero (queueMemory->getBytesNoCopy (), 4096);
    *reinterpret_cast<volatile uint16_t *> (static_cast<unsigned char *> (queueMemory->getBytesNoCopy ()) + 128) = 1;
    availableIndex = usedIndex = 0;
    dmaBarrier ();
    write32 (0x38, kQueueSize);
    writeAddress (0x80, queuePhysical);
    writeAddress (0x90, queuePhysical + 128);
    writeAddress (0xa0, queuePhysical + 256);
    write32 (0x44, 1);
    bool stable = false;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
      const uint32_t generation = read32 (0xfc);
      const uint64_t lowCap = read32 (0x100), highCap = read32 (0x104);
      if (generation == read32 (0xfc)) {
        capacity = lowCap | (highCap << 32);
        stable = true;
        break;
      }
    }
    if (!stable || !capacity || capacity > UINT64_MAX / 512) { reset (); return false; }
    write32 (0x70, 15);                // DRIVER_OK
    online = (read32 (0x70) & 15) == 15;
    IOLog ("NativeOpenVmm: virtio-mmio block phys=%llx capacity=%llu sectors (%llu MiB) read-only=%u\n",
           physical, capacity, capacity / 2048, readOnly ? 1u : 0u);
    return online;
  }
  // After a request that did not complete or came back malformed the queue cannot be trusted. Start the
  // device over rather than leave it offline: one failure then costs one request, not the boot.
  void revive ()
  {
    const bool back = negotiate ();
    IOLog ("NativeOpenVmm: virtio-mmio block phys=%llx restarted: %u\n", physical, back ? 1u : 0u);
  }
  IOReturn request (bool write, uint64_t sector, uint32_t bytes, void *buffer)
  {
    if (!ready () || !buffer || !bytes || (bytes & 511) || bytes > kTransferBytes ||
        sector >= capacity || bytes / 512 > capacity - sector) return kIOReturnBadArgument;
    if (write && readOnly) return kIOReturnNotWritable;
    IOLockLock (gate);
    if (!online) { IOLockUnlock (gate); return kIOReturnNotReady; }
    unsigned char *queue = static_cast<unsigned char *> (queueMemory->getBytesNoCopy ());
    auto *descriptors = reinterpret_cast<Descriptor *> (queue);
    auto *request = reinterpret_cast<Request *> (queue + 512);
    volatile uint8_t *status = queue + 528;
    unsigned char *transfer = static_cast<unsigned char *> (transferMemory->getBytesNoCopy ());
    if (write) memcpy (transfer, buffer, bytes);
    *request = { write ? 1U : 0U, 0, sector };
    *status = 0xff;
    descriptors[0] = { queuePhysical + 512, sizeof (Request), 1, 1 };
    descriptors[1] = { transferPhysical, bytes, static_cast<uint16_t> (write ? 1 : 3), 2 };
    descriptors[2] = { queuePhysical + 528, 1, 2, 0 };
    auto *available = reinterpret_cast<volatile uint16_t *> (queue + 128);
    available[2 + availableIndex % kQueueSize] = 0;
    dmaBarrier ();
    ++availableIndex;
    available[1] = availableIndex;
    dmaBarrier ();
    write32 (0x50, 0);
    auto *used = reinterpret_cast<volatile uint16_t *> (queue + 256);
    // The device answers most requests in well under a millisecond. Look without sleeping first: a
    // sleep arms a timer, and a disk that arms one for every request puts tens of thousands of short
    // timer interrupts a second on a core, which the virtual timer of the OpenVMM host does not survive.
    uint64_t spinUntil = 0;
    clock_interval_to_deadline (500, kMicrosecondScale, &spinUntil);
    while (used[1] == usedIndex && mach_absolute_time () < spinUntil) dmaBarrier ();
    uint64_t deadline;
    clock_interval_to_deadline (10000, kMillisecondScale, &deadline);
    while (used[1] == usedIndex) {
      if (mach_absolute_time () >= deadline) {
        revive ();
        ++gRootDiagnostic.failures;
        IOLockUnlock (gate);
        return kIOReturnTimeout;
      }
      dmaBarrier ();
      IODelay (20);
    }
    dmaBarrier ();
    auto *element = reinterpret_cast<volatile Used *> (queue + 260) + usedIndex % kQueueSize;
    const bool valid = used[1] == static_cast<uint16_t> (usedIndex + 1) && element->id == 0 && *status == 0 &&
                       (write || element->length >= bytes + 1);
    ++usedIndex;
    const uint32_t interrupts = read32 (0x60) & 3;
    if (interrupts) write32 (0x64, interrupts);
    if (!valid) {
      revive ();
      ++gRootDiagnostic.failures;
      IOLockUnlock (gate);
      return kIOReturnIOError;
    }
    if (!write) memcpy (buffer, transfer, bytes);
    IOLockUnlock (gate);
    return kIOReturnSuccess;
  }
  IOReturn read4k (uint64_t lba, uint32_t blocks, void *dst)
  {
    if (!blocks || blocks > kTransferBytes / 4096 || lba > (UINT64_MAX / 512)) return kIOReturnBadArgument;
    const uint64_t sector = lba * 8;
    if (sector < lba) return kIOReturnBadArgument;
    const IOReturn result = request (false, sector, blocks * 4096U, dst);
    if (result == kIOReturnSuccess) {
      __atomic_fetch_add (&native_ufs_block_reads, 1, __ATOMIC_RELAXED);
      gRootDiagnostic.reads = native_ufs_block_reads;
    }
    return result;
  }
  IOReturn write4k (uint64_t lba, uint32_t blocks, const void *src)
  {
    if (!blocks || blocks > kTransferBytes / 4096 || lba > (UINT64_MAX / 512)) return kIOReturnBadArgument;
    return request (true, lba * 8, blocks * 4096U, const_cast<void *> (src));
  }
};

extern "C" {
volatile uint32_t native_ufs_root_step = 0;
const char *volatile native_ufs_root_failure = nullptr;
volatile uint32_t native_ufs_blocks_published = 0;
volatile uint64_t native_ufs_block_reads = 0;
volatile uint64_t native_ufs_block_failures = 0;
volatile uint64_t native_ufs_verified_blocks = 0;
volatile uint64_t native_ufs_verify_ticks = 0, native_ufs_read_ticks = 0;
volatile uint32_t native_ufs_integrity_failures = 0;
}

static OpenVmmVirtioBlock *gRootDisk = nullptr;
// A second, writable virtio-mmio disk (when attached) backs the persistent Data window.
static OpenVmmVirtioBlock *gDataDisk = nullptr;
// A third writable disk, when attached, is published as a plain raw read-write block device (development volume).
static OpenVmmVirtioBlock *gDevDisk = nullptr;
static uint64_t gStoreRegionFirst = 0, gStoreRegionBlocks = 0;
static OpenVmmVirtioBlock gVirtioDevices[4];
static unsigned gVirtioDeviceCount = 0;

// 4096-byte block read at LUN 0: the root image disk. Chunks longer than one transfer are split.
static IOReturn hostRead4k (uint8_t lun, uint64_t lba, uint32_t blocks, void *dst)
{
  if (!gRootDisk || !gRootDisk->ready () || lun != 0 || !dst || !blocks) return kIOReturnBadArgument;
  uint8_t *out = static_cast<uint8_t *> (dst);
  while (blocks) {
    const uint32_t chunk = blocks > kTransferBytes / 4096 ? kTransferBytes / 4096 : blocks;
    gRootDiagnostic.lba = lba;
    const IOReturn status = gRootDisk->read4k (lba, chunk, out);
    if (status != kIOReturnSuccess) return status;
    lba += chunk;
    blocks -= chunk;
    out += static_cast<uint64_t> (chunk) * 4096;
  }
  return kIOReturnSuccess;
}

#include "RootLayout.h"
#include "RootWindowRead.h"
#include "VerifiedTableCache.h"
#include "RootPublication.h"

// ---- source storage state -----------------------------------------------------------------------------
namespace {
struct StoreGeometry {
  bool valid;
  uint64_t first, last, imageBytes, entriesLba;
  uint32_t headerCrc, entriesCrc, entryCount;
};
StoreGeometry gStoreGeometry;
}

static RootWindow gRootObject[4];
static uint32_t gRootObjects;
static uint64_t gRootObjectBase;

// ---- owner-verified block policies --------------------------------------------------------------------
volatile uint64_t native_ufs_vroot_wired_bytes = 0;

static bool policyTableLba (const char *window, uint64_t tableBytes, uint64_t *lba)
{
  char name[32];
  if (snprintf (name, sizeof (name), "%s.vroot", window) >= static_cast<int> (sizeof (name))) return false;
  const RootWindow *object = nullptr;
  for (unsigned i = 0; i < gRootObjects; ++i)
    if (!strcmp (gRootObject[i].name, name)) object = &gRootObject[i];
  if (!object || object->size != tableBytes || ((gRootObjectBase + object->offset) & 4095)) return false;
  *lba = (gRootObjectBase + object->offset) / 4096;
  return true;
}

static bool readPolicyTable (const char *window, uint8_t *table, uint64_t tableBytes)
{
  uint64_t lba = 0, done = 0;
  if (!policyTableLba (window, tableBytes, &lba)) return false;
  while (done < tableBytes) {
    const uint64_t left = tableBytes - done;
    const uint32_t blocks = static_cast<uint32_t> (left >= kDataMax ? kDataMax / 4096 : (left + 4095) / 4096);
    if (hostRead4k (0, lba, blocks, gScratch) != kIOReturnSuccess) return false;
    const uint64_t take = left < blocks * 4096ULL ? left : blocks * 4096ULL;
    memcpy (table + done, gScratch, take);
    done += take;
    lba += blocks;
  }
  return true;
}

static VrootTableCache gVrootCache;
static IOLock *gVrootLock = nullptr;
static uint32_t gVrootCacheMiB = 8;
static bool gVrootCacheParsed = false;

struct VrootKernelOps {
  void lock () { IOLockLock (gVrootLock); }
  void unlock () { IOLockUnlock (gVrootLock); }
  void sleep (void *event) { IOLockSleep (gVrootLock, event, THREAD_UNINT); }
  void wakeup (void *event) { IOLockWakeup (gVrootLock, event, false); }
  bool readPage (const VrootTable &table, uint64_t page, void *dst) {
    return hostRead4k (0, table.firstLba + page, 1, dst) == kIOReturnSuccess;
  }
  bool sha256 (const void *data, size_t bytes, uint8_t out[32]) { return vr_xnu_crypto.sha256 (data, bytes, out) != 0; }
};

static bool vrootCacheWanted ()
{
  if (!gVrootCacheParsed) {
    uint32_t mib = 0;
    if (PE_parse_boot_argn ("native-vroot-cache", &mib, sizeof (mib))) gVrootCacheMiB = mib;
    gVrootCacheParsed = true;
  }
  return gVrootCacheMiB != 0;
}

static bool vrootCacheReady ()
{
  if (gVrootCache.count) return true;
  if (gVrootCacheMiB > UINT32_MAX / 256) return false;
  const uint32_t count = gVrootCacheMiB * 256;
  const vm_size_t pageBytes = static_cast<vm_size_t> (count) * 4096;
  const vm_size_t entryBytes = round_page (static_cast<vm_size_t> (count) * sizeof (VrootCacheEntry));
  vm_offset_t pages = 0, entries = 0;
  if (!gVrootLock && !(gVrootLock = IOLockAlloc ())) return false;
  if (kmem_alloc (kernel_map, &pages, pageBytes, static_cast<kma_flags_t> (KMA_KOBJECT | KMA_DATA),
                  VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) return false;
  if (kmem_alloc (kernel_map, &entries, entryBytes, static_cast<kma_flags_t> (KMA_KOBJECT | KMA_ZERO),
                  VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) {
    kmem_free (kernel_map, pages, pageBytes);
    return false;
  }
  gVrootCache.pages = reinterpret_cast<uint8_t *> (pages);
  gVrootCache.entries = reinterpret_cast<VrootCacheEntry *> (entries);
  gVrootCache.count = count;
  __atomic_fetch_add (&native_ufs_vroot_wired_bytes, pageBytes + entryBytes, __ATOMIC_RELAXED);
  return true;
}

static bool hashPolicyTable (uint64_t lba, uint64_t hashBytes, uint8_t *buffer, uint8_t *pageHashes,
                             const uint8_t *header, uint8_t whole[32], uint8_t *envelope = nullptr)
{
  SHA256_CTX table;
  SHA384_CTX outer;
  SHA256_Init (&table);
  if (envelope) {
    SHA384_Init (&outer);
    SHA384_Update (&outer, header, VR_HEADER_BYTES + VR_SIGNATURE_BYTES);
  }
  for (uint64_t done = 0, page = 0; done < hashBytes;) {
    const uint64_t left = hashBytes - done;
    const uint32_t blocks = static_cast<uint32_t> (left >= kDataMax ? kDataMax / 4096 : (left + 4095) / 4096);
    if (hostRead4k (0, lba, blocks, buffer) != kIOReturnSuccess) return false;
    const uint64_t take = left < blocks * 4096ULL ? left : blocks * 4096ULL;
    SHA256_Update (&table, buffer, take);
    if (envelope) SHA384_Update (&outer, buffer, take);
    for (uint64_t at = 0; pageHashes && at < take; at += 4096, ++page) {
      const uint64_t length = take - at < 4096 ? take - at : 4096;
      if (!vr_xnu_crypto.sha256 (buffer + at, static_cast<size_t> (length), pageHashes + page * 32)) return false;
    }
    done += take;
    lba += blocks;
  }
  SHA256_Final (whole, &table);
  if (envelope) SHA384_Final (envelope, &outer);
  return true;
}

// ---- root window block device -------------------------------------------------------------------------
class NativeOpenVmmBlock : public IOBlockStorageDevice {
  OSDeclareDefaultStructors (NativeOpenVmmBlock)
  uint64_t absolute = 0;
  uint64_t bytes = 0;
  char label[32] = {};
  static constexpr unsigned kBounces = 16;
  uint8_t *bounces[kBounces] = {};
  uint32_t bounceFree = 0;
  IOLock *windowLock = nullptr;
  bool online = false;
  OpenVmmVirtioBlock *raw = nullptr;
  IOReturn rawReadWrite (IOMemoryDescriptor *, UInt64, UInt64, IOStorageCompletion *);
  uint8_t *takeBounce ()
  {
    IOLockLock (windowLock);
    if (!bounceFree) {
      while (!bounceFree) IOLockSleep (windowLock, &bounceFree, THREAD_UNINT);
    }
    const unsigned k = static_cast<unsigned> (__builtin_ctz (bounceFree));
    bounceFree &= ~(1U << k);
    IOLockUnlock (windowLock);
    return bounces[k];
  }
  void giveBounce (uint8_t *buffer)
  {
    IOLockLock (windowLock);
    for (unsigned k = 0; k < kBounces; ++k) if (bounces[k] == buffer) bounceFree |= 1U << k;
    IOLockWakeup (windowLock, &bounceFree, true);
    IOLockUnlock (windowLock);
  }
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
  struct vr_view verified = {};
  vm_offset_t verifiedStorage = 0;
  vm_size_t verifiedStorageBytes = 0;
  bool verifiedReady = false;
  VrootTable table = {};
  vm_offset_t tableHashStorage = 0, tableIndexStorage = 0;
  vm_size_t tableHashBytes = 0, tableIndexBytes = 0;
  uint8_t envelopeDigest[48] = {};
  volatile bool envelopeDigestReady = false;
  bool cachedEnvelopeDigest (uint8_t out[48]);
  bool configureVerification ();
  bool configureCachedTable (const uint8_t *manifest, uint64_t hashBytes);
#endif
public:
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
  bool authenticatesVolume (const char *uuid, uint8_t *manifestDigest = nullptr);
  bool signedVolumeUuid (char out[37]) const;
#endif
  const char *windowLabel () const { return label; }
  bool configure (const char *name, uint64_t absoluteOffset, uint64_t size);
  bool configureRaw (OpenVmmVirtioBlock *disk, const char *name, uint64_t size);
  bool start (IOService *provider) override;
  void free () override;
  IOReturn doEjectMedia () override { return kIOReturnUnsupported; }
  IOReturn doFormatMedia (UInt64) override { return kIOReturnNotWritable; }
  UInt32 doGetFormatCapacities (UInt64 *, UInt32) const override { return 0; }
  char *getVendorString () override { return const_cast<char *> ("NativeOpenVmm"); }
  char *getProductString () override { return label; }
  char *getRevisionString () override { return const_cast<char *> ("1.0"); }
  char *getAdditionalDeviceInfoString () override { return raw ? const_cast<char *> ("OpenVMM virtio-mmio raw disk, read-write") : const_cast<char *> ("OpenVMM virtio-mmio SHNGROOT window, read-only"); }
  IOReturn reportBlockSize (UInt64 *value) override { *value = 512; return kIOReturnSuccess; }
  IOReturn reportEjectability (bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn reportMaxValidBlock (UInt64 *value) override { *value = bytes / 512 - 1; return kIOReturnSuccess; }
  IOReturn reportMediaState (bool *present, bool *changed) override {
    *present = online; if (changed) *changed = false; return kIOReturnSuccess;
  }
  IOReturn reportRemovability (bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn reportWriteProtection (bool *value) override { *value = raw == nullptr; return kIOReturnSuccess; }
  IOReturn doSynchronizeCache () override { return online ? kIOReturnSuccess : kIOReturnNotReady; }
  IOReturn doSynchronize (UInt64, UInt64, IOOptionBits) override { return doSynchronizeCache (); }
  IOReturn getWriteCacheState (bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn setWriteCacheState (bool) override { return kIOReturnUnsupported; }
  IOReturn doAsyncReadWrite (IOMemoryDescriptor *, UInt64, UInt64, IOStorageAttributes *, IOStorageCompletion *) override;
};
OSDefineMetaClassAndStructors (NativeOpenVmmBlock, IOBlockStorageDevice)

class NativeOpenVmm : public IOService {
  OSDeclareDefaultStructors (NativeOpenVmm)
  bool startRoot (IOService *provider);
public:
  bool start (IOService *provider) override;
  void stop (IOService *provider) override;
};

OSDefineMetaClassAndStructors (NativeOpenVmm, IOService)

static void rootDiagnosticFailure (const char *reason)
{
  native_ufs_root_failure = reason;
  if (!gRootDiagnosticEnabled) return;
  gRootDiagnostic.published = native_ufs_blocks_published;
  gRootDiagnostic.reads = native_ufs_block_reads;
  gRootDiagnostic.failures = native_ufs_block_failures;
  char text[2500];
  formatUfsRootDiagnostics (text, sizeof (text), gRootDiagnostic, reason);
  panic ("%s", text);
}

bool NativeOpenVmmBlock::configure (const char *name, uint64_t absoluteOffset, uint64_t size)
{
  if (!name || !ufsWindowGeometry (absoluteOffset, size)) return false;
  strlcpy (label, name, sizeof (label));
  absolute = absoluteOffset;
  bytes = size;
  windowLock = IOLockAlloc ();
  if (!windowLock) return false;
  for (unsigned k = 0; k < kBounces; ++k) {
    bounces[k] = static_cast<uint8_t *> (IOMalloc (kDataMax));
    if (!bounces[k]) { if (!k) return false; break; }
    bounceFree |= 1U << k;
  }
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
  return configureVerification ();
#else
  return true;
#endif
}

bool NativeOpenVmmBlock::configureRaw (OpenVmmVirtioBlock *disk, const char *name, uint64_t size)
{
  if (!disk || !disk->ready () || !name || !size) return false;
  strlcpy (label, name, sizeof (label));
  absolute = 0;
  bytes = size;
  raw = disk;
  windowLock = IOLockAlloc ();
  if (!windowLock) return false;
  for (unsigned k = 0; k < kBounces; ++k) {
    bounces[k] = static_cast<uint8_t *> (IOMalloc (kDataMax));
    if (!bounces[k]) { if (!k) return false; break; }
    bounceFree |= 1U << k;
  }
  return true;
}

#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
bool NativeOpenVmmBlock::configureCachedTable (const uint8_t *manifest, uint64_t hashBytes)
{
  constexpr size_t kSigned = VR_HEADER_BYTES + VR_SIGNATURE_BYTES;
  static_assert (kSigned + VR_KEY_BYTES <= 4096, "header, signature and key share one page");
  gRootDiagnostic.stage = "policy allocation";
  verifiedStorageBytes = round_page (static_cast<vm_size_t> (4096));
  if (kmem_alloc (kernel_map, &verifiedStorage, verifiedStorageBytes,
                  static_cast<kma_flags_t> (KMA_KOBJECT | KMA_DATA | KMA_ZERO), VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) {
    verifiedStorage = 0;
    return false;
  }
  __atomic_fetch_add (&native_ufs_vroot_wired_bytes, verifiedStorageBytes, __ATOMIC_RELAXED);
  uint8_t *header = reinterpret_cast<uint8_t *> (verifiedStorage);
  uint8_t *key = header + 4096 - VR_KEY_BYTES;
  memcpy (header, manifest, kSigned);
  memcpy (key, verified_root_key, VR_KEY_BYTES);
  gRootDiagnostic.stage = "policy read-only protection";
  if (mach_vm_protect (kernel_map, verifiedStorage, verifiedStorageBytes, TRUE, VM_PROT_READ) != KERN_SUCCESS) return false;
  gRootDiagnostic.stage = "owner signature";
  int status = vr_open_header (header, kSigned, key, 1, &vr_xnu_crypto, &verified);
  gRootDiagnostic.verify = static_cast<uint32_t> (status);
  if (status != VR_OK || verified.image_bytes != bytes || verified.block_count * 32 != hashBytes) return false;
  gRootDiagnostic.stage = "policy table object";
  uint64_t lba = 0;
  if (!policyTableLba (label, hashBytes, &lba)) return false;
  const uint64_t pages = (hashBytes + 4095) / 4096;
  tableHashBytes = round_page (static_cast<vm_size_t> (pages * 32));
  tableIndexBytes = round_page (static_cast<vm_size_t> (pages * sizeof (uint32_t)));
  gRootDiagnostic.stage = "policy page hash allocation";
  if (kmem_alloc (kernel_map, &tableHashStorage, tableHashBytes, static_cast<kma_flags_t> (KMA_KOBJECT | KMA_DATA),
                  VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) {
    tableHashStorage = 0;
    return false;
  }
  __atomic_fetch_add (&native_ufs_vroot_wired_bytes, tableHashBytes, __ATOMIC_RELAXED);
  if (kmem_alloc (kernel_map, &tableIndexStorage, tableIndexBytes, static_cast<kma_flags_t> (KMA_KOBJECT | KMA_DATA | KMA_ZERO),
                  VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) {
    tableIndexStorage = 0;
    return false;
  }
  __atomic_fetch_add (&native_ufs_vroot_wired_bytes, tableIndexBytes, __ATOMIC_RELAXED);
  gRootDiagnostic.stage = "policy table object read";
  uint8_t *pageHashes = reinterpret_cast<uint8_t *> (tableHashStorage);
  uint8_t digest[32];
  if (!hashPolicyTable (lba, hashBytes, gScratch, pageHashes, nullptr, digest)) return false;
  gRootDiagnostic.stage = "owner signature and hash table";
  if (!vrootSame (digest, header + 88, 32)) { gRootDiagnostic.verify = VR_HASH_TABLE; return false; }
  gRootDiagnostic.stage = "policy read-only protection";
  if (mach_vm_protect (kernel_map, tableHashStorage, tableHashBytes, TRUE, VM_PROT_READ) != KERN_SUCCESS) return false;
  gRootDiagnostic.stage = "policy table cache allocation";
  if (!vrootCacheReady ()) return false;
  table.pageHashes = pageHashes;
  table.where = reinterpret_cast<uint32_t *> (tableIndexStorage);
  table.tableBytes = hashBytes;
  table.pages = pages;
  table.firstLba = lba;
  verifiedReady = true;
  return true;
}

bool NativeOpenVmmBlock::configureVerification ()
{
  gRootDiagnostic.stage = "policy selection";
  gRootDiagnostic.windowBytes = bytes;
  gRootDiagnostic.policyCount = verified_root_policy_count;
  gRootDiagnostic.verify = 0xffffffff;
  const uint8_t *manifest = nullptr;
  uint64_t manifestBytes = 0;
  if (!verified_root_policy_count || verified_root_policy_count > 16) { gRootDiagnostic.stage = "policy count invalid"; return false; }
  for (uint64_t index = 0; index < verified_root_policy_count; ++index) {
    const NativeVerifiedBlockPolicy &policy = verified_root_policies[index];
    if (!policy.manifest || policy.manifestBytes < VR_HEADER_BYTES + VR_SIGNATURE_BYTES) {
      gRootDiagnostic.stage = "policy envelope invalid";
      return false;
    }
    uint64_t imageBytes = 0;
    for (unsigned i = 0; i < 8; ++i) imageBytes |= static_cast<uint64_t> (policy.manifest[24 + i]) << (8 * i);
    if (imageBytes != bytes) continue;
    if (manifest) { gRootDiagnostic.stage = "duplicate capacity-matching policy"; return false; }
    manifest = policy.manifest;
    manifestBytes = policy.manifestBytes;
  }
  if (!manifest) { gRootDiagnostic.stage = "no capacity-matching policy"; return false; }
  const bool headerOnly = manifestBytes == VR_HEADER_BYTES + VR_SIGNATURE_BYTES;
  uint64_t hashBytes = 0;
  if (headerOnly) {
    uint64_t count = 0;
    for (unsigned i = 0; i < 8; ++i) count |= static_cast<uint64_t> (manifest[32 + i]) << (8 * i);
    if (!count || count > (UINT64_MAX - manifestBytes) / 32) { gRootDiagnostic.stage = "policy header block count"; return false; }
    hashBytes = count * 32;
    if (vrootCacheWanted ()) return configureCachedTable (manifest, hashBytes);
    manifestBytes += hashBytes;
  }
  gRootDiagnostic.stage = "policy storage";
  vm_size_t tableBytes = round_page (static_cast<vm_size_t> (manifestBytes));
  if (tableBytes < manifestBytes || tableBytes > UINT64_MAX - PAGE_SIZE) { gRootDiagnostic.stage = "policy size overflow"; return false; }
  verifiedStorageBytes = tableBytes + PAGE_SIZE;
  gRootDiagnostic.stage = "policy allocation";
  if (kmem_alloc (kernel_map, &verifiedStorage, verifiedStorageBytes,
                  static_cast<kma_flags_t> (KMA_KOBJECT | KMA_DATA), VM_KERN_MEMORY_SECURITY) != KERN_SUCCESS) {
    verifiedStorage = 0;
    return false;
  }
  __atomic_fetch_add (&native_ufs_vroot_wired_bytes, verifiedStorageBytes, __ATOMIC_RELAXED);
  if (headerOnly) {
    memcpy (reinterpret_cast<void *> (verifiedStorage), manifest, VR_HEADER_BYTES + VR_SIGNATURE_BYTES);
    gRootDiagnostic.stage = "policy table object read";
    if (!readPolicyTable (label, reinterpret_cast<uint8_t *> (verifiedStorage) + VR_HEADER_BYTES + VR_SIGNATURE_BYTES, hashBytes)) return false;
  } else {
    memcpy (reinterpret_cast<void *> (verifiedStorage), manifest, manifestBytes);
  }
  uint8_t *key = reinterpret_cast<uint8_t *> (verifiedStorage + tableBytes);
  memcpy (key, verified_root_key, VR_KEY_BYTES);
  gRootDiagnostic.stage = "policy read-only protection";
  if (mach_vm_protect (kernel_map, verifiedStorage, verifiedStorageBytes, TRUE, VM_PROT_READ) != KERN_SUCCESS) return false;
  gRootDiagnostic.stage = "owner signature and hash table";
  int status = vr_open (reinterpret_cast<const uint8_t *> (verifiedStorage), manifestBytes, key, 1, &vr_xnu_crypto, &verified);
  gRootDiagnostic.verify = static_cast<uint32_t> (status);
  verifiedReady = status == VR_OK && verified.hashes && verified.image_bytes == bytes;
  return verifiedReady;
}

bool NativeOpenVmmBlock::cachedEnvelopeDigest (uint8_t out[48])
{
  if (!envelopeDigestReady) {
    uint8_t *buffer = static_cast<uint8_t *> (IOMallocData (kDataMax));
    if (!buffer) return false;
    uint8_t whole[32], envelope[48];
    const uint8_t *header = reinterpret_cast<const uint8_t *> (verifiedStorage);
    const bool ok = hashPolicyTable (table.firstLba, table.tableBytes, buffer, nullptr, header, whole, envelope) &&
                    vrootSame (whole, header + 88, 32);
    IOFreeData (buffer, kDataMax);
    if (!ok) return false;
    memcpy (envelopeDigest, envelope, sizeof (envelope));
    __atomic_store_n (&envelopeDigestReady, true, __ATOMIC_RELEASE);
  }
  memcpy (out, envelopeDigest, sizeof (envelopeDigest));
  return true;
}

bool NativeOpenVmmBlock::authenticatesVolume (const char *uuid, uint8_t *manifestDigest)
{
  if (!uuid || !online || !verifiedReady) return false;
  static const char hex[] = "0123456789ABCDEF";
  char expected[37];
  unsigned at = 0;
  for (unsigned i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) expected[at++] = '-';
    expected[at++] = hex[verified.volume_uuid[i] >> 4];
    expected[at++] = hex[verified.volume_uuid[i] & 15];
  }
  expected[at] = 0;
  if (strcmp (uuid, expected)) return false;
  if (manifestDigest && !verified.hashes) {
    if (!cachedEnvelopeDigest (manifestDigest)) return false;
  } else if (manifestDigest) {
    const uint64_t envelope = VR_HEADER_BYTES + VR_SIGNATURE_BYTES + verified.block_count * 32;
    SHA384_CTX context;
    SHA384_Init (&context);
    SHA384_Update (&context, reinterpret_cast<const void *> (verifiedStorage), envelope);
    SHA384_Final (manifestDigest, &context);
  }
  return true;
}

bool NativeOpenVmmBlock::signedVolumeUuid (char out[37]) const
{
  if (!verifiedReady) return false;
  static const char hex[] = "0123456789ABCDEF";
  unsigned at = 0;
  for (unsigned i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) out[at++] = '-';
    out[at++] = hex[verified.volume_uuid[i] >> 4];
    out[at++] = hex[verified.volume_uuid[i] & 15];
  }
  out[at] = 0;
  return true;
}

extern "C" int native_ufs_block_authenticates (IOService *provider, const char *uuid, uint8_t *digest)
{
  NativeOpenVmmBlock *block = OSDynamicCast (NativeOpenVmmBlock, provider);
  if (!block) return -1;
  return block->authenticatesVolume (uuid, digest) ? 1 : 0;
}
#endif

bool NativeOpenVmmBlock::start (IOService *provider)
{
  if (!bounceFree || !windowLock || !IOBlockStorageDevice::start (provider)) return false;
  OSDictionary *protocol = OSDictionary::withCapacity (2);
  OSString *location = OSString::withCString (kIOPropertyInternalKey);
  OSString *interconnect = OSString::withCString (kIOPropertyPhysicalInterconnectTypeVirtual);
  const bool identified = protocol && location && interconnect &&
      protocol->setObject (kIOPropertyPhysicalInterconnectLocationKey, location) &&
      protocol->setObject (kIOPropertyPhysicalInterconnectTypeKey, interconnect) &&
      setProperty (kIOPropertyProtocolCharacteristicsKey, protocol);
  OSSafeReleaseNULL (interconnect);
  OSSafeReleaseNULL (location);
  OSSafeReleaseNULL (protocol);
  if (!identified) return false;
  OSDictionary *characteristics = OSDictionary::withCapacity (1);
  OSString *medium = OSString::withCString (kIOPropertyMediumTypeSolidStateKey);
  if (characteristics && medium && characteristics->setObject (kIOPropertyMediumTypeKey, medium)) {
    setProperty (kIOPropertyDeviceCharacteristicsKey, characteristics);
  }
  OSSafeReleaseNULL (medium);
  OSSafeReleaseNULL (characteristics);
  online = true;
  registerService ();
  return true;
}

IOReturn NativeOpenVmmBlock::doAsyncReadWrite (IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                                               IOStorageAttributes *, IOStorageCompletion *completion)
{
  if (raw) return rawReadWrite (buffer, block, count, completion);
  if (!buffer || !completion || !completion->action || !count || block >= bytes / 512 ||
      count > bytes / 512 - block || buffer->getLength () < count * 512) return kIOReturnBadArgument;
  if (buffer->getDirection () != kIODirectionIn) return kIOReturnNotWritable;
  if (!online) return kIOReturnNotReady;
  struct Operations {
    IOMemoryDescriptor *buffer;
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
    const vr_view *view;
    const VrootTable *table;
#endif
    void lock () {}
    void unlock () {}
    IOReturn read (uint64_t lba, uint32_t blocks, void *out) {
      const uint64_t t0 = timerTicks ();
      const IOReturn r = hostRead4k (0, lba, blocks, out);
      __atomic_fetch_add (&native_ufs_read_ticks, timerTicks () - t0, __ATOMIC_RELAXED);
      return r;
    }
    IOReturn verify (uint64_t index, const void *data, size_t length) {
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
      const uint64_t t0 = timerTicks ();
      int status;
      if (view->hashes) status = vr_verify_block (view, index, data, length, &vr_xnu_crypto);
      else {
        VrootKernelOps ops;
        status = vrootVerifyBlock (gVrootCache, ops, *table, *view, index, data, length, &vr_xnu_crypto);
      }
      __atomic_fetch_add (&native_ufs_verify_ticks, timerTicks () - t0, __ATOMIC_RELAXED);
      if (status != VR_OK) {
        gRootDiagnostic.stage = "read block integrity";
        gRootDiagnostic.verify = static_cast<uint32_t> (status);
        __atomic_fetch_add (&native_ufs_integrity_failures, 1, __ATOMIC_RELAXED);
        return kIOReturnNotPrivileged;
      }
      __atomic_fetch_add (&native_ufs_verified_blocks, 1, __ATOMIC_RELAXED);
      boot_progress_poll ();
#else
      (void) index; (void) data; (void) length;
#endif
      return kIOReturnSuccess;
    }
    uint64_t copy (uint64_t offset, const void *data, uint64_t length) {
      const uint64_t copied = buffer->writeBytes (offset, data, length);
      if (copied == length) __atomic_fetch_add (&native_ufs_block_reads, 1, __ATOMIC_RELAXED);
      return copied;
    }
  } operations = { buffer
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
    , &verified, &table
#endif
  };
  uint8_t *bounce = takeBounce ();
  UfsWindowResult outcome = ufsReadWindow (operations, absolute, bytes, block, count, bounce);
  giveBounce (bounce);
  IOReturn result = outcome.status;
  const uint64_t done = outcome.done;
  if (result != kIOReturnSuccess) {
    __atomic_fetch_add (&native_ufs_block_failures, 1, __ATOMIC_RELAXED);
    gRootDiagnostic.result = static_cast<uint32_t> (result);
    rootDiagnosticFailure ("root window read failed");
  }
  completion->action (completion->target, completion->parameter, result, done);
  return kIOReturnSuccess;
}

// Byte-addressed read/write of a whole virtio-mmio disk without verification; unaligned or sub-page requests
// read-modify-write the overlapping 4 KiB pages through the shared bounce buffers.
IOReturn NativeOpenVmmBlock::rawReadWrite (IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                                           IOStorageCompletion *completion)
{
  if (!buffer || !completion || !completion->action || !count || block >= bytes / 512 ||
      count > bytes / 512 - block || buffer->getLength () < count * 512) return kIOReturnBadArgument;
  const IODirection direction = buffer->getDirection ();
  const bool write = direction == kIODirectionOut;
  if (!write && direction != kIODirectionIn) return kIOReturnNotWritable;
  if (!online) return kIOReturnNotReady;
  const uint64_t offset = block * 512, length = count * 512;
  uint8_t *bounce = takeBounce ();
  IOReturn result = kIOReturnSuccess;
  uint64_t done = 0;
  if ((offset & 4095) == 0 && (length & 4095) == 0) {
    while (done < length) {
      const uint32_t chunk = static_cast<uint32_t> (length - done > kDataMax ? kDataMax : length - done);
      const uint64_t lba = (offset + done) / 4096;
      if (write) {
        // IOMemoryDescriptor::readBytes/writeBytes return the byte count moved, not an IOReturn.
        if (buffer->readBytes (done, bounce, chunk) != chunk) { result = kIOReturnError; break; }
        result = raw->write4k (lba, chunk / 4096, bounce);
        if (result != kIOReturnSuccess) break;
      } else {
        result = raw->read4k (lba, chunk / 4096, bounce);
        if (result != kIOReturnSuccess) break;
        if (buffer->writeBytes (done, bounce, chunk) != chunk) { result = kIOReturnError; break; }
      }
      done += chunk;
    }
  } else {
    while (done < length) {
      const uint64_t at = offset + done;
      const uint64_t page = at & ~4095ULL;
      const uint32_t inPage = static_cast<uint32_t> (at - page);
      const uint64_t remaining = length - done;
      const uint32_t slice = static_cast<uint32_t> (remaining < 4096 - inPage ? remaining : 4096 - inPage);
      result = raw->read4k (page / 4096, 1, bounce);
      if (result != kIOReturnSuccess) break;
      if (write) {
        if (buffer->readBytes (done, bounce + inPage, slice) != slice) { result = kIOReturnError; break; }
        result = raw->write4k (page / 4096, 1, bounce);
        if (result != kIOReturnSuccess) break;
      } else {
        if (buffer->writeBytes (done, bounce + inPage, slice) != slice) { result = kIOReturnError; break; }
      }
      done += slice;
    }
  }
  giveBounce (bounce);
  if (result != kIOReturnSuccess) {
    __atomic_fetch_add (&native_ufs_block_failures, 1, __ATOMIC_RELAXED);
    IOLog ("NativeOpenVmm: raw disk %s failed at block %llu result %08x\n", write ? "write" : "read", block, result);
  }
  completion->action (completion->target, completion->parameter, result, done);
  return kIOReturnSuccess;
}

void NativeOpenVmmBlock::free ()
{
  raw = nullptr;
  for (unsigned k = 0; k < kBounces; ++k) {
    if (bounces[k]) IOFree (bounces[k], kDataMax);
    bounces[k] = nullptr;
  }
  bounceFree = 0;
  if (windowLock) { IOLockFree (windowLock); windowLock = nullptr; }
  IOBlockStorageDevice::free ();
}

// ---- ordered publication of the root windows ----------------------------------------------------------
static NativeOpenVmmBlock *gPendingDevice[4];
static unsigned gPending;
static bool gPendingAttached[4];
static char gPendingUuid[4][37];
static UfsRootPlan gPublicationPlan;
static NativeOpenVmm *gPendingProvider;
static char gRootMediaText[1000];

static bool mediaWithUuidExists (const char *uuid, NativeOpenVmmBlock *window)
{
  OSDictionary *matching = IOService::serviceMatching ("IOMedia");
  OSDictionary *properties = OSDictionary::withCapacity (1);
  OSString *wanted = OSString::withCString (uuid);
  bool found = false;
  if (matching && properties && wanted && properties->setObject ("UUID", wanted) &&
      matching->setObject ("IOPropertyMatch", properties)) {
    OSIterator *iterator = IOService::getMatchingServices (matching);
    if (iterator) {
      for (unsigned matches = 0; matches < 64 && !found; ++matches) {
        IORegistryEntry *media = OSDynamicCast (IORegistryEntry, iterator->getNextObject ());
        if (!media) break;
        IORegistryIterator *parents = IORegistryIterator::iterateOver (
          media, gIOServicePlane, kIORegistryIterateRecursively | kIORegistryIterateParents);
        if (parents) {
          found = ufsMediaHasAncestor (*parents, window);
          parents->release ();
        }
      }
      iterator->release ();
    }
  }
  OSSafeReleaseNULL (wanted);
  OSSafeReleaseNULL (properties);
  OSSafeReleaseNULL (matching);
  return found;
}

static void captureMissingMedia (const char *uuid, IOService *window)
{
  int used = snprintf (gRootMediaText, sizeof (gRootMediaText), "Waiting for signed UUID %s\n", uuid);
  IORegistryIterator *children = window ? IORegistryIterator::iterateOver (window, gIOServicePlane, kIORegistryIterateRecursively) : nullptr;
  unsigned count = 0;
  while (children && used < int (sizeof (gRootMediaText)) - 160 && count++ < 8) {
    IOService *entry = OSDynamicCast (IOService, children->getNextObject ());
    if (!entry) break;
    OSString *id = OSDynamicCast (OSString, entry->getProperty ("UUID"));
    OSString *bsd = OSDynamicCast (OSString, entry->getProperty (kIOBSDNameKey));
    used += snprintf (gRootMediaText + used, sizeof (gRootMediaText) - used, "%.32s %.12s busy=%u matched=%u uuid=%.36s\n",
                      entry->getMetaClass ()->getClassName (), bsd ? bsd->getCStringNoCopy () : "-", entry->getBusyState (),
                      entry->isInactive () ? 2u : (entry->getState () & kIOServiceMatchedState) ? 1u : 0u,
                      id ? id->getCStringNoCopy () : "-");
  }
  OSSafeReleaseNULL (children);
}

static void discardPendingWindow (unsigned index)
{
  NativeOpenVmmBlock *device = gPendingDevice[index];
  if (!device) return;
  if (gPendingAttached[index]) device->detach (gPendingProvider);
  gPendingAttached[index] = false;
  gPendingDevice[index] = nullptr;
  device->release ();
}

static void publishThread (void *, wait_result_t)
{
  struct Operations {
    bool start (unsigned index) {
      NativeOpenVmmBlock *device = gPendingDevice[index];
      gRootDiagnostic.stage = "root window service start";
      gRootDiagnostic.publicationPhase = static_cast<unsigned> (UfsRootPhase::Start);
      gRootDiagnostic.publicationWindow = index;
      if (!device->start (gPendingProvider)) return false;
      native_ufs_blocks_published = native_ufs_blocks_published + 1;
      IOLog ("NativeOpenVmm: published %s\n", device->windowLabel ());
      return true;
    }
    bool wait (unsigned index) {
      NativeOpenVmmBlock *device = gPendingDevice[index];
      const char *uuid = gPendingUuid[index];
      gRootDiagnostic.stage = "media publication";
      gRootDiagnostic.publicationPhase = static_cast<unsigned> (UfsRootPhase::Media);
      gRootDiagnostic.publicationWindow = index;
      bool ready = false;
      for (unsigned tick = 0; tick <= 300; ++tick) {
        ready = mediaWithUuidExists (uuid, device);
        if (ready || tick == 300) break;
        if (tick && tick % 50 == 0) {
          captureMissingMedia (uuid, device);
          IOLog ("NativeOpenVmm: %s volume %s still missing after %u s, window busy %u\n%s", device->windowLabel (), uuid,
                 tick / 10, device->getBusyState (), gRootMediaText);
        }
        IOSleep (100);
      }
      IOLog ("NativeOpenVmm: %s volume %s %s\n", device->windowLabel (), uuid, ready ? "ready" : "not ready");
      if (!ready) {
        captureMissingMedia (uuid, device);
        IOLog ("NativeOpenVmm: media at timeout, window busy %u\n%s", device->getBusyState (), gRootMediaText);
      }
      return ready;
    }
    void discard (unsigned index) { discardPendingWindow (index); }
  } operations;
  UfsRootPublicationResult result = ufsPublishRootWindows (operations, gPublicationPlan);
  if (result.phase != UfsRootPhase::Complete) {
    gRootDiagnostic.result = result.phase == UfsRootPhase::Start ? kIOReturnIOError : kIOReturnTimeout;
    const char *reason = result.phase == UfsRootPhase::Start ? "root window service start failed" :
      (!strcmp (gPendingDevice[result.index]->windowLabel (), "SystemOS") ?
       "SystemOS signed volume not found" : "signed root window volume not found");
    IOLog ("NativeOpenVmm: root publisher stopped at window %u; published=%u\n", result.index, result.published);
    rootDiagnosticFailure (reason);
  }
  gPendingProvider->release ();
}

// ---- virtio-mmio root disk discovery ------------------------------------------------------------------
static OpenVmmVirtioBlock *discoverRootDisk (const char **why)
{
  IORegistryEntry *armio = IORegistryEntry::fromPath ("/arm-io", gIODTPlane);
  if (!armio) { *why = "no /arm-io device tree node"; return nullptr; }
  OSData *ranges = OSDynamicCast (OSData, armio->getProperty ("ranges"));
  uint64_t parentBase = 0;
  if (ranges && ranges->getLength () >= 24)
    memcpy (&parentBase, static_cast<const uint8_t *> (ranges->getBytesNoCopy ()) + 8, 8);
  if (!parentBase) { armio->release (); *why = "arm-io ranges missing"; return nullptr; }
  OSIterator *iterator = armio->getChildIterator (gIODTPlane);
  armio->release ();
  if (!iterator) { *why = "no arm-io children"; return nullptr; }
  OpenVmmVirtioBlock *chosen = nullptr;
  OpenVmmVirtioBlock *previous = gRootDisk;
  while (IORegistryEntry *child = OSDynamicCast (IORegistryEntry, iterator->getNextObject ())) {
    OSData *compatible = OSDynamicCast (OSData, child->getProperty ("compatible"));
    if (!compatible || compatible->getLength () != 12 ||
        memcmp (compatible->getBytesNoCopy (), "virtio,mmio", 12)) continue;
    if (gVirtioDeviceCount >= sizeof (gVirtioDevices) / sizeof (gVirtioDevices[0])) break;
    OSData *reg = OSDynamicCast (OSData, child->getProperty ("reg"));
    if (!reg || reg->getLength () < 16) continue;
    uint64_t offset = 0, size = 0;
    memcpy (&offset, reg->getBytesNoCopy (), 8);
    memcpy (&size, static_cast<const uint8_t *> (reg->getBytesNoCopy ()) + 8, 8);
    OpenVmmVirtioBlock *device = &gVirtioDevices[gVirtioDeviceCount++];
    if (!device->open (parentBase + offset)) continue;
    if (!chosen) {
      RootLayout candidate;
      const char *layoutWhy = "";
      gRootDisk = device;
      gRootDiagnostic = UfsRootDiagnostics ();
      const bool gpt = findRootLayout (&candidate, &layoutWhy);
      if (gpt && candidate.manifestStatus == 0) {
        IOLog ("NativeOpenVmm: root disk at phys=%llx windows=%u objects=%u image=%llu bytes userdata=%llu..%llu\n",
               parentBase + offset, candidate.windows, candidate.objects, candidate.imageBytes,
               candidate.userdataFirst, candidate.userdataLast);
        chosen = device;
        gRootDisk = previous;
        continue;
      }
      IOLog ("NativeOpenVmm: virtio-mmio block phys=%llx is not a SHNGROOT root disk (%s status=%u)\n",
             parentBase + offset, gpt ? "manifest" : layoutWhy, gpt ? candidate.manifestStatus : 0);
      gRootDisk = previous;
    }
    if (!chosen && !device->readOnly && !gDataDisk) gDataDisk = device;
    else if (chosen && device != chosen && !device->readOnly && !gDataDisk) gDataDisk = device;
    else if (device != chosen && !device->readOnly && device != gDataDisk && !gDevDisk) gDevDisk = device;
  }
  iterator->release ();
  gRootDisk = chosen;
  if (!chosen) *why = "no virtio-mmio block device with a valid SHNGROOT userdata image";
  else if (gDataDisk)
    IOLog ("NativeOpenVmm: persistent Data disk phys=%llx capacity=%llu sectors\n", gDataDisk->physical, gDataDisk->capacity);
  if (gDevDisk)
    IOLog ("NativeOpenVmm: raw dev disk phys=%llx capacity=%llu sectors\n", gDevDisk->physical, gDevDisk->capacity);
  return chosen;
}

// ---- NativeOpenVmm service ----------------------------------------------------------------------------
bool NativeOpenVmm::start (IOService *provider)
{
  if (!OSDynamicCast (IOPlatformExpertDevice, provider)) return false;
  unsigned diagnostic = 0;
  PE_parse_boot_argn ("native-ufs-diagnostics", &diagnostic, sizeof (diagnostic));
  gRootDiagnosticEnabled = diagnostic == 1;
  return startRoot (provider);
}

bool NativeOpenVmm::startRoot (IOService *provider)
{
  const char *why = "";
  native_ufs_root_step = 1;
  OpenVmmVirtioBlock *root = discoverRootDisk (&why);
  if (!root) {
    rootDiagnosticFailure (why);
    IOLog ("NativeOpenVmm: root discovery failed: %s\n", why);
    return false;
  }
  gRootDisk = root;
  native_ufs_root_step = 2;
  RootLayout *layout = static_cast<RootLayout *> (IOMalloc (sizeof (RootLayout)));
  if (!layout || !findRootLayout (layout, &why)) {
    rootDiagnosticFailure (layout ? why : "root layout allocation failed");
    IOLog ("NativeOpenVmm: root layout failed: %s\n", why);
    if (layout) IOFree (layout, sizeof (RootLayout));
    return false;
  }
  native_ufs_root_step = 3;
  if (layout->manifestStatus != 0) {
    rootDiagnosticFailure ("root manifest rejected");
    IOLog ("NativeOpenVmm: no valid root manifest in userdata (status %u, magic %08x %08x)\n",
           layout->manifestStatus, layout->magic0, layout->magic1);
    IOFree (layout, sizeof (RootLayout));
    return false;
  }
  gStoreGeometry = { true, layout->userdataFirst, layout->userdataLast, layout->imageBytes, layout->gptEntriesLba,
                     layout->gptHeaderCrc, layout->gptEntriesCrc, layout->gptEntryCount };
  gRootObjects = layout->objects;
  for (unsigned i = 0; i < layout->objects; ++i) gRootObject[i] = layout->object[i];
  gRootObjectBase = layout->userdataFirst * 4096ULL;
  const char *names[4] = {};
  for (unsigned i = 0; i < layout->windows; ++i) names[i] = layout->window[i].name;
  if (!ufsBuildRootPlan (names, layout->windows, gPublicationPlan)) {
    rootDiagnosticFailure ("root windows require distinct OS and SystemOS");
    IOFree (layout, sizeof (RootLayout));
    return false;
  }
  if (!IOService::start (provider)) {
    rootDiagnosticFailure ("root IOService start failed");
    IOFree (layout, sizeof (RootLayout));
    return false;
  }
  if (gDevDisk) {
    NativeOpenVmmBlock *dev = OSTypeAlloc (NativeOpenVmmBlock);
    bool attached = false;
    if (!dev || !dev->init (static_cast<OSDictionary *> (nullptr)) ||
        !dev->configureRaw (gDevDisk, "OpenVmm DevDisk", gDevDisk->capacity * 512) ||
        !(attached = dev->attach (this)) || !dev->start (this)) {
      if (attached) dev->detach (this);
      OSSafeReleaseNULL (dev);
      IOLog ("NativeOpenVmm: raw dev disk not published\n");
    } else {
      dev->retain ();
      IOLog ("NativeOpenVmm: published raw dev disk, %llu sectors\n", gDevDisk->capacity);
    }
  }
  gPending = 0;
  gPendingProvider = this;
  struct Operations {
    NativeOpenVmm *owner;
    RootLayout *layout;
    bool prepare (unsigned index) {
      gRootDiagnostic.stage = "root window allocation/configuration";
      gRootDiagnostic.publicationPhase = static_cast<unsigned> (UfsRootPhase::Prepare);
      gRootDiagnostic.publicationWindow = index;
      gRootDiagnostic.windowBytes = layout->window[index].size;
      NativeOpenVmmBlock *device = OSTypeAlloc (NativeOpenVmmBlock);
      gPendingDevice[index] = device;
      gPendingAttached[index] = false;
      gPendingUuid[index][0] = 0;
      const uint64_t absolute = layout->userdataFirst * 4096ULL + layout->window[index].offset;
      if (!device || !device->init (static_cast<OSDictionary *> (nullptr)) ||
          !device->configure (layout->window[index].name, absolute, layout->window[index].size)) return false;
      gRootDiagnostic.stage = "root window attachment";
      if (!device->attach (owner)) return false;
      gPendingAttached[index] = true;
      ++gPending;
      gRootDiagnostic.prepared = gPending;
      return true;
    }
    bool validate () {
      gRootDiagnostic.stage = "signed window identities";
      gRootDiagnostic.publicationPhase = static_cast<unsigned> (UfsRootPhase::Identity);
#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
      for (unsigned i = 0; i < gPending; ++i) {
        gRootDiagnostic.publicationWindow = i;
        if (!gPendingDevice[i]->signedVolumeUuid (gPendingUuid[i])) return false;
        for (unsigned j = 0; j < i; ++j) if (!strcmp (gPendingUuid[i], gPendingUuid[j])) return false;
      }
      return true;
#else
      return false;
#endif
    }
    bool schedule () {
      gRootDiagnostic.stage = "root publisher thread";
      gRootDiagnostic.publicationPhase = static_cast<unsigned> (UfsRootPhase::Schedule);
      gRootDiagnostic.publicationWindow = 0xffffffff;
      thread_t thread = nullptr;
      owner->retain ();
      if (kernel_thread_start (publishThread, nullptr, &thread) != KERN_SUCCESS) {
        owner->release ();
        return false;
      }
      thread_deallocate (thread);
      return true;
    }
    void discard (unsigned index) { discardPendingWindow (index); }
  } operations = { this, layout };
  UfsRootPublicationResult result = ufsPrepareRootWindows (operations, layout->windows);
  IOFree (layout, sizeof (RootLayout));
  if (result.phase != UfsRootPhase::Complete) {
    gPending = 0;
    gRootDiagnostic.result = result.phase == UfsRootPhase::Identity ? kIOReturnNotPrivileged :
      result.phase == UfsRootPhase::Schedule ? kIOReturnNoResources : kIOReturnError;
    IOLog ("NativeOpenVmm: root preparation failed phase=%u window=%u; nothing published\n",
           static_cast<unsigned> (result.phase), result.index);
    IOService::stop (provider);
    rootDiagnosticFailure (result.phase == UfsRootPhase::Schedule ? "root publisher thread creation failed" :
                          result.phase == UfsRootPhase::Identity ? "signed window identities rejected" :
                          "root window preparation failed");
    return false;
  }
  IOLog ("NativeOpenVmm: root windows prepared; publishing\n");
  return true;
}

void NativeOpenVmm::stop (IOService *provider)
{
  IOService::stop (provider);
}

extern "C" IOService *native_ufs_source_create (void)
{
  return new NativeOpenVmm;
}

// ---- diagnostics and compatibility exports ------------------------------------------------------------
extern "C" {
void native_ufs_progress_text (char *out, size_t size)
{
  if (!out || !size) return;
  UfsRootDiagnostics sample = gRootDiagnostic;
  sample.published = native_ufs_blocks_published;
  sample.reads = native_ufs_block_reads;
  sample.failures = native_ufs_block_failures;
  formatUfsRootDiagnostics (out, size, sample, "cached values; not a new HW fault sample", "OPENVMM ROOT SNAPSHOT");
}

void native_ufs_stats_text (char *out, size_t size)
{
  if (!out || !size) return;
  snprintf (out, size, "openvmm virtio-mmio reads=%llu failures=%llu verified=%llu integrity=%u table-cache=%u\n",
           static_cast<unsigned long long> (native_ufs_block_reads),
           static_cast<unsigned long long> (native_ufs_block_failures),
           static_cast<unsigned long long> (native_ufs_verified_blocks),
           native_ufs_integrity_failures, gVrootCache.count);
}

// Weak imports of the other source-storage objects: the virtual transport has no UFS host queue,
// log writer, RPMB or persistent overlay. The root windows and RAM-backed Data seed need none of them.
int native_ufs_part_find (const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks)
{
  if (!gStoreGeometry.valid || !name || strcmp (name, "userdata")) return 0;
  if (lun) *lun = 0;
  if (first) *first = gStoreGeometry.first;
  if (blocks) *blocks = gStoreGeometry.last - gStoreGeometry.first + 1;
  return 1;
}
int native_ufs_part_read (uint32_t lun, uint64_t lba, uint32_t blocks, void *dst)
{
  return hostRead4k (static_cast<uint8_t> (lun), lba, blocks, dst) == kIOReturnSuccess ? 1 : 0;
}
int native_ufs_dme_get (uint32_t, uint32_t, uint32_t *value) { if (value) *value = 0; return 0; }
void native_ufs_slot_stats (uint32_t *slots, uint32_t *peak, uint64_t *waits)
{
  if (slots) *slots = 0;
  if (peak) *peak = 0;
  if (waits) *waits = 0;
}
void native_ufs_set_zero_copy (int) {}
void native_ufs_set_spin (uint32_t) {}
volatile uint64_t native_ufs_irqs = 0, native_ufs_irq_sleeps = 0;
volatile uint32_t native_ufs_irq_mode = 0, native_ufs_list_mode = 0;
int native_ufs_ah8_control (int, int) { return -1; }
int native_ufs_log_open (uint64_t *, uint64_t *, const char **why) { if (why) *why = "off"; return 0; }
int native_ufs_log_write (uint64_t, uint32_t, const void *) { return 0; }
int native_ufs_log_sync (void) { return 0; }
int native_ufs_log_panic (void) { return 0; }
uint64_t native_ufs_export_blocks (void) { return 0; }
int native_ufs_export_write (uint64_t, uint32_t, const void *) { return 0; }
int native_ufs_extra_fault (uint32_t *) { return 0; }
volatile uint32_t native_ufs_dpu_smmu[24] = {};
volatile uint32_t native_ufs_dpu_state = 0;
volatile uint32_t native_ufs_dpu_check[8] = {};
uint32_t native_ufs_dpu_live (unsigned) { return 0; }
volatile uint32_t native_ufs_store_readv_enabled = 0;
volatile uint64_t native_ufs_store_rd_ops = 0, native_ufs_store_rd_ticks = 0, native_ufs_store_wr_ops = 0,
                  native_ufs_store_wr_ticks = 0, native_ufs_store_sync_ops = 0, native_ufs_store_sync_ticks = 0,
                  native_ufs_store_max_ticks = 0;

static unsigned storeMode (void)
{
  static int cached = -1;
  if (cached < 0) {
    uint32_t value = 0;
    if (!PE_parse_boot_argn ("data-persist", &value, sizeof (value)) || value > 2) value = 0;
    cached = static_cast<int> (value);
  }
  return static_cast<unsigned> (cached);
}

static IOReturn storeTransfer (bool write, uint64_t rel, uint32_t blocks, void *buffer)
{
  if (!gDataDisk || !gDataDisk->ready () || !gStoreRegionBlocks || !buffer || !blocks ||
      rel >= gStoreRegionBlocks || blocks > gStoreRegionBlocks - rel) return kIOReturnBadArgument;
  uint8_t *cursor = static_cast<uint8_t *> (buffer);
  while (blocks) {
    const uint32_t chunk = blocks > kTransferBytes / 4096 ? kTransferBytes / 4096 : blocks;
    const IOReturn status = write ? gDataDisk->write4k (gStoreRegionFirst + rel, chunk, cursor)
                                  : gDataDisk->read4k (gStoreRegionFirst + rel, chunk, cursor);
    if (status != kIOReturnSuccess) return status;
    rel += chunk;
    blocks -= chunk;
    cursor += static_cast<uint64_t> (chunk) * 4096;
  }
  return kIOReturnSuccess;
}

unsigned native_ufs_store_mode (void) { return storeMode (); }

int native_ufs_store_open (uint64_t blocks, uint64_t *firstLba, const char **why)
{
  const char *reason = "";
  int ok = 0;
  if (!storeMode ()) reason = "off";
  else if (!gDataDisk || !gDataDisk->ready ()) reason = "no writable virtio-mmio data disk";
  else if (gStoreRegionBlocks) reason = "already open";
  else if (!blocks || blocks > gDataDisk->capacity) reason = "size";
  else if (storeMode () == 2 && gDataDisk->readOnly) reason = "read-only data disk";
  else {
    gStoreRegionFirst = 0;
    gStoreRegionBlocks = blocks;
    if (firstLba) *firstLba = 0;
    ok = 1;
    IOLog ("NativeOpenVmm: persistent Data store opened on phys=%llx: %llu blocks\n", gDataDisk->physical, blocks);
  }
  if (why) *why = reason;
  return ok;
}

int native_ufs_store_read (uint64_t rel, uint32_t blocks, void *dst)
{
  if (!gStoreRegionBlocks || !dst || !blocks || rel >= gStoreRegionBlocks || blocks > gStoreRegionBlocks - rel) return 0;
  const uint64_t t0 = mach_absolute_time ();
  const int ok = storeTransfer (false, rel, blocks, dst) == kIOReturnSuccess;
  __atomic_fetch_add (&native_ufs_store_rd_ops, 1, __ATOMIC_RELAXED);
  native_ufs_store_rd_ticks += mach_absolute_time () - t0;
  return ok;
}

int native_ufs_store_readv (const void *runsPointer, uint32_t count)
{
  // NativeUfsStoreRun as NativeRamBlock.cpp declares it: two 4-byte fields and 4 bytes of padding before the pointer.
  struct Run { uint64_t rel; uint32_t blocks; void *dst; };
  static_assert (sizeof (Run) == 24 && __builtin_offsetof (Run, dst) == 16, "NativeUfsStoreRun layout");
  if (!gStoreRegionBlocks || !runsPointer || !count || count > 16) return 0;
  const Run *runs = static_cast<const Run *> (runsPointer);
  for (uint32_t i = 0; i < count; ++i)
    if (!native_ufs_store_read (runs[i].rel, runs[i].blocks, runs[i].dst)) return 0;
  return 1;
}

static int storeWrite (uint64_t rel, uint32_t blocks, const void *src, bool cached)
{
  (void) cached;
  if (storeMode () != 2 || !gStoreRegionBlocks || !src || !blocks || rel >= gStoreRegionBlocks ||
      blocks > gStoreRegionBlocks - rel) return 0;
  const uint64_t t0 = mach_absolute_time ();
  const int ok = storeTransfer (true, rel, blocks, const_cast<void *> (src)) == kIOReturnSuccess;
  __atomic_fetch_add (&native_ufs_store_wr_ops, 1, __ATOMIC_RELAXED);
  native_ufs_store_wr_ticks += mach_absolute_time () - t0;
  return ok;
}

int native_ufs_store_write (uint64_t rel, uint32_t blocks, const void *src) { return storeWrite (rel, blocks, src, false); }
int native_ufs_store_write_cached (uint64_t rel, uint32_t blocks, const void *src) { return storeWrite (rel, blocks, src, true); }

int native_ufs_store_sync (void)
{
  if (storeMode () != 2 || !gStoreRegionBlocks) return 0;
  __atomic_fetch_add (&native_ufs_store_sync_ops, 1, __ATOMIC_RELAXED);
  return 1;
}

// Re-read the root disk GPT header and entry array and compare their CRCs with what was recorded at root start.
unsigned native_ufs_store_gpt_check (void)
{
  if (!gStoreGeometry.valid || !gRootDisk || !gRootDisk->ready ()) return 1;
  static uint8_t block[4096];
  if (hostRead4k (0, 1, 1, block) != kIOReturnSuccess) return 2;
  const uint32_t headerBytes = le32 (block + 12);
  if (headerBytes < 92 || headerBytes > 4096 || rootCrc32 (block, headerBytes, true) != le32 (block + 16) ||
      le32 (block + 16) != gStoreGeometry.headerCrc) return 3;
  const uint32_t blocks = (gStoreGeometry.entryCount * 128 + 4095) / 4096;
  static uint8_t entries[4096 * 4];
  if (blocks > 4 || hostRead4k (0, gStoreGeometry.entriesLba, blocks, entries) != kIOReturnSuccess) return 4;
  return rootCrc32 (entries, gStoreGeometry.entryCount * 128) == gStoreGeometry.entriesCrc ? 0 : 5;
}

// UFS controller-private services some display/board probes still reference. There is no UFS host
// behind the virtio transport, so they report absence instead of touching SM8550 MMIO.
int native_ufs_query_desc (uint8_t, uint8_t, void *, uint32_t, uint32_t *actual)
{
  if (actual) *actual = 0;
  return -1;
}
int native_ufs_rpmb_scsi (const uint8_t *, uint32_t, int, void *, uint32_t, uint32_t *scsiStatus)
{
  if (scsiStatus) *scsiStatus = 0;
  return -1;
}
int native_ufs_rpmb_info (uint32_t *sectors512, uint32_t *relWrCount)
{
  if (sectors512) *sectors512 = 0;
  if (relWrCount) *relWrCount = 0;
  return -1;
}
int native_ufs_rpmb_transfer (int, void *, uint32_t) { return -1; }
volatile uint32_t native_ufs_readv_enabled = 1;
volatile uint32_t native_ufs_extra_stream = 0;
uint8_t *native_ufs_extra_va = nullptr;
volatile uint32_t native_ufs_extra_uncached = 0;
volatile uint32_t native_ufs_extra_iova = 0, native_ufs_extra_bytes = 0;
volatile uint32_t native_ufs_extra_atos[8] = {};
uint32_t native_ufs_dpu_map (unsigned, const uint64_t *, unsigned) { return 0; }
}
